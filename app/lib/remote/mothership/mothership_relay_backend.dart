import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dsh_client/dsh_client.dart';

import '../link_status.dart';
import '../relay/relay_backend.dart';
import '../secret_store.dart';

/// Thrown by [MothershipRelayBackend.loginWithPassword] when the Hub requires
/// a 6-digit TOTP verification code to finish sign-in.
class MothershipTotpException implements Exception {
  const MothershipTotpException(this.challenge, {this.isSetup = false});

  final String challenge;
  final bool isSetup;
}

/// [RelayBackend] talking to an AIWUK Mothership Hub (`hub.example.com` or any
/// self-hosted `dsh-mothership` instance).
///
/// Flow:
/// 1. Email + password + 6-digit TOTP -> Hub `mothership_session` cookie.
/// 2. `GET /api/v1/instances` -> populates the dsh-Go host list.
/// 3. `POST /api/v1/instances/:id/open` -> one-time ticket URL on
///    `<slug>.<baseDomain>/__mothership/enter?t=<ticket>`.
/// 4. `GET <enterUrl>` (no redirect) -> mints `mothership_gate` + `dsh-auth-*`
///    cookies, combined into one [DshCookie] for [DshClient.connect].
class MothershipRelayBackend implements RelayBackend {
  MothershipRelayBackend({
    required this.secrets,
    required String serverOrigin,
    HttpClient? httpClient,
  }) : _origin = Uri.parse(serverOrigin).origin,
       _http = httpClient ?? HttpClient(),
       _ownsHttp = httpClient == null {
    if (_ownsHttp) {
      _http
        ..connectionTimeout = const Duration(seconds: 12)
        ..idleTimeout = const Duration(seconds: 15);
    }
  }

  final SecretStore secrets;
  final String _origin;
  final HttpClient _http;
  final bool _ownsHttp;

  final Map<DshClient, StreamSubscription<DshConnectionState>> _stateSubs = {};
  final Map<DshClient, RelayStateCallback?> _stateCallbacks = {};
  final Set<DshClient> _ownedClients = {};
  final Set<DshClient> _unauthorizedClients = {};

  static const _sessionExpiredError = HostLinkError(HostLinkErrorKind.authFailed, 'Instance session expired, tap retry');

  static const _muxOptions = MuxOptions(
    retryCaps: [
      Duration(milliseconds: 500),
      Duration(seconds: 1),
      Duration(seconds: 2),
      Duration(seconds: 4),
      Duration(seconds: 8),
      Duration(seconds: 15),
      Duration(seconds: 30),
      Duration(seconds: 60),
    ],
  );

  String get _sessionSecretKey => 'mothership.session.${Uri.parse(_origin).host}';

  @override
  bool get available => true;

  @override
  String get serverLabel => Uri.parse(_origin).host;

  /// Probes whether [origin] is an AIWUK Mothership Hub.
  static Future<bool> isMothershipOrigin(String origin, {HttpClient? httpClient}) async {
    final client = httpClient ?? HttpClient()
      ..connectionTimeout = const Duration(seconds: 6);
    try {
      final uri = Uri.parse('$origin/api/v1/auth/me');
      final req = await client.getUrl(uri).timeout(const Duration(seconds: 6));
      req.headers.set('accept', 'application/json');
      final res = await req.close().timeout(const Duration(seconds: 6));
      final body = await utf8.decodeStream(res).timeout(const Duration(seconds: 6));
      if (res.statusCode != 200 && res.statusCode != 401) return false;
      final decoded = jsonDecode(body);
      if (decoded is! Map<String, Object?>) return false;
      if (decoded.containsKey('actorType')) return true;
      final err = decoded['error'];
      return err is Map && err['code'] == 'unauthorized';
    } catch (_) {
      return false;
    } finally {
      if (httpClient == null) client.close(force: true);
    }
  }

  Future<bool> hasStoredSession() async {
    final cookie = await secrets.read(_sessionSecretKey);
    return cookie != null && cookie.isNotEmpty;
  }

  @override
  Future<RelayUser?> currentUser() async {
    final cookie = await secrets.read(_sessionSecretKey);
    if (cookie == null || cookie.isEmpty) return null;
    final res = await _requestJson('GET', '/api/v1/auth/me', cookie: cookie);
    if (res.statusCode == 401 || res.statusCode == 403) {
      await secrets.delete(_sessionSecretKey);
      return null;
    }
    if (res.statusCode != 200) {
      throw HostLinkError(HostLinkErrorKind.unreachable, 'Mothership HTTP ${res.statusCode}', retryable: true);
    }
    final user = res.json['user'];
    if (user is Map) {
      final id = user['id']?.toString() ?? 'mothership-user';
      final email = user['email']?.toString() ?? id;
      return RelayUser(id: id, displayName: email, provider: 'mothership');
    }
    final actorType = res.json['actorType']?.toString() ?? 'mothership';
    return RelayUser(id: actorType, displayName: actorType, provider: 'mothership');
  }

  @override
  Future<List<RelayAuthProvider>> loginProviders() async => const [];

  @override
  Future<RelayLoginSession> login({String? providerId}) => Future.error(
    const HostLinkError(HostLinkErrorKind.unavailable, 'Use email, password and TOTP to sign in to Mothership'),
  );

  @override
  Future<RelayUser> loginWithPassword(String email, String password) async {
    final res = await _requestJson(
      'POST',
      '/api/v1/auth/login',
      body: {'email': email.trim(), 'password': password},
    );
    if (res.statusCode == 401 || res.statusCode == 403) {
      throw HostLinkError(HostLinkErrorKind.authFailed, _errorMessage(res.json, 'Invalid email or password'));
    }
    if (res.statusCode != 200) {
      throw HostLinkError(
        HostLinkErrorKind.loginFailed,
        _errorMessage(res.json, 'Sign-in failed (HTTP ${res.statusCode})'),
      );
    }
    final step = res.json['step']?.toString();
    final challenge = res.json['challenge']?.toString();
    if ((step == 'totp' || step == 'totp-setup') && challenge != null && challenge.isNotEmpty) {
      throw MothershipTotpException(challenge, isSetup: step == 'totp-setup');
    }
    final cookie = _extractSessionCookie(res.setCookies);
    if (cookie == null) {
      throw const HostLinkError(HostLinkErrorKind.loginFailed, 'Mothership returned no session cookie');
    }
    await secrets.write(_sessionSecretKey, cookie);
    return _userFromJson(res.json, fallbackEmail: email.trim());
  }

  /// Completes the 2FA TOTP step and persists the Mothership session cookie.
  Future<RelayUser> verifyTotp(String challenge, String code) async {
    final res = await _requestJson(
      'POST',
      '/api/v1/auth/totp',
      body: {'challenge': challenge, 'code': code.trim()},
    );
    if (res.statusCode == 401 || res.statusCode == 403) {
      throw HostLinkError(HostLinkErrorKind.authFailed, _errorMessage(res.json, 'Invalid verification code'));
    }
    if (res.statusCode != 200) {
      throw HostLinkError(
        HostLinkErrorKind.loginFailed,
        _errorMessage(res.json, 'Verification failed (HTTP ${res.statusCode})'),
      );
    }
    final cookie = _extractSessionCookie(res.setCookies);
    if (cookie == null) {
      throw const HostLinkError(HostLinkErrorKind.loginFailed, 'Mothership returned no session cookie');
    }
    await secrets.write(_sessionSecretKey, cookie);
    return _userFromJson(res.json);
  }

  @override
  Future<void> logout() async {
    final cookie = await secrets.read(_sessionSecretKey);
    if (cookie != null && cookie.isNotEmpty) {
      try {
        await _requestJson('POST', '/api/v1/auth/logout', cookie: cookie);
      } catch (_) {}
    }
    await secrets.delete(_sessionSecretKey);
  }

  @override
  Future<List<RelayHost>> listHosts({bool refresh = false}) async {
    final cookie = await secrets.read(_sessionSecretKey);
    if (cookie == null || cookie.isEmpty) {
      throw const HostLinkError(HostLinkErrorKind.notLoggedIn, 'Sign in to Mothership first');
    }
    final res = await _requestJson('GET', '/api/v1/instances', cookie: cookie);
    if (res.statusCode == 401 || res.statusCode == 403) {
      await secrets.delete(_sessionSecretKey);
      throw const HostLinkError(HostLinkErrorKind.notLoggedIn, 'Mothership session expired, please sign in again');
    }
    if (res.statusCode != 200) {
      throw HostLinkError(
        HostLinkErrorKind.unreachable,
        _errorMessage(res.json, 'Failed to list instances (HTTP ${res.statusCode})'),
        retryable: true,
      );
    }
    final raw = res.json['instances'];
    if (raw is! List) return const [];
    final hosts = <RelayHost>[];
    for (final item in raw) {
      if (item is! Map) continue;
      if (item['isRevoked'] == true) continue;
      final id = item['id']?.toString();
      if (id == null || id.isEmpty) continue;
      final name = item['displayName']?.toString() ?? item['slug']?.toString() ?? id;
      hosts.add(
        RelayHost(
          id: id,
          name: name,
          online: item['isOnline'] == true,
          platform: item['os']?.toString(),
          harnessVersion: item['dshVersion']?.toString(),
          fingerprint: 'mothership:$id',
          trust: RelayTrust.pinned,
        ),
      );
    }
    return hosts;
  }

  @override
  void approveHost(RelayHost host) {}

  @override
  Future<void> forgetHost(RelayHost host) async {}

  Future<void> _retireClient(DshClient client) {
    _ownedClients.remove(client);
    _unauthorizedClients.remove(client);
    _stateCallbacks.remove(client);
    unawaited(_stateSubs.remove(client)?.cancel());
    return client.close().catchError((_) {});
  }

  @override
  bool reconnect(DshClient client) {
    if (!_ownedClients.contains(client)) return false;
    if (client.mux.state == DshConnectionState.unauthorized ||
        client.mux.state == DshConnectionState.closed ||
        _unauthorizedClients.contains(client)) {
      unawaited(_retireClient(client));
      return false;
    }
    client.mux.reconnect();
    return true;
  }

  @override
  Future<bool> probe(DshClient client) async {
    if (!_ownedClients.contains(client)) return true;
    if (client.mux.state == DshConnectionState.unauthorized || _unauthorizedClients.contains(client)) {
      final onState = _stateCallbacks[client];
      await _retireClient(client);
      onState?.call(RelayConnectionState.failed, _sessionExpiredError);
      return false;
    }
    final health = await client.connection.checkHealth();
    if (!_ownedClients.contains(client)) return false;
    if (health == DshHealth.ok) return true;
    if (health == DshHealth.unauthorized) {
      final onState = _stateCallbacks[client];
      await _retireClient(client);
      onState?.call(RelayConnectionState.failed, _sessionExpiredError);
      return false;
    }
    client.mux.reconnect();
    return false;
  }

  @override
  RelayPath? pathOf(DshClient client) => _ownedClients.contains(client) ? RelayPath.relay : null;

  @override
  Future<DshClient> connectHost(RelayHost host, {RelayStateCallback? onState}) async {
    final sessionCookie = await secrets.read(_sessionSecretKey);
    if (sessionCookie == null || sessionCookie.isEmpty) {
      throw const HostLinkError(HostLinkErrorKind.notLoggedIn, 'Sign in to Mothership first');
    }
    onState?.call(RelayConnectionState.connecting, null);

    // 1. Issue a one-time access ticket on the Hub.
    final openRes = await _requestJson(
      'POST',
      '/api/v1/instances/${Uri.encodeComponent(host.id)}/open',
      cookie: sessionCookie,
    );
    if (openRes.statusCode == 401 || openRes.statusCode == 403) {
      throw const HostLinkError(HostLinkErrorKind.notLoggedIn, 'Mothership session expired, please sign in again');
    }
    if (openRes.statusCode == 409) {
      throw const HostLinkError(HostLinkErrorKind.hostOffline, 'Instance is offline', retryable: true);
    }
    if (openRes.statusCode != 200) {
      throw HostLinkError(
        HostLinkErrorKind.tunnelFailed,
        _errorMessage(openRes.json, 'Could not open instance (HTTP ${openRes.statusCode})'),
        retryable: openRes.statusCode >= 500,
      );
    }
    final enterUrlRaw = openRes.json['url']?.toString();
    final enterUri = enterUrlRaw == null ? null : Uri.tryParse(enterUrlRaw);
    if (enterUri == null) {
      throw const HostLinkError(HostLinkErrorKind.tunnelFailed, 'Mothership returned invalid instance URL');
    }

    // 2. Redeem the ticket on `<slug>.<baseDomain>/__mothership/enter?t=...`
    //    to receive both `mothership_gate` and `dsh-auth-*` cookies.
    onState?.call(RelayConnectionState.handshaking, null);
    final enterCookies = await _redeemEnterCookies(enterUri);
    final baseUri = Uri(
      scheme: enterUri.scheme,
      host: enterUri.host,
      port: enterUri.hasPort ? enterUri.port : null,
    );
    final authority = enterUri.hasPort ? '${enterUri.host}:${enterUri.port}' : enterUri.host;
    final combinedCookie = _buildCombinedCookie(enterCookies, authority);

    // 3. Connect DshClient directly over the Mothership HTTPS/WSS proxy.
    final client = await DshClient.connect(
      baseUri: baseUri,
      cookie: combinedCookie,
      backgroundLists: true,
      muxOptions: _muxOptions,
      readyTimeout: const Duration(seconds: 25),
    );
    _ownedClients.add(client);
    _stateCallbacks[client] = onState;
    onState?.call(RelayConnectionState.connected, null);

    _stateSubs[client] = client.mux.states.listen((muxState) {
      switch (muxState) {
        case DshConnectionState.connected:
          _unauthorizedClients.remove(client);
          onState?.call(RelayConnectionState.connected, null);
        case DshConnectionState.connecting:
          onState?.call(RelayConnectionState.connecting, null);
        case DshConnectionState.reconnecting:
          onState?.call(RelayConnectionState.reconnecting, null);
        case DshConnectionState.unauthorized:
          _unauthorizedClients.add(client);
          onState?.call(RelayConnectionState.failed, _sessionExpiredError);
        case DshConnectionState.closed:
          _ownedClients.remove(client);
          _unauthorizedClients.remove(client);
          _stateCallbacks.remove(client);
          unawaited(_stateSubs.remove(client)?.cancel());
          onState?.call(RelayConnectionState.disconnected, null);
        case DshConnectionState.idle:
          break;
      }
    });
    return client;
  }

  Future<void> close() async {
    for (final sub in _stateSubs.values) {
      await sub.cancel();
    }
    _stateSubs.clear();
    _ownedClients.clear();
    _stateCallbacks.clear();
    _unauthorizedClients.clear();
    if (_ownsHttp) _http.close(force: true);
  }

  Future<List<String>> _redeemEnterCookies(Uri enterUri) async {
    try {
      final req = await _http.getUrl(enterUri).timeout(const Duration(seconds: 20));
      req.followRedirects = false;
      final res = await req.close().timeout(const Duration(seconds: 20));
      await res.drain<void>().timeout(const Duration(seconds: 10));
      if (res.statusCode == 503) {
        throw const HostLinkError(HostLinkErrorKind.hostOffline, 'Instance is offline', retryable: true);
      }
      if (res.statusCode != 302 && res.statusCode != 303 && res.statusCode != 200) {
        throw HostLinkError(
          HostLinkErrorKind.tunnelFailed,
          'Ticket exchange failed (HTTP ${res.statusCode})',
          retryable: res.statusCode >= 500,
        );
      }
      return res.headers[HttpHeaders.setCookieHeader] ?? const [];
    } on HostLinkError {
      rethrow;
    } catch (e) {
      throw HostLinkError(HostLinkErrorKind.unreachable, 'Failed to reach instance proxy', detail: '$e', retryable: true);
    }
  }

  DshCookie _buildCombinedCookie(List<String> setCookies, String authority) {
    final pairs = <String>[];
    String? gatePair;
    String? dshPair;
    for (final raw in setCookies) {
      final pair = raw.split(';').first.trim();
      if (pair.isEmpty || !pair.contains('=')) continue;
      if (pair.startsWith('mothership_gate=')) {
        gatePair = pair;
      } else if (pair.startsWith('dsh-auth-')) {
        dshPair = pair;
      } else {
        pairs.add(pair);
      }
    }
    if (gatePair == null || dshPair == null) {
      throw const HostLinkError(
        HostLinkErrorKind.loginFailed,
        'Instance handshake did not return required session cookies',
      );
    }
    final ordered = [gatePair, dshPair, ...pairs];
    final firstEq = ordered.first.indexOf('=');
    final name = ordered.first.substring(0, firstEq);
    final restValue = ordered.first.substring(firstEq + 1);
    final combinedValue = ordered.length == 1 ? restValue : '$restValue; ${ordered.skip(1).join('; ')}';
    return DshCookie(
      name: name,
      value: combinedValue,
      authority: authority,
      expiresAt: DateTime.now().add(const Duration(hours: 11)),
    );
  }

  Future<_HubJsonResponse> _requestJson(
    String method,
    String path, {
    String? cookie,
    Map<String, Object?>? body,
  }) async {
    try {
      final uri = Uri.parse('$_origin$path');
      final req = await _http.openUrl(method, uri).timeout(const Duration(seconds: 15));
      req.followRedirects = false;
      req.headers.set('accept', 'application/json');
      req.headers.set('x-mothership-request', '1');
      if (cookie != null && cookie.isNotEmpty) {
        req.headers.set(HttpHeaders.cookieHeader, cookie);
      }
      if (body != null) {
        final bytes = utf8.encode(jsonEncode(body));
        req.headers.contentType = ContentType.json;
        req.contentLength = bytes.length;
        req.add(bytes);
      }
      final res = await req.close().timeout(const Duration(seconds: 15));
      final text = await utf8.decodeStream(res).timeout(const Duration(seconds: 15));
      Map<String, Object?> parsed = const {};
      if (text.isNotEmpty) {
        try {
          final decoded = jsonDecode(text);
          if (decoded is Map<String, Object?>) parsed = decoded;
        } catch (_) {}
      }
      return _HubJsonResponse(
        res.statusCode,
        parsed,
        res.headers[HttpHeaders.setCookieHeader] ?? const [],
      );
    } catch (e) {
      throw HostLinkError(
        HostLinkErrorKind.unreachable,
        'Cannot reach Mothership server',
        detail: '$e',
        retryable: true,
      );
    }
  }

  static String? _extractSessionCookie(List<String> setCookies) {
    for (final name in const ['__Host-mothership_session', 'mothership_session']) {
      final prefix = '$name=';
      for (final raw in setCookies) {
        final pair = raw.split(';').first.trim();
        if (pair.startsWith(prefix)) return pair;
      }
    }
    return null;
  }

  static RelayUser _userFromJson(Map<String, Object?> json, {String? fallbackEmail}) {
    final user = json['user'];
    if (user is Map) {
      final id = user['id']?.toString() ?? fallbackEmail ?? 'mothership-user';
      final email = user['email']?.toString() ?? fallbackEmail ?? id;
      return RelayUser(id: id, displayName: email, provider: 'mothership');
    }
    final id = fallbackEmail ?? 'mothership-user';
    return RelayUser(id: id, displayName: id, provider: 'mothership');
  }

  static String _errorMessage(Map<String, Object?> json, String fallback) {
    final err = json['error'];
    if (err is Map && err['message'] is String && (err['message'] as String).isNotEmpty) {
      return err['message'] as String;
    }
    return fallback;
  }
}

class _HubJsonResponse {
  const _HubJsonResponse(this.statusCode, this.json, this.setCookies);

  final int statusCode;
  final Map<String, Object?> json;
  final List<String> setCookies;
}
