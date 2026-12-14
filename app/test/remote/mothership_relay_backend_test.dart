import 'dart:convert';
import 'dart:io';

import 'package:dsh_app/remote/link_status.dart';
import 'package:dsh_app/remote/mothership/mothership_relay_backend.dart';
import 'package:dsh_app/remote/relay/relay_backend.dart';
import 'package:dsh_app/remote/secret_store.dart';
import 'package:dsh_app/state/connection_state.dart';
import 'package:dsh_app/state/hosts_state.dart';
import 'package:dsh_app/state/read_list_cache.dart';
import 'package:dsh_app/state/read_list_identity.dart';
import 'package:dsh_client/dsh_client.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/wait.dart';

class _SelectedHost extends ActiveHostController {
  _SelectedHost(this._host);

  final HostRef _host;

  @override
  HostRef build() => _host;
}

class _FixedRelayServer extends RelayServerController {
  _FixedRelayServer(this._origin);

  final String? _origin;

  @override
  String? build() => _origin;
}

class _FakeMothershipServer {
  _FakeMothershipServer._(this._server);

  static Future<_FakeMothershipServer> start() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final fake = _FakeMothershipServer._(server);
    server.listen(fake._handle);
    return fake;
  }

  final HttpServer _server;
  String sessionCookie = 'mothership_session=hub-session-1';
  int _ticketSeq = 0;
  int openCalls = 0;
  int enterCalls = 0;
  int healthCalls = 0;
  int wsAttempts = 0;
  String activeGate = 'gate-0';
  String activeAuth = 'auth-0';
  int? healthStatusOverride;
  final Map<String, (String gate, String auth)> _tickets = {};
  final List<WebSocket> sockets = [];

  List<Map<String, Object?>> instances = [
    {
      'id': 'inst-1',
      'displayName': 'Studio Mac',
      'slug': 'studio-mac',
      'isOnline': true,
      'isRevoked': false,
      'os': 'darwin',
      'dshVersion': '0.2.2-rc.1',
    },
    {
      'id': 'inst-revoked',
      'displayName': 'Revoked Mac',
      'isOnline': false,
      'isRevoked': true,
      'os': 'darwin',
      'dshVersion': '0.2.2-rc.1',
    },
  ];

  String get origin => 'http://127.0.0.1:${_server.port}';

  void expireActiveGate() {
    activeGate = 'expired-gate';
    activeAuth = 'expired-auth';
  }

  Future<void> closeSockets() async {
    for (final socket in List.of(sockets)) {
      await socket.close(WebSocketStatus.goingAway, 'session expired');
    }
    sockets.clear();
  }

  Future<void> close() async {
    await closeSockets();
    await _server.close(force: true);
  }

  Set<String> _cookiePairs(HttpRequest request) {
    final headers = request.headers[HttpHeaders.cookieHeader] ?? const [];
    final pairs = <String>{};
    for (final header in headers) {
      for (final part in header.split(';')) {
        final trimmed = part.trim();
        if (trimmed.isNotEmpty) pairs.add(trimmed);
      }
    }
    return pairs;
  }

  bool _hasHubSession(HttpRequest request) => _cookiePairs(request).contains(sessionCookie);

  bool _hasValidGateCookies(HttpRequest request) {
    final pairs = _cookiePairs(request);
    return pairs.contains('mothership_gate=$activeGate') && pairs.contains('dsh-auth-test=$activeAuth');
  }

  Future<void> _sendJson(HttpResponse response, int status, Map<String, Object?> body) async {
    response.statusCode = status;
    response.headers.contentType = ContentType.json;
    response.write(jsonEncode(body));
    await response.close();
  }

  Future<void> _handle(HttpRequest request) async {
    final path = request.uri.path;
    final response = request.response;

    if (path == '/api/v1/auth/me' && request.method == 'GET') {
      if (!_hasHubSession(request)) {
        await _sendJson(response, 401, {
          'error': {'code': 'unauthorized', 'message': 'Sign in required'},
        });
        return;
      }
      await _sendJson(response, 200, {
        'actorType': 'user',
        'user': {'id': 'user-1', 'email': 'owner@example.com'},
      });
      return;
    }

    if (path == '/api/v1/instances' && request.method == 'GET') {
      if (!_hasHubSession(request)) {
        await _sendJson(response, 401, {
          'error': {'code': 'unauthorized', 'message': 'Sign in required'},
        });
        return;
      }
      await _sendJson(response, 200, {'instances': instances});
      return;
    }

    if (path.startsWith('/api/v1/instances/') && path.endsWith('/open') && request.method == 'POST') {
      if (!_hasHubSession(request)) {
        await _sendJson(response, 401, {
          'error': {'code': 'unauthorized', 'message': 'Sign in required'},
        });
        return;
      }
      openCalls++;
      final seq = ++_ticketSeq;
      final ticket = 'ticket-$seq';
      final gate = 'gate-$seq';
      final auth = 'auth-$seq';
      activeGate = gate;
      activeAuth = auth;
      _tickets[ticket] = (gate, auth);
      await _sendJson(response, 200, {'url': '$origin/__mothership/enter?t=$ticket'});
      return;
    }

    if (path == '/__mothership/enter' && request.method == 'GET') {
      enterCalls++;
      final ticket = request.uri.queryParameters['t'];
      final minted = ticket == null ? null : _tickets.remove(ticket);
      if (minted == null) {
        response.statusCode = 401;
        await response.close();
        return;
      }
      final (gate, auth) = minted;
      response.statusCode = 302;
      response.headers
        ..set('location', '/')
        ..add('set-cookie', 'mothership_gate=$gate; Path=/; HttpOnly')
        ..add('set-cookie', 'dsh-auth-test=$auth; Path=/; HttpOnly');
      await response.close();
      return;
    }

    if (path == '/' && request.method == 'GET') {
      healthCalls++;
      if (healthStatusOverride case final override?) {
        response.statusCode = override;
        await response.close();
        return;
      }
      response.statusCode = _hasValidGateCookies(request) ? 200 : 401;
      await response.close();
      return;
    }

    if (path == '/api/remote.mux') {
      wsAttempts++;
      if (!_hasValidGateCookies(request)) {
        response.statusCode = 401;
        await response.close();
        return;
      }
      final ws = await WebSocketTransformer.upgrade(request);
      sockets.add(ws);
      ws.listen((data) {
        final frame = jsonDecode(data as String) as Map<String, Object?>;
        if (frame['type'] == 'open' && frame['endpoint'] == r'$events') {
          ws.add(
            jsonEncode({
              'type': 'item',
              'streamId': frame['streamId'],
              'value': {
                'type': 'ready',
                'clientId': 'client-$wsAttempts',
                'host': {'home': '/home/user'},
              },
            }),
          );
        }
      });
      return;
    }

    response.statusCode = 404;
    await response.close();
  }
}

void main() {
  late _FakeMothershipServer server;
  late MemorySecretStore secrets;
  late MothershipRelayBackend backend;

  setUp(() async {
    server = await _FakeMothershipServer.start();
    secrets = MemorySecretStore({'mothership.session.127.0.0.1': server.sessionCookie});
    backend = MothershipRelayBackend(secrets: secrets, serverOrigin: server.origin);
  });

  tearDown(() async {
    await backend.close();
    await server.close();
  });

  test('listHosts fills stable fingerprint and enables ReadListCache identity', () async {
    final hosts = await backend.listHosts();
    expect(hosts, hasLength(1));
    final host = hosts.single;
    expect(host.id, 'inst-1');
    expect(host.name, 'Studio Mac');
    expect(host.fingerprint, 'mothership:inst-1');
    expect(host.trust, RelayTrust.pinned);

    final again = await backend.listHosts();
    expect(again.single.fingerprint, host.fingerprint);

    final cache = ReadListCache();
    addTearDown(cache.close);
    final container = ProviderContainer(
      overrides: [
        relayBackendProvider.overrideWithValue(backend),
        relayServerProvider.overrideWith(() => _FixedRelayServer(server.origin)),
        activeHostProvider.overrideWith(() => _SelectedHost(const HostRef.relay('inst-1', name: 'Studio Mac'))),
        activeConnectionProvider.overrideWithValue(const AsyncData<HostConnection?>(null)),
        readListCacheProvider.overrideWithValue(cache),
      ],
    );
    addTearDown(container.dispose);

    await container.read(relayAccountProvider.future);
    final identity = container.read(readListIdentityProvider);
    expect(identity, isNotNull);

    const catalog = ModelCatalog(
      defaultSelection: ModelSelection(provider: 'p', model: 'm'),
      routableProviders: ['p'],
      groups: [
        ProviderGroup('p', 'Provider', [ModelInfo(provider: 'p', id: 'm', name: 'Model')]),
      ],
      failures: [],
    );
    final key = readListKey(identity, ReadListKind.models);
    expect(key, isNotNull);
    final stamped = cache.stamp(catalog, identity, Object());
    expect(cache.put(key, stamped, () => CachedModels(stamped)), isTrue);
    expect(cache.get<CachedModels>(key)?.value.models.single.id, 'm');
  });

  test('unauthorized reconnect falls back to /open and /__mothership/enter via RelayHostLink.retry', () async {
    final host = (await backend.listHosts()).single;
    final link = RelayHostLink(
      backend: backend,
      hostId: host.id,
      resolveHost: () async => host,
    );
    addTearDown(link.close);

    final published = <DshClient>[];
    final sub = link.clients.listen(published.add);
    addTearDown(sub.cancel);

    final firstClient = await link.open();
    expect(link.status.isConnected, isTrue);
    expect(backend.pathOf(firstClient), RelayPath.relay);
    expect(server.openCalls, 1);
    expect(server.enterCalls, 1);

    // Expire the gate cookie and drop the WebSocket so mux hits HTTP 401 -> unauthorized.
    server.expireActiveGate();
    final failedFuture = nextStatus(link, (s) => s.phase == HostLinkPhase.failed, what: 'gate expired -> failed');
    await server.closeSockets();
    final failedStatus = await failedFuture;
    expect(failedStatus.error?.kind, HostLinkErrorKind.authFailed);
    expect(firstClient.mux.state, DshConnectionState.unauthorized);

    // Retrying must retire the stale client, return false from reconnect, and re-enter.
    final reconnectedFuture = nextStatus(link, (s) => s.isConnected, what: 're-entered -> connected');
    final nextClientFuture = link.clients.first.timeout(const Duration(seconds: 5));
    link.retry();
    await reconnectedFuture;
    final secondClient = await nextClientFuture;

    expect(server.openCalls, 2);
    expect(server.enterCalls, 2);
    expect(published, hasLength(1));
    expect(published.single, same(secondClient));
    expect(secondClient, isNot(same(firstClient)));
    expect(backend.pathOf(firstClient), isNull);
    expect(backend.pathOf(secondClient), RelayPath.relay);
    expect(firstClient.mux.state, DshConnectionState.closed);
  });

  test('reconnect returns false and retires unauthorized client, true for live client', () async {
    final host = (await backend.listHosts()).single;
    final client = await backend.connectHost(host);
    addTearDown(client.close);
    expect(backend.pathOf(client), RelayPath.relay);

    // Normal in-place reconnect on an authorized client returns true.
    expect(backend.reconnect(client), isTrue);
    await client.mux.ready(timeout: const Duration(seconds: 5));

    // Once unauthorized, reconnect returns false and retires/closes the client.
    server.expireActiveGate();
    final unauthFuture = client.mux.states
        .firstWhere((s) => s == DshConnectionState.unauthorized)
        .timeout(const Duration(seconds: 5));
    await server.closeSockets();
    await unauthFuture;

    expect(backend.reconnect(client), isFalse);
    expect(backend.pathOf(client), isNull);
    expect(client.mux.state, DshConnectionState.closed);
  });

  test('probe retires client on 401 so retry re-enters, while non-401 reconnects in place', () async {
    final host = (await backend.listHosts()).single;
    final link = RelayHostLink(
      backend: backend,
      hostId: host.id,
      resolveHost: () async => host,
    );
    addTearDown(link.close);

    final published = <DshClient>[];
    final sub = link.clients.listen(published.add);
    addTearDown(sub.cancel);

    final firstClient = await link.open();
    expect(server.openCalls, 1);
    expect(server.enterCalls, 1);

    // Non-401 (503) health failure: probe returns false and reconnects mux in place.
    server.healthStatusOverride = 503;
    final reconnectingFuture = nextStatus(
      link,
      (s) => s.phase == HostLinkPhase.reconnecting,
      what: '503 -> reconnecting',
    );
    final recoveredFuture = nextStatus(link, (s) => s.isConnected, what: '503 -> recovered');
    expect(await backend.probe(firstClient), isFalse);
    await reconnectingFuture;
    await recoveredFuture;
    expect(server.healthCalls, greaterThanOrEqualTo(1));
    expect(server.openCalls, 1);
    expect(server.enterCalls, 1);
    expect(backend.pathOf(firstClient), RelayPath.relay);
    expect(published, isEmpty);

    // 401 health failure: probe returns false, retires client, and moves link to failed.
    server.healthStatusOverride = null;
    server.expireActiveGate();
    final failedFuture = nextStatus(link, (s) => s.phase == HostLinkPhase.failed, what: '401 probe -> failed');
    expect(await backend.probe(firstClient), isFalse);
    final failedStatus = await failedFuture;
    expect(server.healthCalls, greaterThanOrEqualTo(2));
    expect(failedStatus.error?.kind, HostLinkErrorKind.authFailed);
    expect(backend.pathOf(firstClient), isNull);
    expect(firstClient.mux.state, DshConnectionState.closed);
    expect(server.openCalls, 1);

    // Calling retry re-executes /open + /__mothership/enter and publishes the new client.
    final reconnectedFuture = nextStatus(link, (s) => s.isConnected, what: '401 retry -> connected');
    final nextClientFuture = link.clients.first.timeout(const Duration(seconds: 5));
    link.retry();
    await reconnectedFuture;
    final secondClient = await nextClientFuture;
    expect(server.openCalls, 2);
    expect(server.enterCalls, 2);
    expect(published, hasLength(1));
    expect(published.single, same(secondClient));
    expect(secondClient, isNot(same(firstClient)));
  });
}
