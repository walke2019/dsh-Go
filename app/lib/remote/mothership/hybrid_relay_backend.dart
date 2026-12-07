import 'package:dsh_client/dsh_client.dart';

import '../link_status.dart';
import '../relay/dsh_remote_backend.dart';
import '../relay/relay_backend.dart';
import '../secret_store.dart';
import 'mothership_relay_backend.dart';

/// Auto-detecting [RelayBackend] that transparently routes custom AIWUK
/// Mothership servers to [MothershipRelayBackend] while leaving upstream
/// `ds-harness-remote` servers handled by [DshRemoteRelayBackend].
class HybridRelayBackend implements RelayBackend, RelayNetworkBackend {
  HybridRelayBackend({
    required DshRemoteRelayBackend dshRemote,
    required SecretStore secrets,
    String? customServerUrl,
  }) : _dshRemote = dshRemote,
       _mothership = customServerUrl == null
           ? null
           : MothershipRelayBackend(secrets: secrets, serverOrigin: customServerUrl),
       _customServerUrl = customServerUrl;

  final DshRemoteRelayBackend _dshRemote;
  final MothershipRelayBackend? _mothership;
  final String? _customServerUrl;
  bool? _isMothership;

  Future<RelayBackend> _resolve() async {
    final ms = _mothership;
    final origin = _customServerUrl;
    if (ms == null || origin == null) return _dshRemote;
    if (_isMothership != null) return _isMothership! ? ms : _dshRemote;
    if (await ms.hasStoredSession()) {
      _isMothership = true;
      return ms;
    }
    final detected = await MothershipRelayBackend.isMothershipOrigin(origin);
    _isMothership = detected;
    return detected ? ms : _dshRemote;
  }

  /// Completes a Mothership TOTP sign-in challenge.
  Future<RelayUser> verifyMothershipTotp(String challenge, String code) async {
    final ms = _mothership;
    if (ms == null) {
      throw const HostLinkError(HostLinkErrorKind.unavailable, 'Mothership server is not selected');
    }
    _isMothership = true;
    return ms.verifyTotp(challenge, code);
  }

  @override
  bool get available => _dshRemote.available;

  @override
  String get serverLabel => _dshRemote.serverLabel;

  @override
  Future<RelayUser?> currentUser() async => (await _resolve()).currentUser();

  @override
  Future<List<RelayAuthProvider>> loginProviders() async => (await _resolve()).loginProviders();

  @override
  Future<RelayLoginSession> login({String? providerId}) async => (await _resolve()).login(providerId: providerId);

  @override
  Future<RelayUser> loginWithPassword(String email, String password) async =>
      (await _resolve()).loginWithPassword(email, password);

  @override
  Future<void> logout() async {
    await (await _resolve()).logout();
  }

  @override
  Future<List<RelayHost>> listHosts({bool refresh = false}) async =>
      (await _resolve()).listHosts(refresh: refresh);

  @override
  void approveHost(RelayHost host) {
    if (_isMothership == true) {
      _mothership?.approveHost(host);
    } else {
      _dshRemote.approveHost(host);
    }
  }

  @override
  Future<void> forgetHost(RelayHost host) async => (await _resolve()).forgetHost(host);

  @override
  bool reconnect(DshClient client) {
    if (_mothership?.reconnect(client) == true) return true;
    return _dshRemote.reconnect(client);
  }

  @override
  Future<bool> probe(DshClient client) async {
    if (_mothership?.pathOf(client) != null) {
      return _mothership!.probe(client);
    }
    return _dshRemote.probe(client);
  }

  @override
  RelayPath? pathOf(DshClient client) => _mothership?.pathOf(client) ?? _dshRemote.pathOf(client);

  @override
  Future<DshClient> connectHost(RelayHost host, {RelayStateCallback? onState}) async =>
      (await _resolve()).connectHost(host, onState: onState);

  @override
  RemoteNetworkStatus? networkOf(DshClient client) =>
      _mothership?.pathOf(client) != null ? null : _dshRemote.networkOf(client);

  @override
  Future<RemoteNetworkStatus?> inspectNetwork(DshClient client) async =>
      _mothership?.pathOf(client) != null ? null : _dshRemote.inspectNetwork(client);

  Future<void> close() async {
    await _mothership?.close();
    await _dshRemote.close();
  }
}
