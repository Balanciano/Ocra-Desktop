# Ocra two-client connectivity matrix

`TEST_ALL_CLIENT_CONFIGS.bat` launches two isolated packaged Ocra clients for each supported peer-network and traffic-camouflage configuration. Each client has separate Electron user data, protected vault state, downloads, logs, backend session state, and network ports.

The full matrix contains 11 scenarios:

- Paused networking: peer connection creation must be blocked.
- Direct WebRTC with traffic camouflage Off, Balanced, Maximum, Constant, and High Privacy.
- Tor v3 onion TCP with traffic camouflage Off, Balanced, Maximum, Constant, and High Privacy.

A positive configuration does not pass from a socket-open check. Both packaged clients must establish the requested secure transport, authenticate peer identity, complete safety verification, exchange encrypted chat in both directions, complete cryptographically verified file transfer, exercise reverse transfer pause/resume, reject a transfer, exchange call signaling and media keys, exercise key rotation where available, disconnect, and return to paused networking. Direct scenarios also exercise permission-scoped Local Link.

Results are written under `test-results\client-matrix\<run-id>`. The run creates `MATRIX_SUMMARY.json`, `MATRIX_SUMMARY.csv`, and `MATRIX_SUMMARY.md`, plus the per-client reports and diagnostics for every scenario.

`TEST_CLIENT_CONFIGS_QUICK.bat` runs Paused, Direct Balanced, and Tor Balanced. The PowerShell runner also accepts `-NoTor` when the machine must stay offline from Tor, but that option is not a full configuration test.
