# Security scope

The current dependency lockfile updates Electron to 42.11.16, Vite to 6.4.6, and vulnerable transitive packages. Run `npm audit` when preparing a release; advisory results can change. `npm run verify:release` enforces a clean audit together with the executable integration tests described in [RELEASE_READINESS.md](RELEASE_READINESS.md).

The opt-in local messaging API accepts native loopback clients with a launch-specific bearer token. Session IDs are strictly typed, sends require mutual verification, concurrent sends and event subscribers are bounded, and browser-origin requests are rejected. Chat events are exposed only for mutually verified sessions while networking is enabled. The profile's discovery file is a credential readable by programs running as the same operating-system user; it is not a boundary against a compromised local account.

Ocra retains the supplied native security backend, isolated key vault, typed IPC boundary, encrypted state store, and existing protocol formats. The branding changes do not replace these components with simulated encryption.

Networking remains paused during offline setup. Tor mode retains the signed Tor installation checks. Direct mode requires an explicit user selection. Screen capture protection is best effort and does not prevent all capture methods.

The startup repair displays failures instead of silently hiding them. It does not bypass vault isolation, change cryptographic validation, or reset a damaged profile to force startup.

This source has not received an independent security audit. Unit tests and startup tests are evidence for the behaviours they check. They do not establish that the complete app is secure or that every remote connection will succeed.

The Windows portable package retains Electron and JavaScript dependency license files. The native build copies available vcpkg copyright notices into the backend license directory.
