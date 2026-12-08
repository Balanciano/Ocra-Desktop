# Release candidate verification

Use `npm run verify:release` to run source and protocol regressions, build the production renderer, test the sandboxed Electron preload, exercise real desktop setup/navigation/layouts, run two native clients, decode encrypted audio/video between production renderers, exercise the group mesh media fixture, and query npm advisories. The command fails if any check fails. Its report is saved to `test-results/release-readiness/report.json`, including hashes of the lockfile, UI entry point, and tested native binaries.

`npm run dist:win` runs that gate before creating a portable Windows ZIP. Packaging rejects a missing, failed, or stale verification fingerprint covering source, build assets, lockfile, runtime version, and native executables. It then launches the packaged runtime with an isolated offline profile to verify the native backend, encrypted state, preload, setup screen, and assets. The package includes the local messaging API documentation and Node SDK.

## What the native integration test establishes

`npm run test:native-live` starts two real native processes with separate disposable profiles. It checks matching safety codes, rejection of unverified chat, mutual verification, encrypted messages and delivery receipts in both directions, 8 MiB byte-for-byte SHA-256-verified file transfers in both directions, matching directional call keys, refusal to derive media keys before call activation, a TCP echo round trip through an explicitly mounted Local Link, revocation, and disconnect.

This test uses direct connections on one computer with traffic camouflage explicitly disabled in test profiles. It never changes the user's saved profiles or privacy settings.

## Remaining release qualifications

- The 1.0.63 backend and vault were rebuilt from source with cached Visual Studio/vcpkg dependencies and passed seven native CTests. This is not an independently reproducible-build audit.
- Verify real two-machine NAT traversal and reconnect behavior on the intended networks, including Tor and each supported privacy profile.
- Automated media evidence uses synthetic microphone/camera inputs and a fixture app window; group mailbox delivery and key derivation are fixtures in the mesh-media test. Verify physical devices, system audio, live group mailbox services, remote-device playback, larger transfers, and long-running sessions on supported hardware.
- Portable packages are unsigned unless separately signed through the release owner's signing infrastructure.
- A clean dependency advisory audit and passing tests do not establish an independent security audit of the application or its cryptographic protocol.

These qualifications prevent describing the candidate as an audited, fully production-certified release. They should remain visible in release notes until the corresponding evidence is available.
