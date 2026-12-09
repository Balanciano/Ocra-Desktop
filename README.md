<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/public/logo-dark.png">
    <img src="ui/public/logo-light.png" width="112" alt="Ocra logo">
  </picture>
</p>

<h1 align="center">Ocra</h1>

<p align="center">A Windows desktop app for private messaging, calls, and file sharing.</p>

[**Download for Windows x64**](../../releases/latest) · [Security](SECURITY.md) · [Verification results](COMMUNICATION_VERIFICATION.md)

[Third-party licenses and corresponding source for Windows](THIRD_PARTY_NOTICES.md)

## What Ocra does

Ocra lets two people exchange encrypted messages and files and make voice or video calls. To start a live conversation, share a connection invitation with someone you trust and compare the safety codes shown on both devices.

- **Messaging.** Reply, react, edit your messages, and search within a conversation. Local pins help you find important messages again.
- **Calls.** Use voice, video, screen sharing, or push-to-talk. Call details show the active transport and available quality metrics.
- **File sharing.** Review an incoming offer before accepting. Ocra verifies completed transfers with SHA-256 and supports retrying interrupted transfers.
- **Connection modes.** Choose a Tor onion connection or a direct WebRTC connection. You can pause networking and browse the workspace offline.

## A first look

These screenshots come from a fresh, offline test profile with no saved connections or messages.

### Messages

The empty Messages workspace after first-run setup. Use the compose button or **Add a connection** to begin.

![Ocra Messages workspace offline with an empty conversation list](docs/screenshots/fresh-messages.png)

### More tools

**More** in the navigation rail opens Diagnostics, Network privacy, and Security.

![Ocra's More menu open in the empty Messages workspace](docs/screenshots/fresh-more-menu.png)

### Settings

Settings groups options by category and provides a search box for finding a specific control.

![Ocra Settings in a fresh offline profile](docs/screenshots/fresh-settings.png)

## Getting started

1. Open [GitHub Releases](../../releases), download the Windows x64 **setup `.exe`**, and run it. A fresh installation defaults to `%LOCALAPPDATA%\Ocra`. The installer is unsigned.
2. Choose a display name and networking mode during setup. Choose **Paused** if you want to explore offline.
3. To connect, enable networking, select **Add a connection**, and follow the prompts to create or join an invitation. Compare safety codes with the other person before continuing.

To update from the Windows app, open **Settings → Updates** and select **Check for updates**. If a newer stable release is available, select **Install**. Ocra saves Windows setup in the current installation folder, checks its SHA-256 against GitHub, and opens it. Setup defaults to upgrading that installation in place. Update requests use your selected Tor or direct route and are disabled while networking is paused.

<details>
<summary>See the first-run setup screen</summary>

![Ocra first-run setup with an empty username field](docs/screenshots/setup-identity.png)

</details>

## Build from source

The Windows build requires Node.js, Git, CMake, and a Visual Studio C++ toolchain. The build script uses pinned vcpkg dependencies for the native backend.

```powershell
npm run build:windows
npm start
```

Run `npm run check` for repository regressions. Use `npm run verify:release` before packaging a build.

## Project documentation

- [Security model and reporting](SECURITY.md)
- [Connection, call, and file-transfer verification](COMMUNICATION_VERIFICATION.md)
- [Release readiness and test limits](RELEASE_READINESS.md)
- [Local messaging API and SDK](LOCAL_API.md)
- [Accessibility](ACCESSIBILITY.md)
- [MIT license](LICENSE)
