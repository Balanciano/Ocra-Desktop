# Ocra local messaging API

Ocra can serve as a local messaging bridge for other native programs. It uses the desktop app's current encrypted peer sessions and respects the selected network mode. Establish a connection and verify the safety code on both devices in the app first.

## Enable

From PowerShell in the project directory:

```powershell
$env:OCRA_LOCAL_API = '1'
npm start
```

The API binds exclusively to `127.0.0.1` on a dynamically assigned port. Set `OCRA_LOCAL_API_PORT` for a fixed port. The running app writes `local-api.json` into its profile directory, normally `%APPDATA%\Ocra`. It contains `url`, `token`, and `pid`. Each launch creates a new 256-bit token; graceful shutdown removes the discovery file. Treat this file as a credential: programs running as your Windows user can read it. The API is disabled unless explicitly enabled through the environment. Close an already running Ocra instance before enabling it.

## Node.js SDK (Node 22+)

```js
import path from 'node:path';
import { OcraClient } from './sdk/ocra.mjs';
const ocra = await OcraClient.fromFile(path.join(process.env.APPDATA, 'Ocra', 'local-api.json'));
console.log(await ocra.status());
await ocra.send('Hello from my application');
for await (const { event, data } of ocra.events()) {
  if (event === 'chatEvent' && data.direction === 'incoming') console.log(data);
}
```

Pass an AbortController signal to `events({ signal })` to cancel. Start the event subscription before sending when you need receipts. Streams are live only: there is no replay or message-history API. A disconnected subscriber must resubscribe. A successful send response means the native backend accepted the message; use receipt events to observe delivery. Applications can encode their own versioned JSON messages in `text` (maximum 16,000 UTF-16 code units). These appear in the chat UI as ordinary messages.

## HTTP contract

All requests require `Authorization: Bearer <token>`. JSON responses disable caching. Browser-origin requests are rejected and CORS is not enabled.

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/v1/status` | API version, backend status, network mode, and session IDs with mutual-verification status |
| POST | `/v1/messages` | JSON `{ "text": "hello", "sessionId": "primary" }`; session ID is optional |
| GET | `/v1/events` | Server-sent events: `chatEvent`, `disconnected`, `nativeSessionClosed`; 15-second heartbeat |

The primary desktop conversation uses `primary`. Other already-established native sessions use the IDs returned by status. The API does not establish sessions or approve trust automatically. Sending fails while paused, locked, recovering, offline, or unverified. Requests are bounded to 64 KiB; there can be eight pending sends and sixteen event subscribers. Slow consumers are disconnected. The token grants access to chat events across the app's active sessions; distribute it only to trusted local programs.

## Proxy local services

Open **Local Links**, create a TCP or UDP service profile, then offer it to a verified peer. The peer accepts it in Ocra and uses the displayed local address and port from their program. Existing capability expiration, peer binding, bandwidth limits, user-presence approval, and Tor restrictions remain enforced. The HTTP API deliberately exposes no arbitrary native commands, filesystem paths, trust bypass, or tunnel-approval endpoint. Ocra is a messaging and service tunnel application; it does not provide a system-wide VPN or general SOCKS proxy.

## Verification

`node scripts/test_local_messaging_api.mjs` exercises real loopback HTTP, authentication, validation, SDK sends, SSE events, and shutdown with an injected transport. This is separate from a two-device native encrypted-session test, which still requires running both desktop clients.
