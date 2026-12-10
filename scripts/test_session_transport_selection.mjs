import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { mediaTransportForSession, secureSessionTransport } from '../ui/src/features/app/controllers/sessionTransport.js'

const torPrefs = { networkMode: 'tor', torOnly: true, directNetworkConsent: false }
const directPrefs = { networkMode: 'direct', torOnly: false, directNetworkConsent: true }
const pausedPrefs = { networkMode: 'paused', torOnly: false, directNetworkConsent: false }

// Tor policy is authoritative even if renderer diagnostics are blank or stale.
assert.equal(secureSessionTransport({}, torPrefs), 'tor-onion-tcp')
assert.equal(secureSessionTransport({ transport: 'direct-webrtc' }, torPrefs), 'tor-onion-tcp')
assert.equal(mediaTransportForSession({}, torPrefs), '')
assert.equal(mediaTransportForSession({ transport: 'direct-webrtc' }, torPrefs), '')
assert.equal(mediaTransportForSession({ transport: 'tor-onion-tcp' }, torPrefs), 'onion-media-v1')

// Direct mode may still carry an explicitly selected onion session.
assert.equal(secureSessionTransport({ transport: 'tor-onion-tcp' }, directPrefs), 'tor-onion-tcp')
assert.equal(mediaTransportForSession({ transport: 'tor-onion-tcp' }, directPrefs), 'onion-media-v1')
assert.equal(secureSessionTransport({ transport: 'direct-webrtc' }, directPrefs), 'direct-webrtc')
assert.equal(mediaTransportForSession({ transport: 'direct-webrtc' }, directPrefs), 'direct-webrtc')
assert.equal(secureSessionTransport({}, directPrefs), 'direct-webrtc')
assert.equal(mediaTransportForSession({}, directPrefs), '')

// Paused policy never invents an active transport from stale diagnostics.
assert.equal(secureSessionTransport({ transport: 'tor-onion-tcp' }, pausedPrefs), '')
assert.equal(secureSessionTransport({ transport: 'direct-webrtc' }, pausedPrefs), '')
assert.equal(mediaTransportForSession({ transport: 'direct-webrtc' }, pausedPrefs), '')

// Before preferences are loaded, a known native session can still be used.
assert.equal(secureSessionTransport({ transport: 'tor-onion-tcp' }, {}), 'tor-onion-tcp')
assert.equal(secureSessionTransport({ transport: 'direct-webrtc' }, {}), 'direct-webrtc')

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const mediaSource = fs.readFileSync(path.join(root, 'ui', 'src', 'features', 'app', 'controllers', 'mediaController.js'), 'utf8')
const sessionSource = fs.readFileSync(path.join(root, 'ui', 'src', 'features', 'app', 'controllers', 'sessionController.js'), 'utf8')
const appSource = fs.readFileSync(path.join(root, 'ui', 'src', 'features', 'app', 'AppContainer.jsx'), 'utf8')
assert.match(mediaSource, /request\('getState', \{\}, \{ silent: true, nativeSessionId \}\)[\s\S]*?mediaTransportForSession\(state\.diagnostics, prefs\)/)
assert.match(mediaSource, /stopAllOnionRecorders\(false\)[\s\S]*?type: 'call-end',[\s\S]*?nativeSessionId \}/)
assert.doesNotMatch(`${mediaSource}\n${sessionSource}\n${appSource}`, /diagnostics\.transport === ['"]tor-onion-tcp['"]\s*\?/)

process.stdout.write('Secure-session transport selection regression passed\n')
