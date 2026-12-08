import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import { deflateRawSync, inflateRawSync } from 'node:zlib'
import { createDhtIdentity, lookupDhtValue, parseDhtMagnet, publishDhtValue } from './dhtRendezvous.mjs'
import { deriveNostrAuthorPrivateKey, deriveRendezvousCapability, getNostrPublicKey, signNostrEvent, verifyNostrEvent } from './nostrCrypto.mjs'
import { createPolicyWebSocket, validateNostrRelay } from './torNetwork.mjs'
import { sanitizeBootstrapAbusePolicy } from './bootstrapAbuseGuard.mjs'
import { decodeProtocolMessage, encodeProtocolMessage } from './protocolSerialization.mjs'

const nostrKind = 1081
const legacyNostrKind = 30080
const maximumRelayMessageBytes = 512 * 1024
const maximumPlainEventBytes = 384 * 1024
const maximumTextCodeUnits = 4000
const maximumEventsPerSync = 256
const maximumDhtSnapshotBytes = 80 * 1024
const maximumDhtEvents = 96
const defaultExpirySeconds = 900
const vaultHandlePattern = /^gpqvault:v1:[0-9a-f]{64}$/

function normalizeFingerprint(value) {
  return String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256)
}

function normalizeGroupMediaTransport(value) {
  if (value === 'tor-onion-mesh-v1') return 'tor-onion-mesh-v1'
  if (value === 'nostr-dht-stream-v1') return 'nostr-dht-stream-v1'
  if (value === 'gpq-media-relay-v1') return 'gpq-media-relay-v1'
  return 'direct-webrtc-mesh-v1'
}

function normalizeGroupCallPrivacy(value) {
  const profile = value?.privacyProfile
  if (!profile) return {}
  const version = Number(profile.version)
  const recordBytes = Number(profile.recordBytes)
  const intervalMs = Number(profile.intervalMs)
  const lifecycleEpochMs = Number(profile.lifecycleEpochMs)
  const privacyEpoch = Number(value.privacyEpoch)
  if (![65536, 262144, 1048576].includes(recordBytes) || ![50, 100, 250, 500].includes(intervalMs) || ![1000, 2000, 4000].includes(lifecycleEpochMs) || !Number.isSafeInteger(privacyEpoch) || privacyEpoch < 0) throw new Error('The high-privacy group-call profile is invalid')
  if (version === 1) {
    if (profile.senderEpochProtocol !== 'GPQ-GroupSenderEpoch/1') throw new Error('The high-privacy onion group-call sender epoch is invalid')
    return { privacyProfile: { version: 1, recordBytes, intervalMs, lifecycleEpochMs, senderEpochProtocol: 'GPQ-GroupSenderEpoch/1' }, privacyEpoch }
  }
  if (version === 2) {
    const relayMode = profile.relayMode === 'split-trust' ? 'split-trust' : profile.relayMode === 'one-relay' ? 'one-relay' : ''
    const batchSlots = Number(profile.batchSlots)
    const identifierRotationEpochs = Number(profile.identifierRotationEpochs)
    if (profile.senderEpochProtocol !== 'GPQ-RelaySenderEpoch/2' || !relayMode || !Number.isSafeInteger(batchSlots) || batchSlots < 2 || batchSlots > 16 || !Number.isSafeInteger(identifierRotationEpochs) || identifierRotationEpochs < 1 || identifierRotationEpochs > 16) throw new Error('The scalable high-privacy relay profile is invalid')
    return { privacyProfile: { version: 2, recordBytes, intervalMs, lifecycleEpochMs, senderEpochProtocol: 'GPQ-RelaySenderEpoch/2', relayMode, batchSlots, identifierRotationEpochs }, privacyEpoch }
  }
  throw new Error('The high-privacy group-call profile version is unsupported')
}

function normalizeUuid(value) {
  const text = String(value || '').toLowerCase()
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text) ? text : ''
}

function normalizeSizedBase64Url(value, expectedBytes) {
  const text = String(value || '')
  if (!text || !/^[A-Za-z0-9_-]+$/.test(text)) return ''
  const bytes = Buffer.from(text, 'base64url')
  const valid = bytes.length === expectedBytes && bytes.toString('base64url') === text
  bytes.fill(0)
  return valid ? text : ''
}

function normalizeWrappedBootstrapKemPrivateKey(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Number(value.version) !== 1 || !['AES-256-GCM', 'AES-256-GCM-HKDF-SHA256'].includes(String(value.suite || ''))) return null
  const nonce = normalizeSizedBase64Url(value.nonce, 12)
  const ciphertext = normalizeSizedBase64Url(value.ciphertext, 2400)
  const tag = normalizeSizedBase64Url(value.tag, 16)
  if (!nonce || !ciphertext || !tag) return null
  return { version: 1, suite: String(value.suite), nonce, ciphertext, tag }
}

function capabilityBuffer(value) {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('The mailbox capability is invalid')
  const buffer = Buffer.from(text, 'base64url')
  if (buffer.length !== 32 || buffer.toString('base64url') !== text) {
    buffer.fill(0)
    throw new Error('The mailbox capability is invalid')
  }
  return buffer
}

function mailboxTopic(capabilityValue, scopeValue) {
  const capability = capabilityBuffer(capabilityValue)
  const scope = String(scopeValue || '').slice(0, 512)
  const topic = createHmac('sha256', capability).update('GooglePQShare/Mailbox/topic/v1\0', 'utf8').update(scope, 'utf8').digest('hex')
  capability.fill(0)
  return topic
}

function mailboxKey(capabilityValue, scopeValue) {
  const capability = capabilityBuffer(capabilityValue)
  const scope = String(scopeValue || '').slice(0, 512)
  const key = createHmac('sha256', capability).update('GooglePQShare/Mailbox/key/v1\0', 'utf8').update(scope, 'utf8').digest()
  capability.fill(0)
  return key
}

function protocolMetadata(value = {}) {
  return { sequence: Number(value.sequence ?? value.keyVersion ?? value.routeVersion ?? 0), createdAt: Number(value.sentAt ?? 0), expiresAt: Number(value.expiresAt ?? 0), replayId: value.id }
}

function seal(key, value, aad, messageName = 'mailbox_event') {
  const clear = encodeProtocolMessage(messageName, value, protocolMetadata(value))
  if (!clear.length || clear.length > maximumPlainEventBytes) {
    clear.fill(0)
    throw new Error('The encrypted mailbox event exceeds its size limit')
  }
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
  const tag = cipher.getAuthTag()
  clear.fill(0)
  return { nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url') }
}

function open(key, value, aad, messageName = 'mailbox_event') {
  const nonce = Buffer.isBuffer(value?.nonce) ? Buffer.from(value.nonce) : Buffer.from(String(value?.nonce || ''), 'base64url')
  const ciphertext = Buffer.isBuffer(value?.ciphertext) ? Buffer.from(value.ciphertext) : Buffer.from(String(value?.ciphertext || ''), 'base64url')
  const tag = Buffer.isBuffer(value?.tag) ? Buffer.from(value.tag) : Buffer.from(String(value?.tag || ''), 'base64url')
  if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > maximumPlainEventBytes + 32) throw new Error('The encrypted mailbox envelope is malformed')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(tag)
  const clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  try {
    return decodeProtocolMessage(messageName, clear).body
  } finally {
    clear.fill(0)
    nonce.fill(0)
    ciphertext.fill(0)
    tag.fill(0)
  }
}

function sanitizeRelays(value, policy = { mode: 'direct' }) {
  const result = []
  for (const item of Array.isArray(value) ? value.slice(0, 8) : []) {
    try { result.push(validateNostrRelay(item, policy)) } catch {}
  }
  return [...new Set(result)]
}

function boundedRelayText(value) {
  const text = typeof value === 'string' ? value : String(value || '')
  if (Buffer.byteLength(text, 'utf8') > maximumRelayMessageBytes) throw new Error('The Nostr mailbox response exceeded its safety bound')
  return text
}

async function publishRelay(relayValue, event, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumRelayMessageBytes })
    let settled = false
    const finish = (ok, detail) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.close() } catch {}
      if (ok) resolve({ relay, detail: String(detail || '').slice(0, 240) })
      else reject(new Error(String(detail || 'The Nostr mailbox relay rejected the event').slice(0, 240)))
    }
    const timer = setTimeout(() => finish(false, 'Timed out while publishing the mailbox event'), 10000)
    socket.onopen = () => socket.send(JSON.stringify(['EVENT', event]))
    socket.onerror = () => finish(false, 'The Nostr mailbox relay connection failed')
    socket.onmessage = message => {
      try {
        const value = JSON.parse(boundedRelayText(message.data))
        if (Array.isArray(value) && value[0] === 'OK' && value[1] === event.id) finish(Boolean(value[2]), value[3])
        else if (Array.isArray(value) && value[0] === 'NOTICE') finish(false, value[1])
      } catch (error) {
        finish(false, error.message)
      }
    }
  })
}

async function queryRelay(relayValue, topic, authors, since, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumRelayMessageBytes })
    const subscription = randomBytes(8).toString('hex')
    const events = []
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.send(JSON.stringify(['CLOSE', subscription])); socket.close() } catch {}
      if (error) reject(error)
      else resolve({ relay, events })
    }
    const timer = setTimeout(() => finish(), 9000)
    socket.onopen = () => {
      const filter = { kinds: [nostrKind, legacyNostrKind], '#d': [topic], limit: maximumEventsPerSync }
      if (authors.length) filter.authors = authors
      if (Number.isFinite(since) && since > 0) filter.since = Math.floor(since)
      socket.send(JSON.stringify(['REQ', subscription, filter]))
    }
    socket.onerror = () => finish(new Error('The Nostr mailbox query failed'))
    socket.onmessage = message => {
      try {
        const value = JSON.parse(boundedRelayText(message.data))
        if (!Array.isArray(value)) return
        if (value[0] === 'EVENT' && value[1] === subscription && value[2] && events.length < maximumEventsPerSync) events.push(value[2])
        if (value[0] === 'EOSE' && value[1] === subscription) finish()
        if (value[0] === 'CLOSED' && value[1] === subscription) finish(new Error(String(value[2] || 'The relay closed the mailbox query')))
      } catch {}
    }
  })
}

function normalizeMailboxEvent(value, expected = {}) {
  const kind = String(value?.kind || '')
  if (!['message', 'file', 'delete', 'receipt', 'group_key', 'group_key_ack', 'group_removed', 'group_routes', 'group_routes_ack', 'group_call_invite', 'group_call_presence', 'group_media_sender_key', 'group_call_signal', 'group_call_leave', 'group_call_end', 'group_call_state', 'group_bootstrap_announce', 'group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(kind)) throw new Error('The mailbox event kind is unsupported')
  const id = normalizeUuid(value.id)
  if (!id) throw new Error('The mailbox event identifier is invalid')
  const sentAt = Number(value.sentAt)
  const expiresAt = Number(value.expiresAt)
  const now = Date.now()
  const durableControlEvent = ['group_bootstrap_announce', 'group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(kind)
  const maximumAge = durableControlEvent ? 30 * 24 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000
  const maximumLifetime = durableControlEvent ? 30 * 24 * 60 * 60 * 1000 : 24 * 60 * 60 * 1000
  if (!Number.isFinite(sentAt) || sentAt < now - maximumAge || sentAt > now + 5 * 60 * 1000) throw new Error('The mailbox event timestamp is invalid')
  if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt > sentAt + maximumLifetime) throw new Error('The mailbox event has expired or has an invalid lifetime')
  const senderFingerprint = normalizeFingerprint(value.senderFingerprint)
  if (expected.senderFingerprint && senderFingerprint !== normalizeFingerprint(expected.senderFingerprint)) throw new Error('The mailbox sender fingerprint does not match the saved identity')
  const groupId = value.groupId ? normalizeUuid(value.groupId) : ''
  if (expected.groupId && groupId !== normalizeUuid(expected.groupId)) throw new Error('The mailbox group identifier does not match')
  const base = { version: 1, id, kind, sentAt, expiresAt, senderFingerprint, groupId }
  if (kind === 'message') {
    const text = String(value.text || '').trim()
    if (!text || text.length > maximumTextCodeUnits) throw new Error('The mailbox message is empty or too long')
    return { ...base, text, replyTo: normalizeUuid(value.replyTo) }
  }
  if (kind === 'file') {
    const name = String(value.name || '').replace(/[\/:*?"<>|\0-\x1f]/g, '_').trim().slice(0, 180)
    const mime = String(value.mime || 'application/octet-stream').slice(0, 128)
    const size = Number(value.size)
    const sha256 = String(value.sha256 || '').toLowerCase()
    if (!name || !Number.isSafeInteger(size) || size < 1 || !/^[0-9a-f]{64}$/.test(sha256)) throw new Error('The mailbox file metadata is invalid')
    const data = String(value.data || '')
    if (data) {
      const decoded = Buffer.from(data, 'base64url')
      if (!decoded.length || decoded.length > 256 * 1024 || decoded.toString('base64url') !== data || size !== decoded.length) {
        decoded.fill(0)
        throw new Error('The legacy embedded mailbox file is invalid or exceeds 256 KiB')
      }
      const actual = createHash('sha256').update(decoded).digest('hex')
      decoded.fill(0)
      if (actual !== sha256) throw new Error('The mailbox file failed its SHA-256 check')
      return { ...base, name, mime, size, sha256, data, objectId: id, dataTransports: { legacy: true } }
    }
    const objectId = normalizeUuid(value.objectId || id)
    const source = value.dataTransports && typeof value.dataTransports === 'object' ? value.dataTransports : {}
    const dataTransports = {
      nostr: source.nostr === true || source.nostr?.version === 1,
      dht: source.dht === true || source.dht?.version === 1,
      protocol: 'GPQ-FullData/1'
    }
    if (!objectId || (!dataTransports.nostr && !dataTransports.dht)) throw new Error('The mailbox file has no authenticated full-data route')
    return { ...base, name, mime, size, sha256, objectId, dataTransports }
  }
  if (kind === 'delete') {
    const targetId = normalizeUuid(value.targetId)
    if (!targetId) throw new Error('The mailbox deletion target is invalid')
    return { ...base, targetId, deleteKind: ['message', 'file'].includes(value.deleteKind) ? value.deleteKind : 'message' }
  }
  if (kind === 'group_key') {
    if (!groupId) throw new Error('The group-key event has no valid group identifier')
    const groupSecret = String(value.groupSecret || '').trim()
    const secret = capabilityBuffer(groupSecret)
    secret.fill(0)
    const keyVersion = Number(value.keyVersion)
    if (!Number.isSafeInteger(keyVersion) || keyVersion < 2 || keyVersion > 1_000_000) throw new Error('The group-key version is invalid')
    const removedFingerprint = normalizeFingerprint(value.removedFingerprint)
    const memberFingerprints = [...new Set((Array.isArray(value.memberFingerprints) ? value.memberFingerprints : []).map(normalizeFingerprint).filter(Boolean))].slice(0, 32)
    if (!memberFingerprints.length) throw new Error('The group-key event has no approved member roster')
    return { ...base, groupSecret, keyVersion, removedFingerprint, memberFingerprints }
  }
  if (kind === 'group_key_ack') {
    if (!groupId) throw new Error('The group-key acknowledgement has no valid group identifier')
    const keyVersion = Number(value.keyVersion)
    if (!Number.isSafeInteger(keyVersion) || keyVersion < 2 || keyVersion > 1_000_000) throw new Error('The group-key acknowledgement version is invalid')
    return { ...base, keyVersion }
  }
  if (kind === 'group_removed') {
    if (!groupId) throw new Error('The group-removal event has no valid group identifier')
    const keyVersion = Number(value.keyVersion)
    if (!Number.isSafeInteger(keyVersion) || keyVersion < 1 || keyVersion > 1_000_000) throw new Error('The group-removal version is invalid')
    return { ...base, keyVersion }
  }
  if (kind === 'group_routes') {
    if (!groupId) throw new Error('The group-route bundle has no valid group identifier')
    const keyVersion = Number(value.keyVersion)
    const routeVersion = Number(value.routeVersion)
    const bundleId = normalizeUuid(value.bundleId)
    if (!bundleId || !Number.isSafeInteger(keyVersion) || keyVersion < 1 || keyVersion > 1_000_000 || !Number.isSafeInteger(routeVersion) || routeVersion < 1 || routeVersion > 1_000_000) throw new Error('The group-route bundle version is invalid')
    const members = []
    const seen = new Set()
    for (const item of Array.isArray(value.members) ? value.members.slice(0, 32) : []) {
      const fingerprint = normalizeFingerprint(item?.fingerprint)
      const nostrPubkey = String(item?.mailboxNostrPubkey || '').toLowerCase()
      const mailboxMagnetDht = String(item?.mailboxMagnetDht || '').trim()
      if (!fingerprint || seen.has(fingerprint) || !/^[0-9a-f]{64}$/.test(nostrPubkey) || !mailboxMagnetDht) throw new Error('The group-route bundle contains an invalid member route')
      const parsed = parseDhtMagnet(mailboxMagnetDht)
      try {
        members.push({ fingerprint, mailboxNostrPubkey: nostrPubkey, mailboxMagnetDht })
        seen.add(fingerprint)
      } finally {
        parsed.publicKey?.fill(0)
        parsed.baseSalt?.fill(0)
        parsed.capability?.fill(0)
        parsed.target?.fill(0)
      }
    }
    if (!members.length) throw new Error('The group-route bundle is empty')
    return { ...base, keyVersion, routeVersion, bundleId, members }
  }
  if (kind === 'group_routes_ack') {
    if (!groupId) throw new Error('The group-route acknowledgement has no valid group identifier')
    const keyVersion = Number(value.keyVersion)
    const routeVersion = Number(value.routeVersion)
    const bundleId = normalizeUuid(value.bundleId)
    if (!bundleId || !Number.isSafeInteger(keyVersion) || keyVersion < 1 || keyVersion > 1_000_000 || !Number.isSafeInteger(routeVersion) || routeVersion < 1 || routeVersion > 1_000_000) throw new Error('The group-route acknowledgement is invalid')
    return { ...base, keyVersion, routeVersion, bundleId }
  }
  if (kind === 'group_call_invite' || kind === 'group_call_presence') {
    const privacy = normalizeGroupCallPrivacy(value)
    if (!groupId) throw new Error('The group-call event has no valid group identifier')
    const callId = normalizeUuid(value.callId)
    const mode = value.mode === 'video' ? 'video' : 'voice'
    const keyVersion = Number(value.keyVersion)
    if (!callId || !Number.isSafeInteger(keyVersion) || keyVersion < 1 || keyVersion > 1_000_000) throw new Error('The group-call identity or key version is invalid')
    const transport = normalizeGroupMediaTransport(value.transport)
    const mediaSuite = transport === 'tor-onion-mesh-v1' ? 'GPQ-AEAD/3-group-onion' : transport === 'nostr-dht-stream-v1' ? 'GPQ-FullData/1-group-relay' : transport === 'gpq-media-relay-v1' ? privacy.privacyProfile?.version === 2 ? 'GPQ-HighPrivacyRelay/2-AES-256-GCM' : 'GPQ-MediaRelay/1-AES-256-GCM' : 'GPQ-Media/2-group'
    const mediaTypes = transport === 'direct-webrtc-mesh-v1' ? [] : [...new Set((Array.isArray(value.mediaTypes) ? value.mediaTypes : []).map(item => String(item || '')).filter(item => /^(audio|video)\/(webm|ogg)(;codecs=[A-Za-z0-9._,+-]+)?$/.test(item)))].slice(0, 16)
    if (transport !== 'direct-webrtc-mesh-v1' && !mediaTypes.some(item => item.startsWith(mode === 'video' ? 'video/' : 'audio/'))) throw new Error('The group-call media capabilities cannot carry the requested mode')
    if (transport === 'gpq-media-relay-v1') {
      if (!mediaTypes.some(item => item.startsWith('audio/')) || !mediaTypes.some(item => item.startsWith('video/'))) throw new Error('The scalable media-relay capabilities require compatible audio and video codecs')
      const relaySetHash = normalizeSizedBase64Url(value.relaySetHash, 32)
      if (!relaySetHash || value.mediaSuite !== mediaSuite) throw new Error('The scalable media-relay invitation is not bound to the committed relay set')
      return { ...base, callId, mode, keyVersion, transport, mediaSuite, mediaTypes, relaySetHash, ...privacy }
    }
    return { ...base, callId, mode, keyVersion, transport, mediaSuite, mediaTypes, ...privacy }
  }
  if (kind === 'group_media_sender_key') {
    if (!groupId) throw new Error('The group sender-key event has no valid group identifier')
    const callId = normalizeUuid(value.callId)
    const keyVersion = Number(value.keyVersion)
    const senderKeyId = Number(value.senderKeyId)
    const senderKey = normalizeSizedBase64Url(value.senderKey, 32)
    if (!callId || value.transport !== 'gpq-media-relay-v1' || !Number.isSafeInteger(keyVersion) || keyVersion < 1 || keyVersion > 1_000_000 || !Number.isSafeInteger(senderKeyId) || senderKeyId < 1 || senderKeyId > 0xffffffff || !senderKey) throw new Error('The scalable media sender-key event is invalid')
    return { ...base, callId, keyVersion, transport: 'gpq-media-relay-v1', senderKeyId, senderKey, initial: Boolean(value.initial) }
  }
  if (kind === 'group_call_signal') {
    const privacy = normalizeGroupCallPrivacy(value)
    if (!groupId) throw new Error('The group-call signal has no valid group identifier')
    const callId = normalizeUuid(value.callId)
    const targetFingerprint = normalizeFingerprint(value.targetFingerprint)
    const transport = value.transport === 'tor-onion-mesh-v1' ? 'tor-onion-mesh-v1' : 'direct-webrtc-mesh-v1'
    if (transport === 'tor-onion-mesh-v1') {
      const onionInvite = String(value.onionInvite || '')
      const mediaTypes = [...new Set((Array.isArray(value.mediaTypes) ? value.mediaTypes : []).map(item => String(item || '')).filter(item => /^(audio|video)\/(webm|ogg)(;codecs=[A-Za-z0-9._,+-]+)?$/.test(item)))].slice(0, 16)
      if (!callId || !targetFingerprint || value.signalType !== 'onion-route' || !onionInvite.startsWith('GPQO2:') || Buffer.byteLength(onionInvite, 'utf8') > 65536 || !mediaTypes.length) throw new Error('The Tor group-call route is malformed or too large')
      return { ...base, callId, targetFingerprint, signalType: 'onion-route', onionInvite, transport, mediaSuite: 'GPQ-AEAD/3-group-onion', mediaTypes, ...privacy }
    }
    const signalType = ['offer', 'answer'].includes(value.signalType) ? value.signalType : ''
    const sdp = String(value.sdp || '')
    if (!callId || !targetFingerprint || !signalType || !sdp || Buffer.byteLength(sdp, 'utf8') > 128 * 1024) throw new Error('The group-call signal is malformed or too large')
    return { ...base, callId, targetFingerprint, signalType, sdp, transport, mediaSuite: 'GPQ-Media/2-group', ...privacy }
  }
  if (kind === 'group_call_leave' || kind === 'group_call_end') {
    const privacy = normalizeGroupCallPrivacy(value)
    if (!groupId) throw new Error('The group-call termination event has no valid group identifier')
    const callId = normalizeUuid(value.callId)
    if (!callId) throw new Error('The group-call identifier is invalid')
    return { ...base, callId, transport: normalizeGroupMediaTransport(value.transport), ...privacy }
  }
  if (kind === 'group_call_state') {
    const privacy = normalizeGroupCallPrivacy(value)
    if (!groupId) throw new Error('The group-call state event has no valid group identifier')
    const callId = normalizeUuid(value.callId)
    if (!callId) throw new Error('The group-call identifier is invalid')
    return { ...base, callId, transport: normalizeGroupMediaTransport(value.transport), muted: Boolean(value.muted), camera: Boolean(value.camera), screen: Boolean(value.screen), ...privacy }
  }
  if (kind === 'group_bootstrap_announce') {
    if (!groupId) throw new Error('The group-bootstrap announcement has no valid group identifier')
    const bootstrapPubkey = String(value.bootstrapPubkey || '').toLowerCase()
    if (!/^[0-9a-f]{64}$/.test(bootstrapPubkey)) throw new Error('The group-bootstrap public key is invalid')
    const bootstrapKemPublicKey = normalizeSizedBase64Url(value.bootstrapKemPublicKey, 1184)
    const bootstrapKemPrivateKey = normalizeSizedBase64Url(value.bootstrapKemPrivateKey, 2400)
    const bootstrapKemPrivateKeyWrapped = normalizeWrappedBootstrapKemPrivateKey(value.bootstrapKemPrivateKeyWrapped)
    if (!bootstrapKemPublicKey || (!bootstrapKemPrivateKey && !bootstrapKemPrivateKeyWrapped)) throw new Error('The group-bootstrap ML-KEM-768 key pair is invalid')
    const bootstrapCapability = String(value.bootstrapCapability || '')
    const bootstrapCapabilityId = String(value.bootstrapCapabilityId || '')
    if (!/^[A-Za-z0-9_-]{43}$/.test(bootstrapCapability) || !/^[A-Za-z0-9_-]{22}$/.test(bootstrapCapabilityId)) throw new Error('The group-bootstrap single-use capability is invalid')
    const bootstrapAbusePolicy = sanitizeBootstrapAbusePolicy(value.bootstrapAbusePolicy || {})
    const bootstrapRelays = [...new Set((Array.isArray(value.bootstrapRelays) ? value.bootstrapRelays : []).map(item => String(item || '').trim()).filter(item => /^wss?:\/\//i.test(item)))].slice(0, 8)
    if (!bootstrapRelays.length) throw new Error('The group-bootstrap announcement has no relay')
    const inviteCreatedAt = Number(value.inviteCreatedAt)
    const inviteExpiresAt = Number(value.inviteExpiresAt)
    if (!Number.isFinite(inviteCreatedAt) || inviteCreatedAt > now + 5 * 60 * 1000 || !Number.isFinite(inviteExpiresAt) || inviteExpiresAt <= now || inviteExpiresAt - inviteCreatedAt > 30 * 24 * 60 * 60 * 1000) throw new Error('The group-bootstrap invitation timing is invalid')
    return { ...base, bootstrapPubkey, bootstrapKemPublicKey, ...(bootstrapKemPrivateKeyWrapped ? { bootstrapKemPrivateKeyWrapped } : { bootstrapKemPrivateKey }), bootstrapCapability, bootstrapCapabilityId, bootstrapAbusePolicy, bootstrapRelays, inviteCreatedAt, inviteExpiresAt }
  }
  if (kind === 'group_governance_proposal' || kind === 'group_governance_vote' || kind === 'group_governance_commit') {
    if (!groupId) throw new Error('The group-governance event has no valid group identifier')
    const governance = value.governance && typeof value.governance === 'object' && !Array.isArray(value.governance) ? JSON.parse(JSON.stringify(value.governance)) : null
    if (!governance || Buffer.byteLength(JSON.stringify(governance), 'utf8') > 192 * 1024) throw new Error('The group-governance envelope is missing or exceeds 192 KiB')
    return { ...base, governance }
  }
  const targetId = normalizeUuid(value.targetId)
  if (!targetId) throw new Error('The mailbox receipt target is invalid')
  return { ...base, targetId, status: ['delivered', 'read'].includes(value.status) ? value.status : 'delivered' }
}

export function createMailboxEvent(value = {}) {
  const sentAt = Date.now()
  const durableControlEvent = ['group_bootstrap_announce', 'group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(String(value.kind || ''))
  const maximumLifetimeSeconds = durableControlEvent ? 30 * 24 * 60 * 60 : 24 * 60 * 60
  const expiresSeconds = Math.max(60, Math.min(maximumLifetimeSeconds, Number(value.expiresSeconds || defaultExpirySeconds)))
  return normalizeMailboxEvent({ ...value, id: normalizeUuid(value.id) || randomUUID(), sentAt, expiresAt: sentAt + expiresSeconds * 1000 }, { senderFingerprint: value.senderFingerprint, groupId: value.groupId })
}

export function deriveDirectMailboxIdentity(identity, targetFingerprint) {
  const target = normalizeFingerprint(targetFingerprint)
  if (!target) throw new Error('A verified target fingerprint is required for a direct mailbox')
  const capability = deriveRendezvousCapability(identity.rendezvousSecret, target)
  const privateKey = deriveNostrAuthorPrivateKey(identity.privateKey, target)
  const dhtIdentity = createDhtIdentity(identity.privateKey, capability, target)
  return {
    privateKey,
    nostrPubkey: getNostrPublicKey(privateKey),
    rendezvousSecret: capability,
    magnetDht: dhtIdentity.magnet,
    dhtPrivateSeed: dhtIdentity.privateSeed
  }
}

export function deriveGroupMailboxIdentity(identity, groupId, groupRoutingSecret, localFingerprint) {
  const id = normalizeUuid(groupId)
  const fingerprint = normalizeFingerprint(localFingerprint)
  capabilityBuffer(groupRoutingSecret).fill(0)
  if (!id || !fingerprint) throw new Error('A valid group and local fingerprint are required')
  const target = `GROUP:${id}:${fingerprint}`
  const privateKey = deriveNostrAuthorPrivateKey(identity.privateKey, target)
  const dhtIdentity = createDhtIdentity(identity.privateKey, groupRoutingSecret, target)
  const topic = mailboxTopic(groupRoutingSecret, `group:${id}`)
  return { privateKey, nostrPubkey: getNostrPublicKey(privateKey), magnetDht: dhtIdentity.magnet, dhtPrivateSeed: dhtIdentity.privateSeed, topic }
}

export async function publishMailboxNostr(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No usable Nostr mailbox relay is configured')
  const scope = String(value.scope || '').slice(0, 512)
  const explicitTopic = String(value.topic || '').toLowerCase()
  const topic = /^[0-9a-f]{64}$/.test(explicitTopic) ? explicitTopic : mailboxTopic(value.capability, scope)
  const eventValue = normalizeMailboxEvent(value.event, { senderFingerprint: value.event?.senderFingerprint, groupId: value.event?.groupId })
  const aad = `GooglePQShare/Mailbox/Nostr/v1/${topic}`
  let envelope
  if (vaultHandlePattern.test(String(value.encryptionCapability || ''))) {
    if (typeof value.crypto?.sealGroupPayload !== 'function' || !eventValue.groupId) throw new Error('Native group mailbox encryption is unavailable')
    const clear = encodeProtocolMessage('mailbox_event', eventValue, protocolMetadata(eventValue))
    try {
      envelope = await value.crypto.sealGroupPayload(value.encryptionCapability, clear, { domain: 'mailbox', groupId: eventValue.groupId, scope: `nostr:${scope}:${topic}`, keyVersion: Math.max(1, Number(value.keyVersion || eventValue.keyVersion || 1)) })
    } finally {
      clear.fill(0)
    }
  } else {
    const key = mailboxKey(value.encryptionCapability || value.capability, scope)
    try { envelope = seal(key, eventValue, aad) } finally { key.fill(0) }
  }
  const expiresAtSeconds = Math.floor(eventValue.expiresAt / 1000)
  const unsigned = {
    created_at: Math.floor(eventValue.sentAt / 1000),
    kind: nostrKind,
    tags: [['d', topic], ['t', 'googlepqshare-mailbox-v1'], ['expiration', String(expiresAtSeconds)]],
    content: `GPQCBOR1:${encodeProtocolMessage('mailbox_ciphertext', { version: 1, nonce: Buffer.from(envelope.nonce, 'base64url'), ciphertext: Buffer.from(envelope.ciphertext, 'base64url'), tag: Buffer.from(envelope.tag, 'base64url') }, { createdAt: eventValue.sentAt, expiresAt: eventValue.expiresAt, replayId: eventValue.id }).toString('base64url')}`
  }
  const signerHandle = String(value.signerHandle || '')
  const event = vaultHandlePattern.test(signerHandle) ? await signNostrEventWithSigner(unsigned, signerHandle, value.signer || {}) : signNostrEvent(unsigned, value.privateKey)
  const results = await Promise.allSettled(relays.map(relay => publishRelay(relay, event, value.networkPolicy)))
  const accepted = results.filter(result => result.status === 'fulfilled').map(result => result.value)
  if (!accepted.length) throw new Error(results.map(result => result.status === 'rejected' ? result.reason?.message : '').filter(Boolean).join('; ') || 'No Nostr relay accepted the mailbox event')
  return { eventId: event.id, topic, accepted, failed: results.length - accepted.length }
}

export async function lookupMailboxNostr(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No usable Nostr mailbox relay is configured')
  const authors = [...new Set((Array.isArray(value.authors) ? value.authors : []).map(item => String(item || '').toLowerCase()).filter(item => /^[0-9a-f]{64}$/.test(item)))].slice(0, 32)
  if (!authors.length) throw new Error('No authenticated mailbox author is configured')
  const scope = String(value.scope || '').slice(0, 512)
  const explicitTopic = String(value.topic || '').toLowerCase()
  const topic = /^[0-9a-f]{64}$/.test(explicitTopic) ? explicitTopic : mailboxTopic(value.capability, scope)
  const nativeGroup = vaultHandlePattern.test(String(value.encryptionCapability || ''))
  const key = nativeGroup ? null : mailboxKey(value.encryptionCapability || value.capability, scope)
  const responses = await Promise.allSettled(relays.map(relay => queryRelay(relay, topic, authors, Number(value.since || 0), value.networkPolicy)))
  const found = new Map()
  for (const response of responses) {
    if (response.status !== 'fulfilled') continue
    for (const event of response.value.events) {
      try {
        if (!verifyNostrEvent(event) || !authors.includes(event.pubkey) || ![nostrKind, legacyNostrKind].includes(event.kind)) continue
        if (!Array.isArray(event.tags) || !event.tags.some(tag => Array.isArray(tag) && tag[0] === 'd' && tag[1] === topic)) continue
        const content = String(event.content || '')
        if (!content.startsWith('GPQCBOR1:')) continue
        const packet = Buffer.from(content.slice(9), 'base64url')
        const wrapper = decodeProtocolMessage('mailbox_ciphertext', packet).body
        packet.fill(0)
        let decoded
        if (nativeGroup) {
          if (typeof value.crypto?.openGroupPayload !== 'function' || !normalizeUuid(value.groupId)) throw new Error('Native group mailbox opening is unavailable')
          const clear = await value.crypto.openGroupPayload(value.encryptionCapability, wrapper, { domain: 'mailbox', groupId: normalizeUuid(value.groupId), scope: `nostr:${scope}:${topic}`, keyVersion: Math.max(1, Number(value.keyVersion || 1)) })
          try { decoded = decodeProtocolMessage('mailbox_event', clear).body } finally { clear.fill(0) }
        } else decoded = open(key, wrapper, `GooglePQShare/Mailbox/Nostr/v1/${topic}`)
        const normalized = normalizeMailboxEvent(decoded, { senderFingerprint: value.expectedFingerprint, groupId: value.groupId })
        const authenticated = { ...normalized, authorPubkey: event.pubkey }
        if (!found.has(authenticated.id)) found.set(authenticated.id, authenticated)
      } catch {}
    }
  }
  key?.fill(0)
  return { topic, events: [...found.values()].sort((left, right) => left.sentAt - right.sentAt).slice(-maximumEventsPerSync), respondingRelays: responses.filter(item => item.status === 'fulfilled').length }
}

function dhtPayloadKey(capability, scope, topic) {
  const key = mailboxKey(capability, scope)
  const derived = createHmac('sha256', key).update('GooglePQShare/Mailbox/DHT/v1\0', 'utf8').update(topic, 'utf8').digest()
  key.fill(0)
  return derived
}

export async function publishMailboxDht(value = {}) {
  const parsed = parseDhtMagnet(value.magnet)
  let key = null
  let clear = null
  let compressed = null
  let payload = null
  try {
    const scope = String(value.scope || '').slice(0, 512)
    const topic = createHash('sha256').update('GooglePQShare/Mailbox/DHT/topic/v1').update(parsed.capability).update(scope).digest('hex')
    const normalized = (Array.isArray(value.events) ? value.events : []).slice(-maximumDhtEvents).map(event => normalizeMailboxEvent(event, { senderFingerprint: event?.senderFingerprint, groupId: event?.groupId }))
    const events = []
    let omittedEvents = 0
    for (let index = normalized.length - 1; index >= 0; index -= 1) {
      const candidate = [normalized[index], ...events]
      const candidatePacket = encodeProtocolMessage('mailbox_snapshot', { version: 2, topic, events: candidate }, { sequence: Number(value.sequence || 0), createdAt: candidate.at(-1)?.sentAt || 0, expiresAt: Math.max(...candidate.map(item => item.expiresAt)) })
      const bytes = candidatePacket.length
      candidatePacket.fill(0)
      if (bytes <= maximumDhtSnapshotBytes) events.unshift(normalized[index])
      else omittedEvents += 1
    }
    if (!events.length) throw new Error('No mailbox event fits the 80 KiB DHT rolling snapshot; configure Nostr or use the onion transfer path')
    const nativeGroup = vaultHandlePattern.test(String(value.encryptionCapability || ''))
    key = nativeGroup ? null : dhtPayloadKey(value.encryptionCapability || parsed.capability.toString('base64url'), scope, topic)
    clear = encodeProtocolMessage('mailbox_snapshot', { version: 2, topic, events }, { sequence: Number(value.sequence || 0), createdAt: events.at(-1)?.sentAt || 0, expiresAt: Math.max(...events.map(item => item.expiresAt)) })
    compressed = deflateRawSync(clear, { level: 9 })
    clear.fill(0)
    clear = null
    let envelope
    if (nativeGroup) {
      if (typeof value.crypto?.sealGroupPayload !== 'function' || !normalizeUuid(value.groupId)) throw new Error('Native group DHT mailbox encryption is unavailable')
      envelope = await value.crypto.sealGroupPayload(value.encryptionCapability, compressed, { domain: 'mailbox', groupId: normalizeUuid(value.groupId), scope: `dht:${scope}:${topic}`, keyVersion: Math.max(1, Number(value.keyVersion || 1)) })
    } else {
      envelope = seal(key, { version: 1, compressed: compressed.toString('base64url') }, `GooglePQShare/Mailbox/DHT/v1/${topic}`, 'mailbox_compressed')
      key.fill(0)
      key = null
    }
    compressed.fill(0)
    compressed = null
    payload = encodeProtocolMessage('mailbox_dht_wrapper', { version: 1, topic, envelope }, { sequence: Number(value.sequence || 0), replayId: createHash('sha256').update(topic, 'utf8').digest().subarray(0, 16) })
    const result = await publishDhtValue(value.magnet, value.signerHandle || value.privateSeed, payload, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
    return { ...result, publishedEvents: events.length, omittedEvents }
  } finally {
    key?.fill(0)
    clear?.fill(0)
    compressed?.fill(0)
    payload?.fill(0)
    parsed.publicKey?.fill(0)
    parsed.baseSalt?.fill(0)
    parsed.capability?.fill(0)
    parsed.target?.fill(0)
  }
}

export async function lookupMailboxDht(value = {}) {
  const parsed = parseDhtMagnet(value.magnet)
  let key = null
  let result = null
  let compressed = null
  let clear = null
  try {
    const scope = String(value.scope || '').slice(0, 512)
    const topic = createHash('sha256').update('GooglePQShare/Mailbox/DHT/topic/v1').update(parsed.capability).update(scope).digest('hex')
    const nativeGroup = vaultHandlePattern.test(String(value.encryptionCapability || ''))
    key = nativeGroup ? null : dhtPayloadKey(value.encryptionCapability || parsed.capability.toString('base64url'), scope, topic)
    result = await lookupDhtValue(value.magnet, value.options || {})
    const wrapper = decodeProtocolMessage('mailbox_dht_wrapper', result.payload, { rejectExpired: false }).body
    if (wrapper.version !== 1 || wrapper.topic !== topic) throw new Error('The DHT mailbox snapshot does not match this capability')
    if (nativeGroup) {
      if (typeof value.crypto?.openGroupPayload !== 'function' || !normalizeUuid(value.groupId)) throw new Error('Native group DHT mailbox opening is unavailable')
      compressed = await value.crypto.openGroupPayload(value.encryptionCapability, wrapper.envelope, { domain: 'mailbox', groupId: normalizeUuid(value.groupId), scope: `dht:${scope}:${topic}`, keyVersion: Math.max(1, Number(value.keyVersion || 1)) })
    } else {
      const compressedWrapper = open(key, wrapper.envelope, `GooglePQShare/Mailbox/DHT/v1/${topic}`, 'mailbox_compressed')
      compressed = Buffer.from(String(compressedWrapper.compressed || ''), 'base64url')
    }
    if (!compressed.length || compressed.length > maximumDhtSnapshotBytes) throw new Error('The DHT mailbox compressed snapshot is invalid')
    clear = inflateRawSync(compressed, { maxOutputLength: maximumDhtSnapshotBytes })
    compressed.fill(0)
    compressed = null
    const decoded = decodeProtocolMessage('mailbox_snapshot', clear).body
    clear.fill(0)
    clear = null
    if (decoded.version !== 2 || decoded.topic !== topic || !Array.isArray(decoded.events)) throw new Error('The DHT mailbox snapshot is malformed')
    const events = []
    for (const event of decoded.events.slice(-maximumDhtEvents)) {
      try { events.push(normalizeMailboxEvent(event, { senderFingerprint: value.expectedFingerprint, groupId: value.groupId })) } catch {}
    }
    return { topic, sequence: result.sequence, events: events.sort((left, right) => left.sentAt - right.sentAt) }
  } finally {
    key?.fill(0)
    compressed?.fill(0)
    clear?.fill(0)
    result?.payload?.fill(0)
    parsed.publicKey?.fill(0)
    parsed.baseSalt?.fill(0)
    parsed.capability?.fill(0)
    parsed.target?.fill(0)
  }
}

export const mailboxTransportTestHooks = Object.freeze({ normalizeMailboxEvent, normalizeGroupCallPrivacy })
