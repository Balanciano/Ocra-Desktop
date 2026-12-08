import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, randomUUID } from 'node:crypto'
import { deriveNostrAuthorPrivateKey, generateNostrPrivateKey, getNostrPublicKey, nip44Decrypt, nip44Encrypt, signNostrEvent, signNostrEventWithSigner, verifyNostrEvent } from './nostrCrypto.mjs'
import { createPolicyWebSocket, validateNostrRelay } from './torNetwork.mjs'
import { decodeProtocolMessage, encodeCanonicalCbor, encodeProtocolMessage } from './protocolSerialization.mjs'
import { createBootstrapCapability, createJoinProtection, sanitizeBootstrapAbusePolicy, sanitizeInvitationCapability, validateJoinProtectionCheap } from './bootstrapAbuseGuard.mjs'

const invitePrefix = 'GPQG4:'
const giftWrapKind = 1059
const sealKind = 13
const rumorKind = 24133
const maximumRelays = 8
const maximumPayloadBytes = 256 * 1024
const maximumJoinCiphertextBytes = 24 * 1024
const maximumJoinEnvelopeBytes = 32 * 1024
const fingerprintPattern = /^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$/
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const pubkeyPattern = /^[0-9a-f]{64}$/
const capabilityPattern = /^[A-Za-z0-9_-]{43}$/
const pqSuite = 'GPQ-Bootstrap-PQ/3'
const kemName = 'ML-KEM-768'
const kemPublicKeyBytes = 1184
const kemPrivateKeyBytes = 2400
const kemCiphertextBytes = 1088
const kemSharedSecretBytes = 32

function normalizeFingerprint(value) {
  const compact = String(value || '').replace(/[^A-Fa-f0-9]/g, '').toUpperCase()
  if (compact.length !== 64) return ''
  const result = compact.match(/.{2}/g).join(':')
  return fingerprintPattern.test(result) ? result : ''
}

function normalizeUuid(value) {
  const text = String(value || '').toLowerCase()
  return uuidPattern.test(text) ? text : ''
}

function normalizePubkey(value) {
  const text = String(value || '').toLowerCase()
  return pubkeyPattern.test(text) ? text : ''
}

function normalizeCapability(value) {
  const text = String(value || '')
  if (!capabilityPattern.test(text)) return ''
  const bytes = Buffer.from(text, 'base64url')
  const valid = bytes.length === 32 && bytes.toString('base64url') === text
  bytes.fill(0)
  return valid ? text : ''
}

function normalizeBase64Url(value, expectedBytes) {
  const text = String(value || '')
  if (!text || !/^[A-Za-z0-9_-]+$/.test(text)) return ''
  let bytes = null
  try {
    bytes = Buffer.from(text, 'base64url')
    return bytes.length === expectedBytes && bytes.toString('base64url') === text ? text : ''
  } catch {
    return ''
  } finally {
    bytes?.fill(0)
  }
}

export function normalizeBootstrapKemPublicKey(value) {
  return normalizeBase64Url(value, kemPublicKeyBytes)
}

export function normalizeBootstrapKemPrivateKey(value) {
  const text = String(value || '')
  if (/^gpqvault:v1:[0-9a-f]{64}$/.test(text)) return text
  return normalizeBase64Url(text, kemPrivateKeyBytes)
}

function normalizeBootstrapKemCiphertext(value) {
  return normalizeBase64Url(value, kemCiphertextBytes)
}

function normalizeBootstrapSharedSecret(value) {
  return normalizeBase64Url(value, kemSharedSecretBytes)
}

function normalizeUsername(value) {
  return String(value || '').replace(/[^A-Za-z0-9._]/g, '').slice(0, 20)
}

function normalizeEndpoints(value = {}) {
  return {
    onion: String(value.onion || '').trim().toLowerCase().slice(0, 255),
    nostrRelays: [...new Set((Array.isArray(value.nostrRelays) ? value.nostrRelays : []).map(item => String(item || '').trim()).filter(Boolean))].slice(0, maximumRelays),
    nostrPubkey: normalizePubkey(value.nostrPubkey),
    rendezvousSecret: normalizeCapability(value.rendezvousSecret),
    magnetDht: String(value.magnetDht || '').trim().slice(0, 4096),
    googleStun: String(value.googleStun || '').trim().slice(0, 512)
  }
}

function normalizeBootstrapRelay(value) {
  const relay = new URL(String(value || '').trim())
  if (!['wss:', 'ws:'].includes(relay.protocol)) throw new Error('Group bootstrap relays must use wss:// or ws://')
  const host = relay.hostname.toLowerCase()
  const onion = host.endsWith('.onion')
  const privateIpv4 = /^(?:10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host)
  const localIpv6 = host === '::1' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')
  if (host === 'localhost' || privateIpv4 || localIpv6) throw new Error('Public group bootstrap invitations cannot target loopback or private-network relays')
  if (relay.protocol === 'ws:' && !onion) throw new Error('Public group bootstrap relays must use wss:// unless the relay is an onion service')
  return relay.toString()
}

function sanitizeInviteRelays(value) {
  const result = []
  for (const relay of Array.isArray(value) ? value.slice(0, maximumRelays) : []) {
    try { result.push(normalizeBootstrapRelay(relay)) } catch {}
  }
  return [...new Set(result)]
}

function sanitizeRelays(value, policy) {
  const result = []
  for (const relay of Array.isArray(value) ? value.slice(0, maximumRelays) : []) {
    try { result.push(validateNostrRelay(relay, policy)) } catch {}
  }
  return [...new Set(result)]
}

function boundedJson(value, label) {
  const text = JSON.stringify(value)
  if (!text || Buffer.byteLength(text, 'utf8') > maximumPayloadBytes) throw new Error(`${label} exceeds 256 KiB`)
  return text
}

function eventTag(event, name) {
  const tag = Array.isArray(event?.tags) ? event.tags.find(item => Array.isArray(item) && item[0] === name) : null
  return tag ? String(tag[1] || '') : ''
}

function randomizedTimestamp() {
  return Math.floor((Date.now() - Math.floor(Math.random() * 2 * 24 * 60 * 60 * 1000)) / 1000)
}

function sanitizeInvite(value = {}) {
  const groupId = normalizeUuid(value.groupId)
  const bootstrapPubkey = normalizePubkey(value.bootstrapPubkey)
  const bootstrapKemPublicKey = normalizeBootstrapKemPublicKey(value.bootstrapKemPublicKey)
  const createdAt = Number(value.createdAt)
  const expiresAt = Number(value.expiresAt)
  if (Number(value.version) !== 4 || value.suite !== pqSuite || value.kem !== kemName || !groupId || !bootstrapPubkey || !bootstrapKemPublicKey || !Number.isFinite(createdAt) || !Number.isFinite(expiresAt) || createdAt > Date.now() + 5 * 60 * 1000 || expiresAt <= Date.now() || expiresAt - createdAt > 30 * 24 * 60 * 60 * 1000) throw new Error('The abuse-resistant post-quantum group bootstrap invitation is invalid or expired')
  const relays = sanitizeInviteRelays(value.relays)
  if (!relays.length) throw new Error('The group bootstrap invitation has no usable Nostr relay')
  const capability = sanitizeInvitationCapability(value)
  const abusePolicy = sanitizeBootstrapAbusePolicy(value.abusePolicy || {})
  return {
    version: 4,
    suite: pqSuite,
    kem: kemName,
    groupId,
    groupName: String(value.groupName || 'Encrypted group').trim().slice(0, 64) || 'Encrypted group',
    bootstrapPubkey,
    bootstrapKemPublicKey,
    capability: capability.capability,
    capabilityId: capability.capabilityId,
    abusePolicy,
    relays,
    createdAt,
    expiresAt
  }
}

export function deriveGroupBootstrapIdentity(groupIdValue, bootstrapSecretValue) {
  const groupId = normalizeUuid(groupIdValue)
  const secret = normalizeCapability(bootstrapSecretValue)
  if (!groupId || !secret) throw new Error('The group bootstrap identity is incomplete')
  const root = Buffer.from(secret, 'base64url')
  try {
    const privateKey = deriveNostrAuthorPrivateKey(root.toString('hex'), `GPQ-GROUP-BOOTSTRAP:${groupId}`)
    return { privateKey, publicKey: getNostrPublicKey(privateKey) }
  } finally {
    root.fill(0)
  }
}

function createGroupBootstrapInviteForPublicKey(value, bootstrapPubkey) {
  const publicKey = normalizePubkey(bootstrapPubkey)
  const bootstrapKemPublicKey = normalizeBootstrapKemPublicKey(value.bootstrapKemPublicKey)
  if (!publicKey || !bootstrapKemPublicKey) throw new Error('The native bootstrap signer or ML-KEM-768 public key is invalid')
  const now = Date.now()
  const generatedCapability = value.capability && value.capabilityId ? { capability: value.capability, capabilityId: value.capabilityId } : createBootstrapCapability()
  const invite = sanitizeInvite({
    version: 4,
    suite: pqSuite,
    kem: kemName,
    groupId: value.groupId,
    groupName: value.groupName,
    bootstrapPubkey: publicKey,
    bootstrapKemPublicKey,
    capability: generatedCapability.capability,
    capabilityId: generatedCapability.capabilityId,
    abusePolicy: sanitizeBootstrapAbusePolicy(value.abusePolicy || {}, { suspicious: Boolean(value.suspicious) }),
    relays: value.relays,
    createdAt: now,
    expiresAt: now + Math.max(15 * 60, Math.min(30 * 24 * 60 * 60, Number(value.expiresSeconds || 7 * 24 * 60 * 60))) * 1000
  })
  const replayId = createHash('sha256').update(invite.capabilityId, 'utf8').digest().subarray(0, 16)
  const packet = encodeProtocolMessage('bootstrap_invitation', invite, { createdAt: invite.createdAt, expiresAt: invite.expiresAt, replayId })
  try { return { inviteCode: `${invitePrefix}${packet.toString('base64url')}`, invite } } finally { packet.fill(0); replayId.fill(0) }
}

export function createGroupBootstrapInvite(value = {}) {
  const identity = deriveGroupBootstrapIdentity(value.groupId, value.bootstrapSecret)
  return createGroupBootstrapInviteForPublicKey(value, identity.publicKey)
}

export function createGroupBootstrapInviteWithPublicKey(value = {}) {
  return createGroupBootstrapInviteForPublicKey(value, value.bootstrapPubkey)
}

export function parseGroupBootstrapInvite(value) {
  const text = String(value || '').trim()
  if (text.startsWith('GPQG1:')) throw new Error('Legacy GPQG1 invitations are not accepted because their bootstrap payloads are not post-quantum encrypted')
  if (text.startsWith('GPQG2:')) throw new Error('Legacy GPQG2 invitations are not accepted because they lack single-use capabilities, challenge cookies, replay control, and bounded admission processing')
  if (text.startsWith('GPQG3:')) throw new Error('Legacy GPQG3 JSON invitations are rejected because formal deterministic CBOR serialization is required')
  if (!text.startsWith(invitePrefix) || text.length > 32768) throw new Error('Paste a valid GPQG4 deterministic-CBOR post-quantum group invitation')
  let packet
  try { packet = Buffer.from(text.slice(invitePrefix.length), 'base64url') } catch { throw new Error('The GPQG4 invitation could not be decoded') }
  try { return sanitizeInvite(decodeProtocolMessage('bootstrap_invitation', packet).body) } catch { throw new Error('The GPQG4 invitation is not a canonical, current-version protocol packet') } finally { packet.fill(0) }
}

function protectionDigest(value) {
  if (value == null) return 'none'
  const encoded = encodeCanonicalCbor(value, { maximumBytes: 4096 })
  try { return createHash('sha256').update(encoded).digest('hex') } finally { encoded.fill(0) }
}

function pqContext(messageType, groupId, senderPubkey, recipientPubkey, kemCiphertext, protection) {
  const type = String(messageType || '')
  const group = normalizeUuid(groupId)
  const sender = normalizePubkey(senderPubkey)
  const recipient = normalizePubkey(recipientPubkey)
  const ciphertext = normalizeBootstrapKemCiphertext(kemCiphertext)
  if (!/^gpq-group-(?:join-request|admission)-v4$/.test(type) || !group || !sender || !recipient || !ciphertext) throw new Error('The post-quantum bootstrap context is invalid')
  const ciphertextDigest = createHash('sha256').update(ciphertext, 'ascii').digest('hex')
  return `GooglePQShare/${pqSuite}\0${type}\0${group}\0${sender}\0${recipient}\0${ciphertextDigest}\0${protectionDigest(protection)}`
}

function requireKemProvider(value) {
  if (!value || typeof value.encapsulate !== 'function' || typeof value.decapsulate !== 'function') throw new Error('The ML-KEM-768 provider is unavailable')
  return value
}

async function sealPostQuantumBootstrapPayloadForPublicKey(payload, senderPubkeyValue, recipientPubkeyValue, recipientKemPublicKeyValue, kemProvider, protectionValue = null) {
  const recipientPubkey = normalizePubkey(recipientPubkeyValue)
  const recipientKemPublicKey = normalizeBootstrapKemPublicKey(recipientKemPublicKeyValue)
  const senderPubkey = normalizePubkey(senderPubkeyValue)
  const groupId = normalizeUuid(payload?.groupId)
  const messageType = String(payload?.type || '')
  if (!recipientPubkey || !recipientKemPublicKey || !groupId || !/^gpq-group-(?:join-request|admission)-v4$/.test(messageType)) throw new Error('The post-quantum bootstrap recipient or payload is invalid')
  const protection = messageType === 'gpq-group-join-request-v4' ? structuredClone(protectionValue || {}) : {}
  if (messageType === 'gpq-group-join-request-v4' && !protection?.requestId) throw new Error('The join request has no abuse-resistance challenge metadata')
  const kem = requireKemProvider(kemProvider)
  const encapsulated = await kem.encapsulate(recipientKemPublicKey)
  const kemCiphertext = normalizeBootstrapKemCiphertext(encapsulated?.ciphertext)
  const sharedSecretText = normalizeBootstrapSharedSecret(encapsulated?.sharedSecret)
  if (!kemCiphertext || !sharedSecretText) throw new Error('ML-KEM-768 encapsulation returned invalid key material')
  const sharedSecret = Buffer.from(sharedSecretText, 'base64url')
  const salt = randomBytes(32)
  const nonce = randomBytes(12)
  const context = pqContext(messageType, groupId, senderPubkey, recipientPubkey, kemCiphertext, protection)
  const key = Buffer.from(hkdfSync('sha256', sharedSecret, salt, Buffer.from(context, 'utf8'), 32))
  const payloadName = messageType === 'gpq-group-join-request-v4' ? 'bootstrap_join' : 'bootstrap_admission'
  const clear = encodeProtocolMessage(payloadName, payload, { sequence: payload?.sequence || 0, createdAt: payload?.createdAt || 0, expiresAt: payload?.expiresAt || 0, replayId: payload?.requestId })
  let ciphertext = null
  let tag = null
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(Buffer.from(context, 'utf8'))
    ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
    tag = cipher.getAuthTag()
    return {
      version: 3,
      suite: pqSuite,
      kem: kemName,
      messageType,
      groupId,
      kemCiphertext,
      protection,
      salt: salt.toString('base64url'),
      nonce: nonce.toString('base64url'),
      ciphertext: ciphertext.toString('base64url'),
      tag: tag.toString('base64url')
    }
  } finally {
    sharedSecret.fill(0)
    salt.fill(0)
    nonce.fill(0)
    key.fill(0)
    clear.fill(0)
    ciphertext?.fill(0)
    tag?.fill(0)
  }
}

export async function sealPostQuantumBootstrapPayload(payload, senderPrivateKey, recipientPubkeyValue, recipientKemPublicKeyValue, kemProvider, protectionValue = null) {
  return await sealPostQuantumBootstrapPayloadForPublicKey(payload, getNostrPublicKey(senderPrivateKey), recipientPubkeyValue, recipientKemPublicKeyValue, kemProvider, protectionValue)
}

async function openPostQuantumBootstrapPayloadForPublicKey(envelope, senderPubkeyValue, recipientPubkeyValue, recipientKemPrivateKeyValue, kemProvider) {
  const senderPubkey = normalizePubkey(senderPubkeyValue)
  const recipientPubkey = normalizePubkey(recipientPubkeyValue)
  const recipientKemPrivateKey = normalizeBootstrapKemPrivateKey(recipientKemPrivateKeyValue)
  const groupId = normalizeUuid(envelope?.groupId)
  const messageType = String(envelope?.messageType || '')
  const kemCiphertext = normalizeBootstrapKemCiphertext(envelope?.kemCiphertext)
  if (Number(envelope?.version) !== 3 || envelope?.suite !== pqSuite || envelope?.kem !== kemName || !senderPubkey || !recipientKemPrivateKey || !groupId || !/^gpq-group-(?:join-request|admission)-v4$/.test(messageType) || !kemCiphertext) throw new Error('The post-quantum bootstrap envelope is invalid')
  const saltText = normalizeBase64Url(envelope.salt, 32)
  const nonceText = normalizeBase64Url(envelope.nonce, 12)
  const tagText = normalizeBase64Url(envelope.tag, 16)
  const ciphertextText = String(envelope.ciphertext || '')
  if (!saltText || !nonceText || !tagText || !/^[A-Za-z0-9_-]+$/.test(ciphertextText)) throw new Error('The post-quantum bootstrap ciphertext is invalid')
  const ciphertext = Buffer.from(ciphertextText, 'base64url')
  if (!ciphertext.length || ciphertext.length > maximumPayloadBytes || ciphertext.toString('base64url') !== ciphertextText) {
    ciphertext.fill(0)
    throw new Error('The post-quantum bootstrap ciphertext size or encoding is invalid')
  }
  const kem = requireKemProvider(kemProvider)
  const decapsulated = await kem.decapsulate(recipientKemPrivateKey, kemCiphertext)
  const sharedSecretText = normalizeBootstrapSharedSecret(decapsulated?.sharedSecret)
  if (!sharedSecretText) {
    ciphertext.fill(0)
    throw new Error('ML-KEM-768 decapsulation returned invalid key material')
  }
  const sharedSecret = Buffer.from(sharedSecretText, 'base64url')
  const salt = Buffer.from(saltText, 'base64url')
  const nonce = Buffer.from(nonceText, 'base64url')
  const tag = Buffer.from(tagText, 'base64url')
  const protection = messageType === 'gpq-group-join-request-v4' ? envelope.protection : {}
  const context = pqContext(messageType, groupId, senderPubkey, recipientPubkey, kemCiphertext, protection)
  const key = Buffer.from(hkdfSync('sha256', sharedSecret, salt, Buffer.from(context, 'utf8'), 32))
  let clear = null
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(Buffer.from(context, 'utf8'))
    decipher.setAuthTag(tag)
    clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    const payloadName = messageType === 'gpq-group-join-request-v4' ? 'bootstrap_join' : 'bootstrap_admission'
    const payload = decodeProtocolMessage(payloadName, clear).body
    if (payload?.type !== messageType || normalizeUuid(payload?.groupId) !== groupId) throw new Error('The decrypted bootstrap payload does not match its authenticated envelope')
    return payload
  } finally {
    sharedSecret.fill(0)
    salt.fill(0)
    nonce.fill(0)
    tag.fill(0)
    ciphertext.fill(0)
    key.fill(0)
    clear?.fill(0)
  }
}

export async function openPostQuantumBootstrapPayload(envelope, senderPubkeyValue, recipientPrivateKey, recipientKemPrivateKeyValue, kemProvider) {
  return await openPostQuantumBootstrapPayloadForPublicKey(envelope, senderPubkeyValue, getNostrPublicKey(recipientPrivateKey), recipientKemPrivateKeyValue, kemProvider)
}

export function createNip59GiftWrap(rumorValue, senderPrivateKey, recipientPubkey, expiresAt) {
  const recipient = normalizePubkey(recipientPubkey)
  if (!recipient) throw new Error('The gift-wrap recipient is invalid')
  const rumor = {
    pubkey: getNostrPublicKey(senderPrivateKey),
    created_at: Math.floor(Date.now() / 1000),
    kind: rumorKind,
    tags: [],
    content: `GPQCBOR1:${encodeProtocolMessage('bootstrap_envelope', rumorValue, { sequence: rumorValue?.protection?.bucket || 0, createdAt: Date.now(), expiresAt, replayId: rumorValue?.protection?.requestId || createHash('sha256').update(String(rumorValue?.ciphertext || ''), 'utf8').digest().subarray(0, 16) }).toString('base64url')}`
  }
  const seal = signNostrEvent({ created_at: randomizedTimestamp(), kind: sealKind, tags: [], content: nip44Encrypt(JSON.stringify(rumor), senderPrivateKey, recipient) }, senderPrivateKey)
  const wrapperPrivateKey = generateNostrPrivateKey()
  return signNostrEvent({
    created_at: randomizedTimestamp(),
    kind: giftWrapKind,
    tags: [['p', recipient], ['expiration', String(Math.floor(expiresAt / 1000))]],
    content: nip44Encrypt(JSON.stringify(seal), wrapperPrivateKey, recipient)
  }, wrapperPrivateKey)
}

export function openNip59GiftWrap(event, recipientPrivateKey) {
  if (!verifyNostrEvent(event) || Number(event.kind) !== giftWrapKind || eventTag(event, 'p') !== getNostrPublicKey(recipientPrivateKey)) throw new Error('The NIP-59 gift wrap is invalid or addressed elsewhere')
  const expiration = Number(eventTag(event, 'expiration')) * 1000
  if (!Number.isFinite(expiration) || expiration <= Date.now()) throw new Error('The NIP-59 gift wrap expired')
  const seal = JSON.parse(nip44Decrypt(String(event.content || ''), recipientPrivateKey, event.pubkey))
  if (!verifyNostrEvent(seal) || Number(seal.kind) !== sealKind || (Array.isArray(seal.tags) && seal.tags.length)) throw new Error('The NIP-59 seal is invalid')
  const rumor = JSON.parse(nip44Decrypt(String(seal.content || ''), recipientPrivateKey, seal.pubkey))
  if (Number(rumor.kind) !== rumorKind || normalizePubkey(rumor.pubkey) !== seal.pubkey || !Array.isArray(rumor.tags) || rumor.tags.length) throw new Error('The NIP-59 rumor is invalid')
  const content = String(rumor.content || '')
  if (!content.startsWith('GPQCBOR1:')) throw new Error('Legacy JSON bootstrap rumors are rejected')
  const packet = Buffer.from(content.slice(9), 'base64url')
  try { return { senderPubkey: seal.pubkey, payload: decodeProtocolMessage('bootstrap_envelope', packet).body } } finally { packet.fill(0) }
}

function requireNativeNostrOperations(value) {
  if (!value || typeof value.publicKey !== 'function' || typeof value.signDigest !== 'function' || typeof value.nip44Encrypt !== 'function' || typeof value.nip44Decrypt !== 'function' || typeof value.createEphemeralSigner !== 'function' || typeof value.destroySigner !== 'function') throw new Error('The native Nostr bootstrap operations are unavailable')
  return value
}

async function createNip59GiftWrapWithSigner(rumorValue, senderHandle, recipientPubkey, expiresAt, operationValue) {
  const operations = requireNativeNostrOperations(operationValue)
  const recipient = normalizePubkey(recipientPubkey)
  const senderPubkey = normalizePubkey(await operations.publicKey(senderHandle))
  if (!recipient || !senderPubkey) throw new Error('The native gift-wrap sender or recipient is invalid')
  const replayId = rumorValue?.protection?.requestId || createHash('sha256').update(String(rumorValue?.ciphertext || ''), 'utf8').digest().subarray(0, 16)
  const packet = encodeProtocolMessage('bootstrap_envelope', rumorValue, { sequence: rumorValue?.protection?.bucket || 0, createdAt: Date.now(), expiresAt, replayId })
  const rumor = {
    pubkey: senderPubkey,
    created_at: Math.floor(Date.now() / 1000),
    kind: rumorKind,
    tags: [],
    content: `GPQCBOR1:${packet.toString('base64url')}`
  }
  let rumorClear = null
  let sealClear = null
  let wrapperHandle = ''
  try {
    rumorClear = Buffer.from(JSON.stringify(rumor), 'utf8')
    const encryptedRumor = await operations.nip44Encrypt(senderHandle, recipient, rumorClear)
    const seal = await signNostrEventWithSigner({ created_at: randomizedTimestamp(), kind: sealKind, tags: [], content: String(encryptedRumor?.payload || '') }, senderHandle, operations)
    wrapperHandle = String(await operations.createEphemeralSigner(expiresAt) || '')
    if (!/^gpqvault:v1:[0-9a-f]{64}$/.test(wrapperHandle)) throw new Error('The native vault did not create an ephemeral gift-wrap signer')
    sealClear = Buffer.from(JSON.stringify(seal), 'utf8')
    const encryptedSeal = await operations.nip44Encrypt(wrapperHandle, recipient, sealClear)
    return await signNostrEventWithSigner({
      created_at: randomizedTimestamp(),
      kind: giftWrapKind,
      tags: [['p', recipient], ['expiration', String(Math.floor(expiresAt / 1000))]],
      content: String(encryptedSeal?.payload || '')
    }, wrapperHandle, operations)
  } finally {
    packet.fill(0)
    if (Buffer.isBuffer(replayId)) replayId.fill(0)
    rumorClear?.fill(0)
    sealClear?.fill(0)
    if (wrapperHandle) await operations.destroySigner(wrapperHandle).catch(() => {})
  }
}

async function openNip59GiftWrapWithSigner(event, recipientHandle, operationValue) {
  const operations = requireNativeNostrOperations(operationValue)
  const recipientPubkey = normalizePubkey(await operations.publicKey(recipientHandle))
  if (!recipientPubkey || !verifyNostrEvent(event) || Number(event.kind) !== giftWrapKind || eventTag(event, 'p') !== recipientPubkey) throw new Error('The NIP-59 gift wrap is invalid or addressed elsewhere')
  const expiration = Number(eventTag(event, 'expiration')) * 1000
  if (!Number.isFinite(expiration) || expiration <= Date.now()) throw new Error('The NIP-59 gift wrap expired')
  let sealClear = null
  let rumorClear = null
  try {
    sealClear = await operations.nip44Decrypt(recipientHandle, event.pubkey, String(event.content || ''))
    const seal = JSON.parse(sealClear.toString('utf8'))
    if (!verifyNostrEvent(seal) || Number(seal.kind) !== sealKind || (Array.isArray(seal.tags) && seal.tags.length)) throw new Error('The NIP-59 seal is invalid')
    rumorClear = await operations.nip44Decrypt(recipientHandle, seal.pubkey, String(seal.content || ''))
    const rumor = JSON.parse(rumorClear.toString('utf8'))
    if (Number(rumor.kind) !== rumorKind || normalizePubkey(rumor.pubkey) !== seal.pubkey || !Array.isArray(rumor.tags) || rumor.tags.length) throw new Error('The NIP-59 rumor is invalid')
    const content = String(rumor.content || '')
    if (!content.startsWith('GPQCBOR1:')) throw new Error('Legacy JSON bootstrap rumors are rejected')
    const packet = Buffer.from(content.slice(9), 'base64url')
    try { return { senderPubkey: seal.pubkey, payload: decodeProtocolMessage('bootstrap_envelope', packet).body } } finally { packet.fill(0) }
  } finally {
    sealClear?.fill(0)
    rumorClear?.fill(0)
  }
}

async function publishRelay(relayValue, event, policy) {
  const relay = validateNostrRelay(relayValue, policy)
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumPayloadBytes })
    let settled = false
    const finish = (ok, detail) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.close() } catch {}
      if (ok) resolve({ relay, detail: String(detail || '').slice(0, 240) })
      else reject(new Error(String(detail || 'The relay rejected the gift wrap').slice(0, 240)))
    }
    const timer = setTimeout(() => finish(false, 'Timed out while publishing the group bootstrap gift wrap'), 15000)
    socket.onopen = () => socket.send(JSON.stringify(['EVENT', event]))
    socket.onerror = () => finish(false, 'The group bootstrap relay connection failed')
    socket.onmessage = message => {
      try {
        const text = String(message.data || '')
        if (Buffer.byteLength(text, 'utf8') > maximumPayloadBytes) return finish(false, 'The relay response exceeded its safety bound')
        const value = JSON.parse(text)
        if (Array.isArray(value) && value[0] === 'OK' && value[1] === event.id) finish(Boolean(value[2]), value[3])
        else if (Array.isArray(value) && value[0] === 'NOTICE') finish(false, value[1])
      } catch {}
    }
  })
}

async function publishToRelays(relaysValue, event, policy) {
  const relays = sanitizeRelays(relaysValue, policy)
  if (!relays.length) throw new Error('No usable Nostr relay is configured for group bootstrap')
  const results = await Promise.allSettled(relays.map(relay => publishRelay(relay, event, policy)))
  const accepted = results.filter(item => item.status === 'fulfilled').map(item => item.value)
  if (!accepted.length) throw new Error(results.map(item => item.status === 'rejected' ? item.reason?.message : '').filter(Boolean).join('; ') || 'No Nostr relay accepted the group bootstrap gift wrap')
  return { accepted, failed: results.length - accepted.length }
}

async function queryRelay(relayValue, recipientPubkey, since, policy) {
  const relay = validateNostrRelay(relayValue, policy)
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumPayloadBytes })
    const subscription = randomBytes(8).toString('hex')
    const events = []
    const seen = new Set()
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.send(JSON.stringify(['CLOSE', subscription])); socket.close() } catch {}
      if (error) reject(error)
      else resolve({ relay, events })
    }
    const timer = setTimeout(() => finish(), 12000)
    socket.onopen = () => socket.send(JSON.stringify(['REQ', subscription, { kinds: [giftWrapKind], '#p': [recipientPubkey], since: Math.floor(Number(since || Date.now() - 9 * 24 * 60 * 60 * 1000) / 1000), limit: 128 }]))
    socket.onerror = () => finish(new Error('The group bootstrap relay query failed'))
    socket.onmessage = message => {
      try {
        const text = String(message.data || '')
        if (Buffer.byteLength(text, 'utf8') > maximumPayloadBytes) return
        const value = JSON.parse(text)
        if (Array.isArray(value) && value[0] === 'EVENT' && value[1] === subscription && value[2]?.id && !seen.has(value[2].id)) { seen.add(value[2].id); events.push(value[2]) }
        if (Array.isArray(value) && value[0] === 'EOSE' && value[1] === subscription) finish()
        if (Array.isArray(value) && value[0] === 'CLOSED' && value[1] === subscription) finish(new Error(String(value[2] || 'The relay closed the bootstrap query')))
      } catch {}
    }
  })
}

async function queryGiftWraps(relaysValue, recipientPrivateKey, since, policy) {
  const recipientPubkey = getNostrPublicKey(recipientPrivateKey)
  const relays = sanitizeRelays(relaysValue, policy)
  if (!relays.length) throw new Error('No usable Nostr relay is configured for group bootstrap')
  const results = await Promise.allSettled(relays.map(relay => queryRelay(relay, recipientPubkey, since, policy)))
  const opened = new Map()
  for (const result of results) {
    if (result.status !== 'fulfilled') continue
    for (const event of result.value.events) {
      if (opened.has(event.id)) continue
      try { opened.set(event.id, { id: event.id, relay: result.value.relay, ...openNip59GiftWrap(event, recipientPrivateKey) }) } catch {}
    }
  }
  return { events: [...opened.values()], respondingRelays: results.filter(item => item.status === 'fulfilled').length }
}

async function queryGiftWrapsWithSigner(relaysValue, recipientHandle, since, policy, operationValue) {
  const operations = requireNativeNostrOperations(operationValue)
  const recipientPubkey = normalizePubkey(await operations.publicKey(recipientHandle))
  if (!recipientPubkey) throw new Error('The native bootstrap recipient public key is invalid')
  const relays = sanitizeRelays(relaysValue, policy)
  if (!relays.length) throw new Error('No usable Nostr relay is configured for group bootstrap')
  const results = await Promise.allSettled(relays.map(relay => queryRelay(relay, recipientPubkey, since, policy)))
  const opened = new Map()
  for (const result of results) {
    if (result.status !== 'fulfilled') continue
    for (const event of result.value.events) {
      if (opened.has(event.id)) continue
      try { opened.set(event.id, { id: event.id, relay: result.value.relay, ...await openNip59GiftWrapWithSigner(event, recipientHandle, operations) }) } catch {}
    }
  }
  return { events: [...opened.values()], respondingRelays: results.filter(item => item.status === 'fulfilled').length }
}

function validateJoinEnvelopeCheap(envelope, invite, senderPubkey) {
  let encoded = ''
  try { encoded = JSON.stringify(envelope) } catch { throw new Error('bootstrap_format') }
  if (!encoded || Buffer.byteLength(encoded, 'utf8') > maximumJoinEnvelopeBytes) throw new Error('bootstrap_format')
  if (Number(envelope?.version) !== 3 || envelope?.suite !== pqSuite || envelope?.kem !== kemName || envelope?.messageType !== 'gpq-group-join-request-v4' || normalizeUuid(envelope?.groupId) !== invite.groupId || !normalizeBootstrapKemCiphertext(envelope?.kemCiphertext) || !normalizeBase64Url(envelope?.salt, 32) || !normalizeBase64Url(envelope?.nonce, 12) || !normalizeBase64Url(envelope?.tag, 16)) throw new Error('bootstrap_format')
  const ciphertextText = String(envelope.ciphertext || '')
  if (!/^[A-Za-z0-9_-]+$/.test(ciphertextText)) throw new Error('bootstrap_format')
  const ciphertext = Buffer.from(ciphertextText, 'base64url')
  try {
    if (!ciphertext.length || ciphertext.length > maximumJoinCiphertextBytes || ciphertext.toString('base64url') !== ciphertextText) throw new Error('bootstrap_format')
  } finally {
    ciphertext.fill(0)
  }
  return validateJoinProtectionCheap(envelope.protection, invite, senderPubkey)
}

function sanitizeJoinRequest(payload, expectedGroupId, senderPubkey) {
  if (payload?.version !== 4 || payload?.type !== 'gpq-group-join-request-v4' || normalizeUuid(payload.groupId) !== expectedGroupId || !normalizeUuid(payload.requestId)) throw new Error('The post-quantum group join request is invalid')
  const createdAt = Number(payload.createdAt)
  const expiresAt = Number(payload.expiresAt)
  if (!Number.isFinite(createdAt) || !Number.isFinite(expiresAt) || expiresAt <= Date.now() || createdAt > Date.now() + 5 * 60 * 1000 || expiresAt - createdAt > 7 * 24 * 60 * 60 * 1000) throw new Error('The group join request is expired or has invalid timing')
  const applicant = payload.applicant || {}
  const replyPubkey = normalizePubkey(payload.replyPubkey)
  const replyKemPublicKey = normalizeBootstrapKemPublicKey(payload.replyKemPublicKey)
  if (!replyPubkey || senderPubkey !== replyPubkey || !replyKemPublicKey) throw new Error('The group join request signer or ML-KEM reply identity is invalid')
  const fingerprint = normalizeFingerprint(applicant.fingerprint)
  const mailboxNostrPubkey = normalizePubkey(applicant.mailboxNostrPubkey)
  if (!fingerprint || !mailboxNostrPubkey) throw new Error('The group join request has no valid device or temporary mailbox identity')
  return {
    version: 4,
    type: 'gpq-group-join-request-v4',
    requestId: normalizeUuid(payload.requestId),
    groupId: expectedGroupId,
    createdAt,
    expiresAt,
    replyPubkey,
    replyKemPublicKey,
    applicant: {
      fingerprint,
      username: normalizeUsername(applicant.username),
      endpoints: normalizeEndpoints(applicant.endpoints || {}),
      mailboxNostrPubkey,
      mailboxMagnetDht: String(applicant.mailboxMagnetDht || '').trim().slice(0, 4096)
    }
  }
}

export async function publishGroupJoinRequest(value = {}) {
  const invite = parseGroupBootstrapInvite(value.inviteCode)
  const senderHandle = String(value.senderHandle || '')
  const native = /^gpqvault:v1:[0-9a-f]{64}$/.test(senderHandle)
  const operations = native ? requireNativeNostrOperations(value.nostr) : null
  const senderPrivateKey = native ? '' : String(value.senderPrivateKey || '')
  const replyPubkey = normalizePubkey(native ? await operations.publicKey(senderHandle) : getNostrPublicKey(senderPrivateKey))
  const replyKemPublicKey = normalizeBootstrapKemPublicKey(value.replyKemPublicKey)
  if (!replyPubkey || !replyKemPublicKey) throw new Error('The join request has no native Nostr identity or ML-KEM-768 reply public key')
  const now = Date.now()
  const request = sanitizeJoinRequest({
    version: 4,
    type: 'gpq-group-join-request-v4',
    requestId: normalizeUuid(value.requestId) || randomUUID(),
    groupId: invite.groupId,
    createdAt: now,
    expiresAt: Math.min(invite.expiresAt, now + 48 * 60 * 60 * 1000),
    replyPubkey,
    replyKemPublicKey,
    applicant: value.applicant || {}
  }, invite.groupId, replyPubkey)
  const protection = await createJoinProtection(invite, replyPubkey, request.requestId)
  const sealed = native
    ? await sealPostQuantumBootstrapPayloadForPublicKey(request, replyPubkey, invite.bootstrapPubkey, invite.bootstrapKemPublicKey, value.kem, protection)
    : await sealPostQuantumBootstrapPayload(request, senderPrivateKey, invite.bootstrapPubkey, invite.bootstrapKemPublicKey, value.kem, protection)
  const event = native
    ? await createNip59GiftWrapWithSigner(sealed, senderHandle, invite.bootstrapPubkey, request.expiresAt, operations)
    : createNip59GiftWrap(sealed, senderPrivateKey, invite.bootstrapPubkey, request.expiresAt)
  const published = await publishToRelays(invite.relays, event, value.networkPolicy)
  return { request, protection: { proofOfWorkDifficulty: protection.proofOfWorkDifficulty, capabilityId: protection.capabilityId }, eventId: event.id, accepted: published.accepted, failed: published.failed, invite }
}

export async function syncGroupJoinRequests(value = {}) {
  const groupId = normalizeUuid(value.groupId)
  const bootstrapKemPrivateKey = normalizeBootstrapKemPrivateKey(value.bootstrapKemPrivateKey)
  if (!bootstrapKemPrivateKey) throw new Error('The group ML-KEM-768 bootstrap private key is unavailable')
  if (!value.abuseGuard || typeof value.abuseGuard.inspect !== 'function') throw new Error('The bootstrap abuse guard is unavailable')
  const recipientHandle = String(value.recipientHandle || '')
  const native = /^gpqvault:v1:[0-9a-f]{64}$/.test(recipientHandle)
  const operations = native ? requireNativeNostrOperations(value.nostr) : null
  const identity = native ? { publicKey: normalizePubkey(await operations.publicKey(recipientHandle)) } : deriveGroupBootstrapIdentity(groupId, value.bootstrapSecret)
  if (!identity.publicKey) throw new Error('The group bootstrap Nostr identity is unavailable')
  const invite = sanitizeInvite({ ...value.invite, groupId, bootstrapPubkey: identity.publicKey })
  const found = native
    ? await queryGiftWrapsWithSigner(value.relays, recipientHandle, value.since, value.networkPolicy, operations)
    : await queryGiftWraps(value.relays, identity.privateKey, value.since, value.networkPolicy)
  const requests = new Map()
  let consumedCapabilityId = String(value.consumedCapabilityId || '')
  let consumedRequestId = normalizeUuid(value.consumedRequestId)
  for (const event of found.events) {
    let inspection = null
    try {
      const protection = validateJoinEnvelopeCheap(event.payload, invite, event.senderPubkey)
      inspection = value.abuseGuard.inspect({
        groupId,
        sourcePubkey: event.senderPubkey,
        relay: event.relay,
        eventId: event.id,
        protection,
        invite,
        maximumPendingJoins: invite.abusePolicy.maximumPendingJoins,
        consumedCapabilityId,
        consumedRequestId
      })
      const payload = native
        ? await openPostQuantumBootstrapPayloadForPublicKey(event.payload, event.senderPubkey, identity.publicKey, bootstrapKemPrivateKey, value.kem)
        : await openPostQuantumBootstrapPayload(event.payload, event.senderPubkey, identity.privateKey, bootstrapKemPrivateKey, value.kem)
      const request = sanitizeJoinRequest(payload, groupId, event.senderPubkey)
      if (request.requestId !== protection.requestId) throw new Error('The decrypted join request does not match its stateless challenge')
      value.abuseGuard.accept(groupId, request.requestId, request.expiresAt)
      requests.set(request.requestId, { ...request, capabilityId: protection.capabilityId, eventId: event.id, relay: event.relay, proofOfWorkDifficulty: protection.proofOfWorkDifficulty })
      if (invite.abusePolicy.singleUse) {
        consumedCapabilityId = invite.capabilityId
        consumedRequestId = request.requestId
        break
      }
    } catch (error) {
      if (inspection) {
        try { value.abuseGuard.rejectDecapsulation(groupId, inspection.sourceKey) } catch {}
      } else {
        try { value.abuseGuard.rejectCheap(groupId, event.senderPubkey, error?.message) } catch {}
      }
    }
  }
  return {
    requests: [...requests.values()].sort((left, right) => left.createdAt - right.createdAt),
    respondingRelays: found.respondingRelays,
    bootstrapPubkey: identity.publicKey,
    consumedCapabilityId,
    consumedRequestId,
    abuseStats: value.abuseGuard.stats(groupId)
  }
}

function sanitizeAdmission(payload, expectedGroupId, senderPubkey) {
  if (payload?.version !== 4 || payload?.type !== 'gpq-group-admission-v4' || normalizeUuid(payload.groupId) !== expectedGroupId || !normalizeUuid(payload.requestId)) throw new Error('The post-quantum group admission notice is invalid')
  const expiresAt = Number(payload.expiresAt)
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) throw new Error('The group admission notice expired')
  const inviteCode = String(payload.inviteCode || '')
  if (!inviteCode.startsWith('GPQO2:') || inviteCode.length > 65536) throw new Error('The group admission notice requires a GPQO2 post-quantum onion invitation')
  const responderFingerprint = normalizeFingerprint(payload.responderFingerprint)
  const commit = payload.commit && typeof payload.commit === 'object' && !Array.isArray(payload.commit) ? payload.commit : null
  if (!responderFingerprint || !commit || commit?.proposal?.action !== 'add_member') throw new Error('The group admission notice is incomplete')
  return { version: 4, type: 'gpq-group-admission-v4', groupId: expectedGroupId, requestId: normalizeUuid(payload.requestId), expiresAt, inviteCode, responderFingerprint, responderPubkey: senderPubkey, commit }
}

export async function publishGroupAdmissionNotice(value = {}) {
  const groupId = normalizeUuid(value.groupId)
  const recipientPubkey = normalizePubkey(value.recipientPubkey)
  const recipientKemPublicKey = normalizeBootstrapKemPublicKey(value.recipientKemPublicKey)
  if (!groupId || !recipientPubkey || !recipientKemPublicKey) throw new Error('The group admission recipient or ML-KEM key is invalid')
  const senderHandle = String(value.senderHandle || '')
  const native = /^gpqvault:v1:[0-9a-f]{64}$/.test(senderHandle)
  const operations = native ? requireNativeNostrOperations(value.nostr) : null
  const senderPrivateKey = native ? '' : String(value.senderPrivateKey || '')
  const senderPubkey = normalizePubkey(native ? await operations.publicKey(senderHandle) : getNostrPublicKey(senderPrivateKey))
  if (!senderPubkey) throw new Error('The group admission signer is invalid')
  const now = Date.now()
  const payload = sanitizeAdmission({
    version: 4,
    type: 'gpq-group-admission-v4',
    groupId,
    requestId: value.requestId,
    expiresAt: now + Math.max(5 * 60, Math.min(60 * 60, Number(value.expiresSeconds || 15 * 60))) * 1000,
    inviteCode: value.inviteCode,
    responderFingerprint: value.responderFingerprint,
    commit: value.commit
  }, groupId, senderPubkey)
  const sealed = native
    ? await sealPostQuantumBootstrapPayloadForPublicKey(payload, senderPubkey, recipientPubkey, recipientKemPublicKey, value.kem)
    : await sealPostQuantumBootstrapPayload(payload, senderPrivateKey, recipientPubkey, recipientKemPublicKey, value.kem)
  const event = native
    ? await createNip59GiftWrapWithSigner(sealed, senderHandle, recipientPubkey, payload.expiresAt, operations)
    : createNip59GiftWrap(sealed, senderPrivateKey, recipientPubkey, payload.expiresAt)
  const published = await publishToRelays(value.relays, event, value.networkPolicy)
  return { payload, eventId: event.id, accepted: published.accepted, failed: published.failed }
}

export async function syncGroupAdmissionNotices(value = {}) {
  const invite = parseGroupBootstrapInvite(value.inviteCode)
  const recipientHandle = String(value.recipientHandle || '')
  const native = /^gpqvault:v1:[0-9a-f]{64}$/.test(recipientHandle)
  const operations = native ? requireNativeNostrOperations(value.nostr) : null
  const recipientPrivateKey = native ? '' : String(value.recipientPrivateKey || '')
  const recipientPubkey = normalizePubkey(native ? await operations.publicKey(recipientHandle) : getNostrPublicKey(recipientPrivateKey))
  const recipientKemPrivateKey = normalizeBootstrapKemPrivateKey(value.recipientKemPrivateKey)
  if (!recipientPubkey || !recipientKemPrivateKey) throw new Error('The pending admission Nostr or ML-KEM-768 private capability is unavailable')
  const expectedRequestId = normalizeUuid(value.requestId)
  const found = native
    ? await queryGiftWrapsWithSigner(invite.relays, recipientHandle, value.since, value.networkPolicy, operations)
    : await queryGiftWraps(invite.relays, recipientPrivateKey, value.since, value.networkPolicy)
  const notices = new Map()
  for (const event of found.events) {
    let inspection = null
    try {
      if (value.abuseGuard?.inspectAdmission) inspection = value.abuseGuard.inspectAdmission({ groupId: invite.groupId, sourcePubkey: event.senderPubkey, relay: event.relay, eventId: event.id })
      const payload = native
        ? await openPostQuantumBootstrapPayloadForPublicKey(event.payload, event.senderPubkey, recipientPubkey, recipientKemPrivateKey, value.kem)
        : await openPostQuantumBootstrapPayload(event.payload, event.senderPubkey, recipientPrivateKey, recipientKemPrivateKey, value.kem)
      const notice = sanitizeAdmission(payload, invite.groupId, event.senderPubkey)
      if (expectedRequestId && notice.requestId !== expectedRequestId) continue
      notices.set(`${notice.requestId}:${notice.responderFingerprint}`, { ...notice, eventId: event.id, relay: event.relay })
    } catch (error) {
      if (inspection) {
        try { value.abuseGuard.rejectDecapsulation(invite.groupId, inspection.sourceKey) } catch {}
      } else if (value.abuseGuard?.rejectCheap) {
        try { value.abuseGuard.rejectCheap(invite.groupId, event.senderPubkey, error?.message) } catch {}
      }
    }
  }
  return { notices: [...notices.values()].sort((left, right) => left.expiresAt - right.expiresAt), respondingRelays: found.respondingRelays, invite, abuseStats: value.abuseGuard?.stats ? value.abuseGuard.stats(invite.groupId) : null }

}
