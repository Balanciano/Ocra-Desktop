import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'

const MAX_BUNDLE_BYTES = 512 * 1024
const MAX_TEXT_UNITS = 64 * 1024
const MIN_RETENTION_MS = 60 * 1000
const MAX_RETENTION_MS = 7 * 24 * 60 * 60 * 1000
const DIRECT_DEFAULT_MS = 24 * 60 * 60 * 1000
const GROUP_DEFAULT_MS = 6 * 60 * 60 * 1000
const HANDLE_PATTERN = /^gpqvault:v1:[0-9a-f]{64}$/

function uuid(value) {
  const text = String(value || '').toLowerCase()
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text)) throw new Error('Invalid bundle identifier')
  return text
}

function fingerprint(value) {
  const text = String(value || '').toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(text)) throw new Error('Invalid identity fingerprint')
  return text
}

function keyHandle(value) {
  const handle = String(value || '')
  if (!HANDLE_PATTERN.test(handle)) throw new Error('Invalid offline-delivery key handle')
  return handle
}

function cryptoProvider(value) {
  if (!value || typeof value.seal !== 'function' || typeof value.open !== 'function' || typeof value.hmac !== 'function') throw new Error('Native offline-delivery cryptography is unavailable')
  return value
}

function boundedRetention(value, maximum) {
  const max = Math.max(MIN_RETENTION_MS, Math.min(MAX_RETENTION_MS, Number(maximum || MAX_RETENTION_MS)))
  return Math.max(MIN_RETENTION_MS, Math.min(max, Number(value || max)))
}

function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  const keys = Object.keys(value || {}).sort()
  return `{${keys.map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function aadFor(header) {
  return Buffer.from(`GooglePQShare/SealedOffline/1\0${canonical(header)}`, 'utf8')
}

function normalizePayload(value) {
  const kind = String(value?.kind || '')
  if (!['message', 'file_offer', 'deletion', 'group_control'].includes(kind)) throw new Error('Unsupported sealed-delivery payload')
  const body = value?.body && typeof value.body === 'object' && !Array.isArray(value.body) ? structuredClone(value.body) : {}
  if (kind === 'message') {
    const text = String(body.text || '')
    if (!text || text.length > MAX_TEXT_UNITS) throw new Error('Offline message is empty or too long')
    body.text = text
  }
  const clear = Buffer.from(canonical({ kind, body }), 'utf8')
  if (!clear.length || clear.length > MAX_BUNDLE_BYTES) {
    clear.fill(0)
    throw new Error('Offline bundle exceeds 512 KiB')
  }
  return { kind, body, clear }
}

function decodeBase64Url(value, expectedBytes, maximumBytes = expectedBytes) {
  const text = String(value || '')
  if (!text || !/^[A-Za-z0-9_-]+$/.test(text)) throw new Error('Malformed native cryptographic output')
  const bytes = Buffer.from(text, 'base64url')
  if (bytes.length < expectedBytes || bytes.length > maximumBytes || bytes.toString('base64url') !== text) {
    bytes.fill(0)
    throw new Error('Malformed native cryptographic output')
  }
  return bytes
}

function headerForBundle(bundle) {
  return {
    protocol: Number(bundle?.protocol), id: uuid(bundle?.id), kind: String(bundle?.kind || ''),
    senderFingerprint: fingerprint(bundle?.senderFingerprint), recipientFingerprint: fingerprint(bundle?.recipientFingerprint),
    groupId: bundle?.groupId ? uuid(bundle.groupId) : '', createdAt: Number(bundle?.createdAt), expiresAt: Number(bundle?.expiresAt), replayId: String(bundle?.replayId || '')
  }
}

export async function sealOfflineBundle(value = {}, operations) {
  if (value.recipientAllowsOffline === false) throw new Error('The recipient disabled offline delivery')
  const crypto = cryptoProvider(operations)
  const encryptionKey = keyHandle(value.encryptionKey)
  const senderFingerprint = fingerprint(value.senderFingerprint)
  const recipientFingerprint = fingerprint(value.recipientFingerprint)
  const groupId = value.groupId ? uuid(value.groupId) : ''
  const id = value.id ? uuid(value.id) : randomUUID()
  const createdAt = Date.now()
  const policyMaximum = groupId ? Number(value.groupMaximumRetentionMs || GROUP_DEFAULT_MS) : Number(value.contactMaximumRetentionMs || DIRECT_DEFAULT_MS)
  const retentionMs = boundedRetention(value.retentionMs, policyMaximum)
  const expiresAt = createdAt + retentionMs
  const replayId = randomBytes(16).toString('hex')
  const { kind, body, clear } = normalizePayload(value.payload)
  const header = { protocol: 1, id, kind, senderFingerprint, recipientFingerprint, groupId, createdAt, expiresAt, replayId }
  const aad = aadFor(header)
  let ciphertext = null
  let nonce = null
  let tag = null
  try {
    const sealed = await crypto.seal(encryptionKey, clear, aad)
    nonce = decodeBase64Url(sealed?.nonce, 12)
    ciphertext = decodeBase64Url(sealed?.ciphertext, 1, MAX_BUNDLE_BYTES + 32)
    tag = decodeBase64Url(sealed?.tag, 16)
    const digest = createHash('sha256').update(aad).update(nonce).update(ciphertext).update(tag).digest('hex')
    return { ...header, nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url'), digest }
  } finally {
    clear.fill(0)
    nonce?.fill(0)
    ciphertext?.fill(0)
    tag?.fill(0)
    aad.fill(0)
    if (body && typeof body === 'object') for (const keyName of Object.keys(body)) if (typeof body[keyName] === 'string') body[keyName] = ''
  }
}

export async function openOfflineBundle(bundle, value = {}, operations) {
  if (value.recipientAllowsOffline === false) throw new Error('Offline delivery is disabled')
  const crypto = cryptoProvider(operations)
  const encryptionKey = keyHandle(value.encryptionKey)
  const now = Number(value.now || Date.now())
  const header = headerForBundle(bundle)
  if (header.protocol !== 1 || !/^[0-9a-f]{32}$/.test(header.replayId)) throw new Error('Malformed offline bundle header')
  if (header.recipientFingerprint !== fingerprint(value.recipientFingerprint)) throw new Error('Offline bundle recipient mismatch')
  if (!Number.isFinite(header.createdAt) || !Number.isFinite(header.expiresAt) || header.expiresAt <= now || header.expiresAt > header.createdAt + MAX_RETENTION_MS) throw new Error('Offline bundle expired or has invalid retention')
  if (value.replayCache?.has(header.replayId)) throw new Error('Offline bundle replay detected')
  const nonce = decodeBase64Url(bundle?.nonce, 12)
  const ciphertext = decodeBase64Url(bundle?.ciphertext, 1, MAX_BUNDLE_BYTES + 32)
  const tag = decodeBase64Url(bundle?.tag, 16)
  const aad = aadFor(header)
  const expectedDigest = createHash('sha256').update(aad).update(nonce).update(ciphertext).update(tag).digest()
  const suppliedDigest = Buffer.from(String(bundle?.digest || ''), 'hex')
  let clear = null
  try {
    if (suppliedDigest.length !== 32 || !timingSafeEqual(expectedDigest, suppliedDigest)) throw new Error('Offline bundle digest mismatch')
    clear = await crypto.open(encryptionKey, nonce, ciphertext, tag, aad)
    if (!Buffer.isBuffer(clear) || !clear.length || clear.length > MAX_BUNDLE_BYTES) throw new Error('The native vault returned invalid offline plaintext')
    const parsed = JSON.parse(clear.toString('utf8'))
    const normalized = normalizePayload(parsed)
    normalized.clear.fill(0)
    value.replayCache?.add(header.replayId)
    return { ...header, payload: { kind: normalized.kind, body: normalized.body } }
  } finally {
    clear?.fill(0)
    nonce.fill(0)
    ciphertext.fill(0)
    tag.fill(0)
    aad.fill(0)
    expectedDigest.fill(0)
    suppliedDigest.fill(0)
  }
}

async function controlMac(type, value, handle, operations) {
  const crypto = cryptoProvider(operations)
  const message = Buffer.from(`GooglePQShare/SealedOffline/${type}/1\0${canonical(value)}`, 'utf8')
  try {
    const result = await crypto.hmac(keyHandle(handle), message)
    const digest = Buffer.isBuffer(result) ? Buffer.from(result) : decodeBase64Url(result, 32)
    try {
      if (digest.length !== 32) throw new Error('The native vault returned an invalid control MAC')
      return digest.toString('base64url')
    } finally { digest.fill(0) }
  } finally { message.fill(0) }
}

export async function createOfflineAcknowledgement(value = {}, operations) {
  const body = { protocol: 1, type: 'ack', bundleId: uuid(value.bundleId), recipientFingerprint: fingerprint(value.recipientFingerprint), acknowledgedAt: Date.now(), replayId: randomBytes(16).toString('hex') }
  return { ...body, mac: await controlMac('ack', body, value.encryptionKey, operations) }
}

export async function createOfflineTombstone(value = {}, operations) {
  const body = { protocol: 1, type: 'tombstone', bundleId: uuid(value.bundleId), senderFingerprint: fingerprint(value.senderFingerprint), revokedAt: Date.now(), expiresAt: Date.now() + boundedRetention(value.retentionMs, MAX_RETENTION_MS), replayId: randomBytes(16).toString('hex') }
  return { ...body, mac: await controlMac('tombstone', body, value.encryptionKey, operations) }
}

export async function verifyOfflineControl(value = {}, encryptionKey, operations) {
  const supplied = Buffer.from(String(value.mac || ''), 'base64url')
  const body = { ...value }
  delete body.mac
  const expected = Buffer.from(await controlMac(String(value.type || ''), body, encryptionKey, operations), 'base64url')
  try { return supplied.length === expected.length && supplied.length === 32 && timingSafeEqual(supplied, expected) } finally { supplied.fill(0); expected.fill(0) }
}

export class SealedOfflineOutbox {
  #items = new Map()
  constructor(maximumItems = 256) { this.maximumItems = Math.max(1, Math.min(4096, Number(maximumItems || 256))) }
  add(bundle, routes = []) {
    if (this.#items.size >= this.maximumItems) throw new Error('Offline outbox is full')
    const item = { bundle: structuredClone(bundle), routes: [...new Set(routes.map(String))], state: 'pending', attempts: 0, nextAttemptAt: Date.now(), lastError: '' }
    this.#items.set(bundle.id, item)
    return structuredClone(item)
  }
  acknowledge(bundleId) { const item = this.#items.get(uuid(bundleId)); if (!item) return false; item.state = 'acknowledged'; this.#items.delete(bundleId); return true }
  revoke(bundleId) { const item = this.#items.get(uuid(bundleId)); if (!item) return false; item.state = 'revoked'; return true }
  fail(bundleId, error) { const item = this.#items.get(uuid(bundleId)); if (!item) return; item.attempts += 1; item.lastError = String(error || '').slice(0, 240); item.nextAttemptAt = Date.now() + Math.min(60 * 60 * 1000, 1000 * (2 ** Math.min(12, item.attempts))) }
  pending(now = Date.now()) { for (const [id, item] of this.#items) if (Number(item.bundle.expiresAt) <= now || item.state === 'acknowledged') this.#items.delete(id); return [...this.#items.values()].filter(item => item.state === 'pending' && item.nextAttemptAt <= now).map(item => structuredClone(item)) }
  stats() { return { pending: [...this.#items.values()].filter(item => item.state === 'pending').length, revoked: [...this.#items.values()].filter(item => item.state === 'revoked').length } }
  wipe() {
    for (const item of this.#items.values()) {
      if (item?.bundle) {
        item.bundle.ciphertext = ''
        item.bundle.tag = ''
        item.bundle.nonce = ''
        item.bundle.digest = ''
      }
      item.routes = []
      item.lastError = ''
    }
    this.#items.clear()
  }
}
