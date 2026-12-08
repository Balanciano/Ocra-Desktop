import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { createDhtIdentity, lookupDhtValue, parseDhtMagnet, publishDhtValue } from './dhtRendezvous.mjs'
import { getNostrPublicKey, signNostrEvent, signNostrEventWithSigner, verifyNostrEvent } from './nostrCrypto.mjs'
import { createPolicyWebSocket, validateNostrRelay } from './torNetwork.mjs'
import { decodeProtocolMessage, encodeCanonicalCbor, encodeProtocolMessage } from './protocolSerialization.mjs'

const nostrObjectKind = 1082
const nostrFrameKind = 1083
const nostrChunkBytes = 48 * 1024
const dhtSegmentBytes = 48 * 1024
const maximumNostrMessageBytes = 512 * 1024
const maximumNostrFrameBytes = 176 * 1024
const maximumDhtFrameBytes = 48 * 1024
const maximumMetadataBytes = 16 * 1024
const maximumRelays = 8
const maximumAuthors = 32
const maximumFrameBatch = 512
const defaultExpirySeconds = 24 * 60 * 60
const vaultHandlePattern = /^gpqvault:v1:[0-9a-f]{64}$/

function normalizeUuid(value) {
  const text = String(value || '').toLowerCase()
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text) ? text : ''
}

function normalizeSequence(value) {
  const number = Number(value)
  if (!Number.isSafeInteger(number) || number < 0) throw new Error('The stream sequence is invalid')
  return number
}

function capabilityBuffer(value, label = 'transport capability') {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error(`The ${label} is invalid`)
  const buffer = Buffer.from(text, 'base64url')
  if (buffer.length !== 32 || buffer.toString('base64url') !== text) {
    buffer.fill(0)
    throw new Error(`The ${label} is invalid`)
  }
  return buffer
}

function boundedScope(value) {
  const scope = String(value || '')
  if (!scope || Buffer.byteLength(scope, 'utf8') > 768) throw new Error('The data-transport scope is invalid')
  return scope
}

function normalizeMetadata(value = {}) {
  const encoded = encodeCanonicalCbor(value && typeof value === 'object' && !Array.isArray(value) ? value : {}, { maximumBytes: maximumMetadataBytes })
  if (encoded.length > maximumMetadataBytes) {
    encoded.fill(0)
    throw new Error('The data-transport metadata exceeds 16 KiB')
  }
  const result = structuredClone(value && typeof value === 'object' && !Array.isArray(value) ? value : {})
  encoded.fill(0)
  return result
}

function normalizeStreamMetadata(value = {}) {
  const encoded = encodeCanonicalCbor(value && typeof value === 'object' && !Array.isArray(value) ? value : {}, { maximumBytes: 4 * 1024 })
  if (encoded.length > 4 * 1024) {
    encoded.fill(0)
    throw new Error('The stream metadata exceeds 4 KiB')
  }
  const result = structuredClone(value && typeof value === 'object' && !Array.isArray(value) ? value : {})
  encoded.fill(0)
  return result
}

function safeName(value) {
  return String(value || 'transport-object').replace(/[\\/:*?"<>|\0-\x1f]/g, '_').trim().slice(0, 180) || 'transport-object'
}

function sanitizeRelays(value, policy) {
  const result = []
  for (const item of Array.isArray(value) ? value.slice(0, maximumRelays) : []) {
    try { result.push(validateNostrRelay(item, policy)) } catch {}
  }
  return [...new Set(result)]
}

function sanitizeAuthors(value) {
  return [...new Set((Array.isArray(value) ? value : []).map(item => String(item || '').toLowerCase()).filter(item => /^[0-9a-f]{64}$/.test(item)))].slice(0, maximumAuthors)
}

function objectTopic(capabilityValue, scopeValue) {
  const capability = capabilityBuffer(capabilityValue)
  const topic = createHmac('sha256', capability).update('GooglePQShare/FullData/Nostr/topic/v1\0').update(boundedScope(scopeValue), 'utf8').digest('hex')
  capability.fill(0)
  return topic
}

function objectKey(capabilityValue, scopeValue, objectIdValue) {
  const capability = capabilityBuffer(capabilityValue)
  const objectId = normalizeUuid(objectIdValue)
  if (!objectId) {
    capability.fill(0)
    throw new Error('The data object identifier is invalid')
  }
  const key = createHmac('sha256', capability).update('GooglePQShare/FullData/key/v1\0').update(boundedScope(scopeValue), 'utf8').update('\0').update(objectId, 'utf8').digest()
  capability.fill(0)
  return key
}

function streamKey(capabilityValue, scopeValue, channelValue) {
  const capability = capabilityBuffer(capabilityValue)
  const channel = String(channelValue || '')
  if (!channel || Buffer.byteLength(channel, 'utf8') > 512) {
    capability.fill(0)
    throw new Error('The stream channel identifier is invalid')
  }
  const key = createHmac('sha256', capability).update('GooglePQShare/FullData/stream-key/v1\0').update(boundedScope(scopeValue), 'utf8').update('\0').update(channel, 'utf8').digest()
  capability.fill(0)
  return key
}

function fullDataProtocolBody(value, expiresAt = 0) {
  const kind = String(value?.type || '')
  const sequence = normalizeSequence(value?.sequence ?? value?.index ?? 0)
  const createdAt = Number(value?.sentAt ?? value?.updatedAt ?? Date.now())
  const replayId = `${String(value?.objectId || value?.channelId || kind).slice(0, 96)}:${sequence}`.slice(0, 128)
  return { kind, sequence, createdAt, expiresAt: Number(expiresAt || 0), replayId, payload: value }
}

function sealJson(key, value, aad, expiresAt = 0) {
  const protocolBody = fullDataProtocolBody(value, expiresAt)
  const clear = encodeProtocolMessage('full_data_message', protocolBody, { sequence: protocolBody.sequence, createdAt: protocolBody.createdAt, expiresAt: protocolBody.expiresAt, replayId: protocolBody.replayId })
  if (!clear.length || clear.length > maximumNostrMessageBytes) {
    clear.fill(0)
    throw new Error('The encrypted transport frame is too large')
  }
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
  const tag = cipher.getAuthTag()
  clear.fill(0)
  const result = { n: nonce.toString('base64url'), c: ciphertext.toString('base64url'), t: tag.toString('base64url') }
  nonce.fill(0)
  ciphertext.fill(0)
  tag.fill(0)
  return result
}

function openJson(key, value, aad) {
  const nonce = Buffer.isBuffer(value?.n) ? Buffer.from(value.n) : Buffer.from(String(value?.n || ''), 'base64url')
  const ciphertext = Buffer.isBuffer(value?.c) ? Buffer.from(value.c) : Buffer.from(String(value?.c || ''), 'base64url')
  const tag = Buffer.isBuffer(value?.t) ? Buffer.from(value.t) : Buffer.from(String(value?.t || ''), 'base64url')
  if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > maximumNostrMessageBytes) throw new Error('The encrypted transport frame is malformed')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(tag)
  const clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  try {
    return decodeProtocolMessage('full_data_message', clear).body.payload
  } finally {
    nonce.fill(0)
    ciphertext.fill(0)
    tag.fill(0)
    clear.fill(0)
  }
}

async function sealTransport(value, key, payload, aad, expiresAt = 0, domain = 'file') {
  if (!vaultHandlePattern.test(String(value.encryptionCapability || ''))) return sealJson(key, payload, aad, expiresAt)
  if (typeof value.crypto?.sealGroupPayload !== 'function' || !normalizeUuid(value.groupId)) throw new Error('Native group transport encryption is unavailable')
  const protocolBody = fullDataProtocolBody(payload, expiresAt)
  const clear = encodeProtocolMessage('full_data_message', protocolBody, { sequence: protocolBody.sequence, createdAt: protocolBody.createdAt, expiresAt: protocolBody.expiresAt, replayId: protocolBody.replayId })
  try {
    const sealed = await value.crypto.sealGroupPayload(value.encryptionCapability, clear, { domain, groupId: normalizeUuid(value.groupId), scope: String(aad).slice(0, 512), keyVersion: Math.max(1, Number(value.keyVersion || 1)) })
    return { n: String(sealed.nonce || ''), c: String(sealed.ciphertext || ''), t: String(sealed.tag || '') }
  } finally {
    clear.fill(0)
  }
}

async function openTransport(value, key, envelope, aad, domain = 'file') {
  if (!vaultHandlePattern.test(String(value.encryptionCapability || ''))) return openJson(key, envelope, aad)
  if (typeof value.crypto?.openGroupPayload !== 'function' || !normalizeUuid(value.groupId)) throw new Error('Native group transport opening is unavailable')
  const clear = await value.crypto.openGroupPayload(value.encryptionCapability, { nonce: envelope.n, ciphertext: envelope.c, tag: envelope.t }, { domain, groupId: normalizeUuid(value.groupId), scope: String(aad).slice(0, 512), keyVersion: Math.max(1, Number(value.keyVersion || 1)) })
  try { return decodeProtocolMessage('full_data_message', clear).body.payload } finally { clear.fill(0) }
}

async function signTransportEvent(value, unsigned) {
  const handle = String(value.signerHandle || '')
  return vaultHandlePattern.test(handle) ? await signNostrEventWithSigner(unsigned, handle, value.signer || {}) : signNostrEvent(unsigned, value.privateKey)
}

function encodeFullDataCiphertext(envelope, metadata = {}) {
  return encodeProtocolMessage('full_data_ciphertext', {
    version: 1,
    nonce: Buffer.from(String(envelope?.n || ''), 'base64url'),
    ciphertext: Buffer.from(String(envelope?.c || ''), 'base64url'),
    tag: Buffer.from(String(envelope?.t || ''), 'base64url')
  }, metadata)
}

function decodeFullDataCiphertext(value) {
  const packet = Buffer.isBuffer(value) ? Buffer.from(value) : Buffer.from(String(value || '').replace(/^GPQCBOR1:/, ''), 'base64url')
  try {
    const body = decodeProtocolMessage('full_data_ciphertext', packet).body
    return { n: body.nonce.toString('base64url'), c: body.ciphertext.toString('base64url'), t: body.tag.toString('base64url') }
  } finally {
    packet.fill(0)
  }
}

function nostrCiphertextContent(envelope, metadata = {}) {
  const packet = encodeFullDataCiphertext(envelope, metadata)
  try { return `GPQCBOR1:${packet.toString('base64url')}` } finally { packet.fill(0) }
}

function boundedRelayText(value) {
  const text = typeof value === 'string' ? value : String(value || '')
  if (Buffer.byteLength(text, 'utf8') > maximumNostrMessageBytes) throw new Error('The Nostr data response exceeded its safety bound')
  return text
}

async function publishRelay(relayValue, event, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumNostrMessageBytes })
    let settled = false
    const finish = (ok, detail) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.close() } catch {}
      if (ok) resolve({ relay, detail: String(detail || '').slice(0, 240) })
      else reject(new Error(String(detail || 'The Nostr relay rejected the data frame').slice(0, 240)))
    }
    const timer = setTimeout(() => finish(false, 'Timed out while publishing a Nostr data frame'), 15000)
    socket.onopen = () => socket.send(JSON.stringify(['EVENT', event]))
    socket.onerror = () => finish(false, 'The Nostr data relay connection failed')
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

async function publishEventToRelays(relays, event, policy) {
  const responses = await Promise.allSettled(relays.map(relay => publishRelay(relay, event, policy)))
  const accepted = responses.filter(result => result.status === 'fulfilled').map(result => result.value)
  if (!accepted.length) throw new Error(responses.map(result => result.status === 'rejected' ? result.reason?.message : '').filter(Boolean).join('; ') || 'No Nostr relay accepted the data frame')
  return { accepted, failed: responses.length - accepted.length }
}

async function queryRelay(relayValue, filters, policy, timeoutMs = 12000) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumNostrMessageBytes })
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
    const timer = setTimeout(() => finish(), Math.max(2000, Math.min(30000, Number(timeoutMs || 12000))))
    socket.onopen = () => socket.send(JSON.stringify(['REQ', subscription, ...filters]))
    socket.onerror = () => finish(new Error('The Nostr data query failed'))
    socket.onmessage = message => {
      try {
        const value = JSON.parse(boundedRelayText(message.data))
        if (!Array.isArray(value)) return
        if (value[0] === 'EVENT' && value[1] === subscription && value[2]?.id && !seen.has(value[2].id)) {
          seen.add(value[2].id)
          events.push(value[2])
        }
        if (value[0] === 'EOSE' && value[1] === subscription) finish()
        if (value[0] === 'CLOSED' && value[1] === subscription) finish(new Error(String(value[2] || 'The relay closed the data query')))
      } catch {}
    }
  })
}

function eventTag(event, name) {
  const tag = Array.isArray(event?.tags) ? event.tags.find(item => Array.isArray(item) && item[0] === name) : null
  return tag ? String(tag[1] || '') : ''
}

function unsignedDataEvent(kind, topic, objectId, marker, content, expiresAt) {
  return {
    created_at: Math.floor(Date.now() / 1000),
    kind,
    tags: [['d', topic], ['x', objectId], ['c', marker], ['t', 'googlepqshare-full-data-v1'], ['expiration', String(Math.floor(expiresAt / 1000))]],
    content
  }
}

async function hashFile(filePath) {
  const hash = createHash('sha256')
  let size = 0
  const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 })
  for await (const chunk of stream) {
    hash.update(chunk)
    size += chunk.length
    chunk.fill(0)
  }
  return { size, sha256: hash.digest('hex') }
}

async function hashPath(filePath) {
  const hash = createHash('sha256')
  const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 })
  for await (const chunk of stream) {
    hash.update(chunk)
    chunk.fill(0)
  }
  return hash.digest('hex')
}

async function ensureOutputPath(directoryValue, objectId, name) {
  const directory = path.resolve(String(directoryValue || ''))
  if (!directory) throw new Error('The output directory is invalid')
  await fs.promises.mkdir(directory, { recursive: true, mode: 0o700 })
  const target = path.join(directory, `${objectId}-${safeName(name)}`)
  return { target, partial: `${target}.gpqpart` }
}

function validateManifest(value, objectId) {
  if (value?.v !== 1 || value?.type !== 'manifest' || normalizeUuid(value.objectId) !== objectId) throw new Error('The data-object manifest is invalid')
  const size = Number(value.size)
  const chunks = Number(value.chunks)
  const chunkSize = Number(value.chunkSize)
  const sha256 = String(value.sha256 || '').toLowerCase()
  if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(chunks) || chunks < 0 || !Number.isSafeInteger(chunkSize) || chunkSize < 1 || !/^[0-9a-f]{64}$/.test(sha256)) throw new Error('The data-object manifest bounds are invalid')
  if (chunks !== Math.ceil(size / chunkSize)) throw new Error('The data-object manifest chunk count is inconsistent')
  return { objectId, size, chunks, chunkSize, sha256, name: safeName(value.name), mime: String(value.mime || 'application/octet-stream').slice(0, 128), metadata: normalizeMetadata(value.metadata || {}) }
}

function validateChunk(value, objectId, manifest, expectedIndex) {
  if (value?.v !== 1 || value?.type !== 'chunk' || normalizeUuid(value.objectId) !== objectId) throw new Error('The data chunk is invalid')
  const index = normalizeSequence(value.index)
  if (index !== expectedIndex || index >= manifest.chunks) throw new Error('The data chunk index is invalid')
  const data = Buffer.from(String(value.data || ''), 'base64url')
  const expected = index === manifest.chunks - 1 ? manifest.size - index * manifest.chunkSize : manifest.chunkSize
  if (data.length !== expected || data.toString('base64url') !== String(value.data || '')) {
    data.fill(0)
    throw new Error('The data chunk length is invalid')
  }
  return data
}

async function writeAt(handle, buffer, position) {
  let offset = 0
  while (offset < buffer.length) {
    const result = await handle.write(buffer, offset, buffer.length - offset, position + offset)
    if (!result.bytesWritten) throw new Error('The destination file stopped accepting data')
    offset += result.bytesWritten
  }
}

function dhtSubMagnet(rootMagnetValue, scopeValue, namespaceValue) {
  const parsed = parseDhtMagnet(rootMagnetValue)
  const scope = boundedScope(scopeValue)
  const namespace = String(namespaceValue || '')
  if (!namespace || Buffer.byteLength(namespace, 'utf8') > 768) throw new Error('The DHT object namespace is invalid')
  const baseSalt = createHmac('sha256', parsed.capability).update('GooglePQShare/FullData/DHT/salt/v1\0').update(scope, 'utf8').update('\0').update(namespace, 'utf8').digest().subarray(0, 16)
  const suffix = Buffer.alloc(2)
  const salt0 = Buffer.concat([baseSalt, suffix])
  const target = createHash('sha1').update(parsed.publicKey).update(salt0).digest('hex')
  const parameters = new URLSearchParams()
  parameters.set('xt', `urn:btih:${target}`)
  parameters.set('dn', 'Ocra-full-data')
  parameters.set('x.gpqv', '1')
  parameters.set('x.gpqk', parsed.publicKey.toString('base64url'))
  parameters.set('x.gpqs', baseSalt.toString('base64url'))
  parameters.set('x.gpqc', parsed.capability.toString('base64url'))
  parsed.publicKey.fill(0)
  parsed.baseSalt.fill(0)
  parsed.capability.fill(0)
  parsed.target.fill(0)
  baseSalt.fill(0)
  suffix.fill(0)
  salt0.fill(0)
  return `magnet:?${parameters.toString()}`
}

async function mapConcurrent(items, concurrency, worker) {
  const result = Array(items.length)
  let next = 0
  const runners = Array.from({ length: Math.max(1, Math.min(items.length || 1, concurrency)) }, async () => {
    while (true) {
      const index = next
      next += 1
      if (index >= items.length) return
      result[index] = await worker(items[index], index)
    }
  })
  await Promise.all(runners)
  return result
}

async function mapRangeConcurrent(countValue, concurrencyValue, worker) {
  const count = Number(countValue)
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('The concurrent range is invalid')
  let next = 0
  const concurrency = Math.max(1, Math.min(count || 1, Number(concurrencyValue || 1)))
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (true) {
      const index = next
      next += 1
      if (index >= count) return
      await worker(index)
    }
  }))
}

export function deriveFullDataDhtMagnet(rootMagnet, scope, namespace) {
  return dhtSubMagnet(rootMagnet, scope, namespace)
}

export async function publishNostrObject(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No usable Nostr data relay is configured')
  const objectId = normalizeUuid(value.objectId) || randomUUID()
  const sourcePath = path.resolve(String(value.sourcePath || ''))
  const stat = await fs.promises.stat(sourcePath)
  if (!stat.isFile()) throw new Error('The data-object source is not a regular file')
  const scope = boundedScope(value.scope)
  const topic = objectTopic(value.capability, scope)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : objectKey(value.encryptionCapability || value.capability, scope, objectId)
  try {
    const inspected = await hashFile(sourcePath)
    const chunks = Math.ceil(inspected.size / nostrChunkBytes)
    const expiresAt = Date.now() + Math.max(60, Math.min(defaultExpirySeconds, Number(value.expiresSeconds || defaultExpirySeconds))) * 1000
    const metadata = normalizeMetadata(value.metadata || {})
    const manifest = { v: 1, type: 'manifest', objectId, size: inspected.size, chunks, chunkSize: nostrChunkBytes, sha256: inspected.sha256, name: safeName(value.name || path.basename(sourcePath)), mime: String(value.mime || 'application/octet-stream').slice(0, 128), metadata }
    const stream = fs.createReadStream(sourcePath, { highWaterMark: nostrChunkBytes })
    let index = 0
    let acceptedFrames = 0
    let failedFrames = 0
    for await (const chunk of stream) {
      try {
        const current = index
        index += 1
        const frame = { v: 1, type: 'chunk', objectId, index: current, data: chunk.toString('base64url') }
        const marker = String(current)
        const aad = `GooglePQShare/FullData/Nostr/v1/${topic}/${objectId}/${marker}`
        const event = await signTransportEvent(value, unsignedDataEvent(nostrObjectKind, topic, objectId, marker, nostrCiphertextContent(await sealTransport(value, key, frame, aad, expiresAt, 'file'), { sequence: frame.index, createdAt: Date.now(), expiresAt, replayId: `${objectId}:${frame.index}` }), expiresAt))
        const published = await publishEventToRelays(relays, event, value.networkPolicy)
        acceptedFrames += published.accepted.length
        failedFrames += published.failed
        value.onProgress?.({ transport: 'nostr', objectId, completed: Math.min(inspected.size, index * nostrChunkBytes), total: inspected.size, chunksCompleted: index, chunks })
      } finally {
        chunk.fill(0)
      }
    }
    const manifestAad = `GooglePQShare/FullData/Nostr/v1/${topic}/${objectId}/m`
    const manifestEvent = await signTransportEvent(value, unsignedDataEvent(nostrObjectKind, topic, objectId, 'm', nostrCiphertextContent(await sealTransport(value, key, manifest, manifestAad, expiresAt, 'file'), { sequence: 0, createdAt: Date.now(), expiresAt, replayId: `${objectId}:manifest` }), expiresAt))
    const manifestResult = await publishEventToRelays(relays, manifestEvent, value.networkPolicy)
    acceptedFrames += manifestResult.accepted.length
    failedFrames += manifestResult.failed
    return { ok: true, transport: 'nostr-full-data-v1', objectId, topic, author: vaultHandlePattern.test(String(value.signerHandle || '')) ? String((await value.signer.publicKey(value.signerHandle)) || '') : getNostrPublicKey(value.privateKey), size: inspected.size, sha256: inspected.sha256, chunks, acceptedFrames, failedFrames, expiresAt }
  } finally {
    key?.fill(0)
  }
}
export async function fetchNostrObject(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  const authors = sanitizeAuthors(value.authors)
  if (!relays.length || !authors.length) throw new Error('The Nostr data route is incomplete')
  const objectId = normalizeUuid(value.objectId)
  if (!objectId) throw new Error('The data object identifier is invalid')
  const scope = boundedScope(value.scope)
  const topic = objectTopic(value.capability, scope)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : objectKey(value.encryptionCapability || value.capability, scope, objectId)
  const manifestFilter = { kinds: [nostrObjectKind], authors, '#d': [topic], '#x': [objectId], '#c': ['m'], limit: 16 }
  const manifestResponses = await Promise.allSettled(relays.map(relay => queryRelay(relay, [manifestFilter], value.networkPolicy)))
  let manifest = null
  for (const response of manifestResponses) {
    if (response.status !== 'fulfilled') continue
    for (const event of response.value.events) {
      try {
        if (!verifyNostrEvent(event) || !authors.includes(event.pubkey) || event.kind !== nostrObjectKind || eventTag(event, 'd') !== topic || eventTag(event, 'x') !== objectId || eventTag(event, 'c') !== 'm') continue
        const envelope = decodeFullDataCiphertext(String(event.content || ''))
        const opened = await openTransport(value, key, envelope, `GooglePQShare/FullData/Nostr/v1/${topic}/${objectId}/m`, 'file')
        manifest = validateManifest(opened, objectId)
        break
      } catch {}
    }
    if (manifest) break
  }
  if (!manifest) {
    key?.fill(0)
    throw new Error('The Nostr data-object manifest was not found')
  }
  const output = await ensureOutputPath(value.outputDirectory, objectId, manifest.name)
  try {
    const existing = await fs.promises.stat(output.target).catch(() => null)
    if (existing?.isFile() && existing.size === manifest.size && await hashPath(output.target) === manifest.sha256) return { ok: true, transport: 'nostr-full-data-v1', ...manifest, path: output.target, reused: true }
    const handle = await fs.promises.open(output.partial, 'w+', 0o600)
    try {
      await handle.truncate(manifest.size)
      for (let offset = 0; offset < manifest.chunks; offset += 128) {
        const batch = Array.from({ length: Math.min(128, manifest.chunks - offset) }, (_, index) => offset + index)
        const filter = { kinds: [nostrObjectKind], authors, '#d': [topic], '#x': [objectId], '#c': batch.map(String), limit: Math.max(256, batch.length * 4) }
        const responses = await Promise.allSettled(relays.map(relay => queryRelay(relay, [filter], value.networkPolicy, 18000)))
        const found = new Map()
        for (const response of responses) {
          if (response.status !== 'fulfilled') continue
          for (const event of response.value.events) {
            try {
              if (!verifyNostrEvent(event) || !authors.includes(event.pubkey) || event.kind !== nostrObjectKind || eventTag(event, 'd') !== topic || eventTag(event, 'x') !== objectId) continue
              const marker = eventTag(event, 'c')
              const index = Number(marker)
              if (!batch.includes(index) || found.has(index)) continue
              const envelope = decodeFullDataCiphertext(String(event.content || ''))
              const opened = await openTransport(value, key, envelope, `GooglePQShare/FullData/Nostr/v1/${topic}/${objectId}/${marker}`, 'file')
              const data = validateChunk(opened, objectId, manifest, index)
              found.set(index, data)
            } catch {}
          }
        }
        const missing = batch.filter(index => !found.has(index))
        if (missing.length) throw new Error(`The Nostr data object is missing ${missing.length} chunk(s), beginning with ${missing[0]}`)
        for (const index of batch) {
          const data = found.get(index)
          await writeAt(handle, data, index * manifest.chunkSize)
          data.fill(0)
          value.onProgress?.({ transport: 'nostr', objectId, completed: Math.min(manifest.size, (index + 1) * manifest.chunkSize), total: manifest.size, chunksCompleted: index + 1, chunks: manifest.chunks })
        }
      }
      await handle.sync()
    } finally {
      await handle.close()
    }
    if (await hashPath(output.partial) !== manifest.sha256) throw new Error('The reconstructed Nostr data object failed its SHA-256 check')
    await fs.promises.rm(output.target, { force: true })
    await fs.promises.rename(output.partial, output.target)
    return { ok: true, transport: 'nostr-full-data-v1', ...manifest, path: output.target, reused: false }
  } catch (error) {
    await fs.promises.rm(output.partial, { force: true }).catch(() => {})
    throw error
  } finally {
    key?.fill(0)
  }
}

export async function publishDhtObject(value = {}) {
  const objectId = normalizeUuid(value.objectId) || randomUUID()
  const sourcePath = path.resolve(String(value.sourcePath || ''))
  const stat = await fs.promises.stat(sourcePath)
  if (!stat.isFile()) throw new Error('The DHT data-object source is not a regular file')
  const scope = boundedScope(value.scope)
  let parsed = null
  let capability = ''
  if (!value.encryptionCapability) {
    parsed = parseDhtMagnet(value.magnet)
    capability = parsed.capability.toString('base64url')
  }
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : objectKey(value.encryptionCapability || capability, scope, objectId)
  if (parsed) {
    parsed.publicKey.fill(0)
    parsed.baseSalt.fill(0)
    parsed.capability.fill(0)
    parsed.target.fill(0)
  }
  try {
    const inspected = await hashFile(sourcePath)
    const segments = Math.ceil(inspected.size / dhtSegmentBytes)
    const metadata = normalizeMetadata(value.metadata || {})
    const manifest = { v: 1, type: 'manifest', objectId, size: inspected.size, chunks: segments, chunkSize: dhtSegmentBytes, sha256: inspected.sha256, name: safeName(value.name || path.basename(sourcePath)), mime: String(value.mime || 'application/octet-stream').slice(0, 128), metadata }
    const handle = await fs.promises.open(sourcePath, 'r')
    try {
      await mapRangeConcurrent(segments, Math.max(1, Math.min(4, Number(value.concurrency || 2))), async index => {
        const length = index === segments - 1 ? inspected.size - index * dhtSegmentBytes : dhtSegmentBytes
        const data = Buffer.alloc(length)
        let read = 0
        try {
          while (read < length) {
            const result = await handle.read(data, read, length - read, index * dhtSegmentBytes + read)
            if (!result.bytesRead) throw new Error('The source file ended before its declared size')
            read += result.bytesRead
          }
          const frame = { v: 1, type: 'chunk', objectId, index, data: data.toString('base64url') }
          const aad = `GooglePQShare/FullData/DHT/v1/${scope}/${objectId}/${index}`
          const payload = encodeFullDataCiphertext(await sealTransport(value, key, frame, aad, 0, 'file'), { sequence: frame.index, createdAt: Date.now(), replayId: `${objectId}:${frame.index}` })
          try {
            const magnet = dhtSubMagnet(value.magnet, scope, `${objectId}:chunk:${index}`)
            await publishDhtValue(magnet, value.dhtSignerHandle || value.privateSeed, payload, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
          } finally {
            payload.fill(0)
          }
        } finally {
          data.fill(0)
        }
        value.onProgress?.({ transport: 'dht', objectId, completed: Math.min(inspected.size, (index + 1) * dhtSegmentBytes), total: inspected.size, chunksCompleted: index + 1, chunks: segments })
      })
    } finally {
      await handle.close()
    }
    const manifestAad = `GooglePQShare/FullData/DHT/v1/${scope}/${objectId}/manifest`
    const manifestPayload = encodeFullDataCiphertext(await sealTransport(value, key, manifest, manifestAad, 0, 'file'), { sequence: 0, createdAt: Date.now(), replayId: `${objectId}:manifest` })
    try {
      const manifestMagnet = dhtSubMagnet(value.magnet, scope, `${objectId}:manifest`)
      const result = await publishDhtValue(manifestMagnet, value.dhtSignerHandle || value.privateSeed, manifestPayload, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
      return { ok: true, transport: 'dht-full-data-v1', objectId, size: inspected.size, sha256: inspected.sha256, chunks: segments, manifestMagnet, sequence: result.sequence }
    } finally {
      manifestPayload.fill(0)
    }
  } finally {
    key?.fill(0)
  }
}
export async function fetchDhtObject(value = {}) {
  const objectId = normalizeUuid(value.objectId)
  if (!objectId) throw new Error('The DHT data object identifier is invalid')
  const scope = boundedScope(value.scope)
  const parsed = parseDhtMagnet(value.magnet)
  const capability = parsed.capability.toString('base64url')
  parsed.publicKey.fill(0)
  parsed.baseSalt.fill(0)
  parsed.capability.fill(0)
  parsed.target.fill(0)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : objectKey(value.encryptionCapability || capability, scope, objectId)
  let manifestPayload = null
  let output = null
  try {
    const manifestMagnet = dhtSubMagnet(value.magnet, scope, `${objectId}:manifest`)
    const manifestResult = await lookupDhtValue(manifestMagnet, value.options || {})
    manifestPayload = manifestResult.payload
    const envelope = decodeFullDataCiphertext(manifestPayload)
    const opened = await openTransport(value, key, envelope, `GooglePQShare/FullData/DHT/v1/${scope}/${objectId}/manifest`, 'file')
    const manifest = validateManifest(opened, objectId)
    output = await ensureOutputPath(value.outputDirectory, objectId, manifest.name)
    const existing = await fs.promises.stat(output.target).catch(() => null)
    if (existing?.isFile() && existing.size === manifest.size && await hashPath(output.target) === manifest.sha256) return { ok: true, transport: 'dht-full-data-v1', ...manifest, path: output.target, reused: true }
    const handle = await fs.promises.open(output.partial, 'w+', 0o600)
    try {
      await handle.truncate(manifest.size)
      await mapRangeConcurrent(manifest.chunks, Math.max(1, Math.min(6, Number(value.concurrency || 3))), async index => {
        const magnet = dhtSubMagnet(value.magnet, scope, `${objectId}:chunk:${index}`)
        const result = await lookupDhtValue(magnet, value.options || {})
        try {
          const segmentEnvelope = decodeFullDataCiphertext(result.payload)
          const openedSegment = await openTransport(value, key, segmentEnvelope, `GooglePQShare/FullData/DHT/v1/${scope}/${objectId}/${index}`, 'file')
          const data = validateChunk(openedSegment, objectId, manifest, index)
          try { await writeAt(handle, data, index * manifest.chunkSize) } finally { data.fill(0) }
        } finally {
          result.payload.fill(0)
        }
        value.onProgress?.({ transport: 'dht', objectId, completed: Math.min(manifest.size, (index + 1) * manifest.chunkSize), total: manifest.size, chunksCompleted: index + 1, chunks: manifest.chunks })
      })
      await handle.sync()
    } finally {
      await handle.close()
    }
    if (await hashPath(output.partial) !== manifest.sha256) throw new Error('The reconstructed DHT data object failed its SHA-256 check')
    await fs.promises.rm(output.target, { force: true })
    await fs.promises.rename(output.partial, output.target)
    return { ok: true, transport: 'dht-full-data-v1', ...manifest, path: output.target, reused: false }
  } catch (error) {
    if (output) await fs.promises.rm(output.partial, { force: true }).catch(() => {})
    throw error
  } finally {
    key?.fill(0)
    manifestPayload?.fill(0)
  }
}
export async function publishNostrFrame(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No usable Nostr stream relay is configured')
  const authorsPrivateKey = String(value.privateKey || '')
  const channelId = String(value.channelId || '')
  if (!channelId || Buffer.byteLength(channelId, 'utf8') > 512) throw new Error('The stream channel identifier is invalid')
  const sequence = normalizeSequence(value.sequence)
  const payload = Buffer.isBuffer(value.payload) ? Buffer.from(value.payload) : Buffer.from(String(value.payloadBase64 || ''), 'base64url')
  if (payload.length > maximumNostrFrameBytes) {
    payload.fill(0)
    throw new Error('A Nostr stream frame cannot exceed 176 KiB')
  }
  const scope = boundedScope(value.scope)
  const topic = objectTopic(value.capability, scope)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : streamKey(value.encryptionCapability || value.capability, scope, channelId)
  const metadata = normalizeStreamMetadata(value.metadata || {})
  const frame = { v: 1, type: 'stream', channelId, sequence, sentAt: Date.now(), final: Boolean(value.final), metadata, data: payload.toString('base64url') }
  payload.fill(0)
  const marker = String(sequence)
  const aad = `GooglePQShare/FullData/NostrStream/v1/${topic}/${channelId}/${marker}`
  const expiresAt = Date.now() + Math.max(60, Math.min(defaultExpirySeconds, Number(value.expiresSeconds || 300))) * 1000
  const unsigned = unsignedDataEvent(nostrFrameKind, topic, channelId, marker, nostrCiphertextContent(await sealTransport(value, key, frame, aad, expiresAt, 'message'), { sequence, createdAt: frame.sentAt, expiresAt, replayId: `${channelId}:${sequence}` }), expiresAt)
  const event = await signTransportEvent(value, unsigned)
  const published = await publishEventToRelays(relays, event, value.networkPolicy)
  key?.fill(0)
  return { ok: true, transport: 'nostr-stream-v1', channelId, sequence, eventId: event.id, accepted: published.accepted, failed: published.failed }
}

export async function fetchNostrFrames(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  const authors = sanitizeAuthors(value.authors)
  if (!relays.length || !authors.length) throw new Error('The Nostr stream route is incomplete')
  const channelId = String(value.channelId || '')
  if (!channelId || Buffer.byteLength(channelId, 'utf8') > 512) throw new Error('The stream channel identifier is invalid')
  const afterSequence = Number.isSafeInteger(Number(value.afterSequence)) ? Number(value.afterSequence) : -1
  const scope = boundedScope(value.scope)
  const topic = objectTopic(value.capability, scope)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : streamKey(value.encryptionCapability || value.capability, scope, channelId)
  const filter = { kinds: [nostrFrameKind], authors, '#d': [topic], '#x': [channelId], since: Math.floor(Number(value.since || Date.now() - 10 * 60 * 1000) / 1000), limit: maximumFrameBatch * 4 }
  const responses = await Promise.allSettled(relays.map(relay => queryRelay(relay, [filter], value.networkPolicy, 8000)))
  const frames = new Map()
  for (const response of responses) {
    if (response.status !== 'fulfilled') continue
    for (const event of response.value.events) {
      try {
        if (!verifyNostrEvent(event) || !authors.includes(event.pubkey) || event.kind !== nostrFrameKind || eventTag(event, 'd') !== topic || eventTag(event, 'x') !== channelId) continue
        const sequence = Number(eventTag(event, 'c'))
        if (!Number.isSafeInteger(sequence) || sequence <= afterSequence || frames.has(sequence)) continue
        const envelope = decodeFullDataCiphertext(String(event.content || ''))
        const opened = await openTransport(value, key, envelope, `GooglePQShare/FullData/NostrStream/v1/${topic}/${channelId}/${sequence}`, 'message')
        if (opened?.v !== 1 || opened?.type !== 'stream' || opened.channelId !== channelId || normalizeSequence(opened.sequence) !== sequence) continue
        const data = Buffer.from(String(opened.data || ''), 'base64url')
        if (data.length > maximumNostrFrameBytes || data.toString('base64url') !== String(opened.data || '')) {
          data.fill(0)
          continue
        }
        frames.set(sequence, { channelId, sequence, sentAt: Number(opened.sentAt || 0), final: Boolean(opened.final), metadata: normalizeStreamMetadata(opened.metadata || {}), payloadBase64: data.toString('base64url'), authorPubkey: event.pubkey })
        data.fill(0)
      } catch {}
    }
  }
  key?.fill(0)
  return { channelId, frames: [...frames.values()].sort((left, right) => left.sequence - right.sequence).slice(0, maximumFrameBatch), respondingRelays: responses.filter(result => result.status === 'fulfilled').length }
}

export async function publishDhtFrame(value = {}) {
  const channelId = String(value.channelId || '')
  if (!channelId || Buffer.byteLength(channelId, 'utf8') > 512) throw new Error('The DHT stream channel identifier is invalid')
  const sequence = normalizeSequence(value.sequence)
  const scope = boundedScope(value.scope)
  const parsed = parseDhtMagnet(value.magnet)
  const capability = parsed.capability.toString('base64url')
  parsed.publicKey.fill(0)
  parsed.baseSalt.fill(0)
  parsed.capability.fill(0)
  parsed.target.fill(0)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : streamKey(value.encryptionCapability || capability, scope, channelId)
  const payload = Buffer.isBuffer(value.payload) ? Buffer.from(value.payload) : Buffer.from(String(value.payloadBase64 || ''), 'base64url')
  if (payload.length > maximumDhtFrameBytes) {
    payload.fill(0)
    key?.fill(0)
    throw new Error('A DHT stream frame cannot exceed 48 KiB')
  }
  const frame = { v: 1, type: 'stream', channelId, sequence, sentAt: Date.now(), final: Boolean(value.final), metadata: normalizeStreamMetadata(value.metadata || {}), data: payload.toString('base64url') }
  payload.fill(0)
  const framePayload = encodeFullDataCiphertext(await sealTransport(value, key, frame, `GooglePQShare/FullData/DHTStream/v1/${scope}/${channelId}/${sequence}`, 0, 'message'), { sequence, createdAt: frame.sentAt, replayId: `${channelId}:${sequence}` })
  try {
    const frameMagnet = dhtSubMagnet(value.magnet, scope, `${channelId}:frame:${sequence}`)
    await publishDhtValue(frameMagnet, value.dhtSignerHandle || value.privateSeed, framePayload, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
    const head = { v: 1, type: 'head', channelId, sequence, updatedAt: Date.now() }
    const headPayload = encodeFullDataCiphertext(await sealTransport(value, key, head, `GooglePQShare/FullData/DHTStream/v1/${scope}/${channelId}/head`, 0, 'message'), { sequence, createdAt: head.updatedAt, replayId: `${channelId}:head:${sequence}` })
    try {
      const headMagnet = dhtSubMagnet(value.magnet, scope, `${channelId}:head`)
      await publishDhtValue(headMagnet, value.dhtSignerHandle || value.privateSeed, headPayload, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
    } finally {
      headPayload.fill(0)
    }
    return { ok: true, transport: 'dht-stream-v1', channelId, sequence }
  } finally {
    key?.fill(0)
    framePayload.fill(0)
  }
}

export async function fetchDhtFrames(value = {}) {
  const channelId = String(value.channelId || '')
  if (!channelId || Buffer.byteLength(channelId, 'utf8') > 512) throw new Error('The DHT stream channel identifier is invalid')
  const afterSequence = Number.isSafeInteger(Number(value.afterSequence)) ? Number(value.afterSequence) : -1
  const scope = boundedScope(value.scope)
  const parsed = parseDhtMagnet(value.magnet)
  const capability = parsed.capability.toString('base64url')
  parsed.publicKey.fill(0)
  parsed.baseSalt.fill(0)
  parsed.capability.fill(0)
  parsed.target.fill(0)
  const key = vaultHandlePattern.test(String(value.encryptionCapability || '')) ? null : streamKey(value.encryptionCapability || capability, scope, channelId)
  let headPayload = null
  try {
    const headMagnet = dhtSubMagnet(value.magnet, scope, `${channelId}:head`)
    const headResult = await lookupDhtValue(headMagnet, value.options || {})
    headPayload = headResult.payload
    const headEnvelope = decodeFullDataCiphertext(headPayload)
    const head = await openTransport(value, key, headEnvelope, `GooglePQShare/FullData/DHTStream/v1/${scope}/${channelId}/head`, 'message')
    if (head?.v !== 1 || head?.type !== 'head' || head.channelId !== channelId) throw new Error('The DHT stream head is invalid')
    const latest = normalizeSequence(head.sequence)
    if (latest <= afterSequence) return { channelId, frames: [], latest }
    const first = Math.max(afterSequence + 1, latest - maximumFrameBatch + 1)
    const indices = Array.from({ length: latest - first + 1 }, (_, offset) => first + offset)
    const frames = await mapConcurrent(indices, Math.max(1, Math.min(6, Number(value.concurrency || 3))), async sequence => {
      const frameMagnet = dhtSubMagnet(value.magnet, scope, `${channelId}:frame:${sequence}`)
      const result = await lookupDhtValue(frameMagnet, value.options || {})
      try {
        const envelope = decodeFullDataCiphertext(result.payload)
        const opened = await openTransport(value, key, envelope, `GooglePQShare/FullData/DHTStream/v1/${scope}/${channelId}/${sequence}`, 'message')
        if (opened?.v !== 1 || opened?.type !== 'stream' || opened.channelId !== channelId || normalizeSequence(opened.sequence) !== sequence) throw new Error('The DHT stream frame is invalid')
        const data = Buffer.from(String(opened.data || ''), 'base64url')
        if (data.length > maximumDhtFrameBytes || data.toString('base64url') !== String(opened.data || '')) {
          data.fill(0)
          throw new Error('The DHT stream frame payload is invalid')
        }
        const frame = { channelId, sequence, sentAt: Number(opened.sentAt || 0), final: Boolean(opened.final), metadata: normalizeStreamMetadata(opened.metadata || {}), payloadBase64: data.toString('base64url') }
        data.fill(0)
        return frame
      } finally {
        result.payload.fill(0)
      }
    })
    return { channelId, frames, latest }
  } finally {
    key?.fill(0)
    headPayload?.fill(0)
  }
}

export function createFullDataDhtIdentity(identityPrivateKeyHex, rendezvousSecret, targetFingerprint) {
  return createDhtIdentity(identityPrivateKeyHex, rendezvousSecret, targetFingerprint)
}
