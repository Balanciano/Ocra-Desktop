import dgram from 'node:dgram'
import dns from 'node:dns/promises'
import { createHash, createHmac, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'

const maximumDatagramBytes = 64 * 1024
const maximumBencodeDepth = 32
const maximumMutableValueBytes = 1000
const chunkMagic = Buffer.from('GPQD1', 'ascii')
const chunkHeaderBytes = chunkMagic.length + 2 + 2 + 32
const chunkPayloadBytes = maximumMutableValueBytes - chunkHeaderBytes
const defaultBootstrapNodes = [
  { host: 'router.bittorrent.com', port: 6881 },
  { host: 'router.utorrent.com', port: 6881 },
  { host: 'dht.transmissionbt.com', port: 6881 }
]
const ed25519PrivatePrefix = Buffer.from('302e020100300506032b657004220420', 'hex')
const ed25519PublicPrefix = Buffer.from('302a300506032b6570032100', 'hex')

function compareBuffers(left, right) {
  return Buffer.compare(Buffer.from(left), Buffer.from(right))
}

export function bencode(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const buffer = Buffer.from(value)
    return Buffer.concat([Buffer.from(String(buffer.length) + ':', 'ascii'), buffer])
  }
  if (typeof value === 'string') return bencode(Buffer.from(value, 'utf8'))
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('Bencode integers must be safe integers')
    return Buffer.from(`i${value}e`, 'ascii')
  }
  if (Array.isArray(value)) return Buffer.concat([Buffer.from('l'), ...value.map(item => bencode(item)), Buffer.from('e')])
  if (value && typeof value === 'object') {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined).map(([key, item]) => [Buffer.from(key, 'utf8'), item]).sort((left, right) => compareBuffers(left[0], right[0]))
    return Buffer.concat([Buffer.from('d'), ...entries.flatMap(([key, item]) => [bencode(key), bencode(item)]), Buffer.from('e')])
  }
  throw new Error('Unsupported bencode value')
}

export function bdecode(input) {
  const source = Buffer.from(input)
  if (!source.length || source.length > maximumDatagramBytes) throw new Error('The bencoded value has an invalid size')
  let offset = 0
  const read = depth => {
    if (depth > maximumBencodeDepth || offset >= source.length) throw new Error('The bencoded value is malformed')
    const marker = source[offset]
    if (marker === 0x69) {
      const end = source.indexOf(0x65, offset + 1)
      if (end < 0) throw new Error('The bencoded integer is incomplete')
      const text = source.subarray(offset + 1, end).toString('ascii')
      if (!/^(0|-?[1-9][0-9]*)$/.test(text) || text === '-0') throw new Error('The bencoded integer is invalid')
      const value = Number(text)
      if (!Number.isSafeInteger(value)) throw new Error('The bencoded integer exceeds the safe range')
      offset = end + 1
      return value
    }
    if (marker === 0x6c) {
      offset += 1
      const result = []
      while (offset < source.length && source[offset] !== 0x65) result.push(read(depth + 1))
      if (offset >= source.length) throw new Error('The bencoded list is incomplete')
      offset += 1
      return result
    }
    if (marker === 0x64) {
      offset += 1
      const result = {}
      let previousKey = null
      while (offset < source.length && source[offset] !== 0x65) {
        const keyBuffer = read(depth + 1)
        if (!Buffer.isBuffer(keyBuffer)) throw new Error('Bencoded dictionary keys must be byte strings')
        if (previousKey && compareBuffers(previousKey, keyBuffer) >= 0) throw new Error('Bencoded dictionary keys are not canonical')
        previousKey = keyBuffer
        const key = keyBuffer.toString('utf8')
        if (!key || Object.prototype.hasOwnProperty.call(result, key)) throw new Error('The bencoded dictionary key is invalid')
        result[key] = read(depth + 1)
      }
      if (offset >= source.length) throw new Error('The bencoded dictionary is incomplete')
      offset += 1
      return result
    }
    if (marker >= 0x30 && marker <= 0x39) {
      const colon = source.indexOf(0x3a, offset)
      if (colon < 0) throw new Error('The bencoded byte string is incomplete')
      const lengthText = source.subarray(offset, colon).toString('ascii')
      if (!/^(0|[1-9][0-9]*)$/.test(lengthText)) throw new Error('The bencoded byte string length is invalid')
      const length = Number(lengthText)
      if (!Number.isSafeInteger(length) || length > maximumDatagramBytes) throw new Error('The bencoded byte string is too large')
      const start = colon + 1
      const end = start + length
      if (end > source.length) throw new Error('The bencoded byte string is truncated')
      offset = end
      return Buffer.from(source.subarray(start, end))
    }
    throw new Error('The bencoded value contains an unknown marker')
  }
  const decoded = read(0)
  if (offset !== source.length) throw new Error('The bencoded value contains trailing bytes')
  return decoded
}

function privateKeyFromSeed(seed) {
  const value = Buffer.from(seed)
  if (value.length !== 32) throw new Error('The Ed25519 seed must be 32 bytes')
  return createPrivateKey({ key: Buffer.concat([ed25519PrivatePrefix, value]), format: 'der', type: 'pkcs8' })
}

function publicKeyFromRaw(raw) {
  const value = Buffer.from(raw)
  if (value.length !== 32) throw new Error('The Ed25519 public key must be 32 bytes')
  return createPublicKey({ key: Buffer.concat([ed25519PublicPrefix, value]), format: 'der', type: 'spki' })
}

function rawPublicKey(privateKey) {
  const der = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
  return Buffer.from(der.subarray(der.length - 32))
}

function mutableTarget(publicKey, salt) {
  return createHash('sha1').update(publicKey).update(salt).digest()
}

function chunkSalt(baseSalt, index) {
  const suffix = Buffer.alloc(2)
  suffix.writeUInt16BE(index)
  return Buffer.concat([baseSalt, suffix])
}

function signableMutableValue(value, sequence, salt) {
  const encoded = bencode({ salt, seq: sequence, v: value })
  return encoded.subarray(1, encoded.length - 1)
}

function normalizeFingerprint(value) {
  return String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256)
}

function decodeBase64Url(value, expectedLength, label) {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]+$/.test(text)) throw new Error(`The ${label} is not valid base64url`)
  const buffer = Buffer.from(text, 'base64url')
  if (buffer.length !== expectedLength || buffer.toString('base64url') !== text) throw new Error(`The ${label} has an invalid length`)
  return buffer
}

export function createDhtIdentity(identityPrivateKeyHex, rendezvousSecretValue, targetFingerprint = '') {
  const identityKey = Buffer.from(String(identityPrivateKeyHex || ''), 'hex')
  if (identityKey.length !== 32) throw new Error('The protected rendezvous identity is invalid')
  const capability = decodeBase64Url(rendezvousSecretValue, 32, 'DHT rendezvous capability')
  const target = Buffer.from(normalizeFingerprint(targetFingerprint), 'utf8')
  const seed = createHmac('sha256', identityKey).update('GooglePQShare/DHT/Ed25519/v1\0').update(target).digest()
  const baseSalt = createHmac('sha256', capability).update('GooglePQShare/DHT/salt/v1\0').update(target).digest().subarray(0, 16)
  const privateKey = privateKeyFromSeed(seed)
  const publicKey = rawPublicKey(privateKey)
  const rootTarget = mutableTarget(publicKey, chunkSalt(baseSalt, 0))
  const parameters = new URLSearchParams()
  parameters.set('xt', `urn:btih:${rootTarget.toString('hex')}`)
  parameters.set('dn', 'Ocra-rendezvous')
  parameters.set('x.gpqv', '1')
  parameters.set('x.gpqk', publicKey.toString('base64url'))
  parameters.set('x.gpqs', baseSalt.toString('base64url'))
  parameters.set('x.gpqc', capability.toString('base64url'))
  identityKey.fill(0)
  capability.fill(0)
  target.fill(0)
  return { magnet: `magnet:?${parameters.toString()}`, privateSeed: seed, publicKey, baseSalt, target: rootTarget }
}

export function createDhtIdentityFromPublicKey(publicKeyValue, rendezvousSecretValue, targetFingerprint = '') {
  const publicKey = Buffer.isBuffer(publicKeyValue) ? Buffer.from(publicKeyValue) : Buffer.from(String(publicKeyValue || ''), 'base64url')
  if (publicKey.length !== 32) throw new Error('The native Ed25519 public key is invalid')
  const capability = decodeBase64Url(rendezvousSecretValue, 32, 'DHT rendezvous capability')
  const targetScope = Buffer.from(normalizeFingerprint(targetFingerprint), 'utf8')
  const baseSalt = createHmac('sha256', capability).update('GooglePQShare/DHT/salt/v1\0').update(targetScope).digest().subarray(0, 16)
  const rootTarget = mutableTarget(publicKey, chunkSalt(baseSalt, 0))
  const parameters = new URLSearchParams()
  parameters.set('xt', `urn:btih:${rootTarget.toString('hex')}`)
  parameters.set('dn', 'Ocra-rendezvous')
  parameters.set('x.gpqv', '1')
  parameters.set('x.gpqk', publicKey.toString('base64url'))
  parameters.set('x.gpqs', baseSalt.toString('base64url'))
  parameters.set('x.gpqc', capability.toString('base64url'))
  capability.fill(0)
  targetScope.fill(0)
  return { magnet: `magnet:?${parameters.toString()}`, publicKey, baseSalt, target: rootTarget }
}

export function parseDhtMagnet(value) {
  const text = String(value || '').trim()
  if (!text.startsWith('magnet:?') || text.length > 4096) throw new Error('The DHT rendezvous capability must be a bounded magnet link')
  const parsed = new URL(text)
  if (parsed.protocol !== 'magnet:') throw new Error('The DHT rendezvous capability must use magnet:')
  if (parsed.searchParams.get('x.gpqv') !== '1') throw new Error('The magnet link is not a Ocra DHT capability')
  const match = /^urn:btih:([A-Fa-f0-9]{40})$/.exec(parsed.searchParams.get('xt') || '')
  if (!match) throw new Error('The magnet link must contain a 40-character BEP44 target')
  const publicKey = decodeBase64Url(parsed.searchParams.get('x.gpqk'), 32, 'DHT publisher key')
  const baseSalt = decodeBase64Url(parsed.searchParams.get('x.gpqs'), 16, 'DHT salt')
  const capability = decodeBase64Url(parsed.searchParams.get('x.gpqc'), 32, 'DHT rendezvous capability')
  const target = mutableTarget(publicKey, chunkSalt(baseSalt, 0))
  if (target.toString('hex') !== match[1].toLowerCase()) throw new Error('The magnet target does not match its publisher key and salt')
  return { magnet: text, publicKey, baseSalt, capability, target }
}

function compactNodes(value) {
  const source = Buffer.isBuffer(value) ? value : Buffer.alloc(0)
  const nodes = []
  for (let offset = 0; offset + 26 <= source.length && nodes.length < 128; offset += 26) {
    const id = Buffer.from(source.subarray(offset, offset + 20))
    const host = `${source[offset + 20]}.${source[offset + 21]}.${source[offset + 22]}.${source[offset + 23]}`
    const port = source.readUInt16BE(offset + 24)
    if (port > 0 && host !== '0.0.0.0' && host !== '255.255.255.255') nodes.push({ id, host, port })
  }
  return nodes
}

function endpointKey(endpoint) {
  return `${String(endpoint.host || '').toLowerCase()}:${Number(endpoint.port || 0)}`
}

function xorDistance(left, right) {
  const a = Buffer.from(left)
  const b = Buffer.from(right)
  const result = Buffer.alloc(Math.min(a.length, b.length))
  for (let index = 0; index < result.length; index += 1) result[index] = a[index] ^ b[index]
  return result
}

function sortByDistance(nodes, target) {
  return [...nodes].sort((left, right) => compareBuffers(xorDistance(left.id || createHash('sha1').update(endpointKey(left)).digest(), target), xorDistance(right.id || createHash('sha1').update(endpointKey(right)).digest(), target)))
}

async function resolveBootstrapNodes(entries = defaultBootstrapNodes) {
  const result = []
  for (const entry of entries.slice(0, 16)) {
    const port = Math.max(1, Math.min(65535, Number(entry.port || 6881)))
    const host = String(entry.host || '').trim()
    if (!host) continue
    if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(host)) result.push({ host, port })
    else {
      try {
        const resolved = await dns.lookup(host, { family: 4 })
        result.push({ host: resolved.address, port })
      } catch {}
    }
  }
  if (!result.length) throw new Error('No BitTorrent DHT bootstrap node could be resolved')
  return result
}

class KrpcClient {
  constructor(timeoutMs = 3500) {
    this.timeoutMs = Math.max(500, Math.min(10000, Number(timeoutMs || 3500)))
    this.socket = dgram.createSocket('udp4')
    this.pending = new Map()
    this.closed = false
    this.ready = new Promise((resolve, reject) => {
      this.socket.once('listening', resolve)
      this.socket.once('error', reject)
      this.socket.bind(0, '0.0.0.0')
    })
    this.socket.on('message', (message, remote) => this.receive(message, remote))
    this.socket.on('error', error => {
      for (const entry of this.pending.values()) {
        clearTimeout(entry.timer)
        entry.reject(error)
      }
      this.pending.clear()
    })
  }

  receive(message, remote) {
    let decoded
    try { decoded = bdecode(message) } catch { return }
    const transaction = Buffer.isBuffer(decoded?.t) ? decoded.t.toString('hex') : ''
    const entry = this.pending.get(transaction)
    if (!entry) return
    this.pending.delete(transaction)
    clearTimeout(entry.timer)
    const type = Buffer.isBuffer(decoded.y) ? decoded.y.toString('ascii') : ''
    if (type === 'e') {
      const code = Array.isArray(decoded.e) && Number.isSafeInteger(decoded.e[0]) ? decoded.e[0] : 0
      const detail = Array.isArray(decoded.e) && Buffer.isBuffer(decoded.e[1]) ? decoded.e[1].toString('utf8') : 'The DHT node rejected the request'
      entry.reject(new Error(`DHT ${code}: ${detail.slice(0, 256)}`))
      return
    }
    if (type !== 'r' || !decoded.r || typeof decoded.r !== 'object') {
      entry.reject(new Error('The DHT node returned an invalid KRPC response'))
      return
    }
    entry.resolve({ response: decoded.r, remote: { host: remote.address, port: remote.port } })
  }

  async query(endpoint, method, argumentsValue) {
    if (this.closed) throw new Error('The DHT client is closed')
    await this.ready
    let transaction
    do { transaction = randomBytes(4) } while (this.pending.has(transaction.toString('hex')))
    const key = transaction.toString('hex')
    const packet = bencode({ a: argumentsValue, q: method, t: transaction, y: 'q' })
    if (packet.length > maximumDatagramBytes) throw new Error('The DHT request exceeds the datagram limit')
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(key)
        reject(new Error(`The DHT node ${endpointKey(endpoint)} timed out`))
      }, this.timeoutMs)
      this.pending.set(key, { resolve, reject, timer })
      this.socket.send(packet, Number(endpoint.port), String(endpoint.host), error => {
        if (!error) return
        const entry = this.pending.get(key)
        if (!entry) return
        this.pending.delete(key)
        clearTimeout(timer)
        reject(error)
      })
    })
  }

  close() {
    if (this.closed) return
    this.closed = true
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer)
      entry.reject(new Error('The DHT client was closed'))
    }
    this.pending.clear()
    try { this.socket.close() } catch {}
  }
}

function validMutableRecord(response, target, expectedPublicKey, expectedSalt) {
  if (!Buffer.isBuffer(response?.v) || response.v.length > maximumMutableValueBytes) return null
  if (!Buffer.isBuffer(response?.k) || response.k.length !== 32 || !response.k.equals(expectedPublicKey)) return null
  if (!Buffer.isBuffer(response?.sig) || response.sig.length !== 64 || !Number.isSafeInteger(response.seq) || response.seq < 0) return null
  if (!mutableTarget(response.k, expectedSalt).equals(target)) return null
  const signable = signableMutableValue(response.v, response.seq, expectedSalt)
  if (!verify(null, signable, publicKeyFromRaw(response.k), response.sig)) return null
  return { value: Buffer.from(response.v), sequence: response.seq, publicKey: Buffer.from(response.k), signature: Buffer.from(response.sig) }
}

async function discover(client, target, bootstrapNodes, expectedPublicKey, expectedSalt, options = {}) {
  const maximumQueries = Math.max(4, Math.min(96, Number(options.maximumQueries || 36)))
  const concurrency = Math.max(1, Math.min(12, Number(options.concurrency || 6)))
  const known = new Map()
  const queried = new Set()
  const tokenNodes = new Map()
  const responding = new Map()
  const records = []
  for (const endpoint of bootstrapNodes) known.set(endpointKey(endpoint), { ...endpoint })
  while (queried.size < maximumQueries) {
    const batch = sortByDistance([...known.values()].filter(node => !queried.has(endpointKey(node))), target).slice(0, concurrency)
    if (!batch.length) break
    for (const node of batch) queried.add(endpointKey(node))
    const responses = await Promise.allSettled(batch.map(node => client.query(node, 'get', { id: options.nodeId, target })))
    responses.forEach((result, index) => {
      if (result.status !== 'fulfilled') return
      const node = { ...batch[index], ...result.value.remote }
      const response = result.value.response
      if (Buffer.isBuffer(response.id) && response.id.length === 20) node.id = Buffer.from(response.id)
      known.set(endpointKey(node), node)
      responding.set(endpointKey(node), node)
      if (Buffer.isBuffer(response.token) && response.token.length > 0 && response.token.length <= 64) tokenNodes.set(endpointKey(node), { ...node, token: Buffer.from(response.token) })
      for (const discovered of compactNodes(response.nodes)) if (!queried.has(endpointKey(discovered))) known.set(endpointKey(discovered), discovered)
      if (expectedPublicKey && expectedSalt) {
        const record = validMutableRecord(response, target, expectedPublicKey, expectedSalt)
        if (record) records.push({ ...record, node })
      }
    })
    if (queried.size >= maximumQueries) break
  }
  return { nodes: sortByDistance([...known.values()], target).slice(0, 96), respondingNodes: sortByDistance([...responding.values()], target).slice(0, 96), tokenNodes: sortByDistance([...tokenNodes.values()], target).slice(0, 16), records }
}

function buildChunk(payload, index, total, digest) {
  const data = Buffer.from(payload)
  if (data.length > chunkPayloadBytes) throw new Error('The DHT rendezvous chunk is too large')
  const header = Buffer.alloc(chunkHeaderBytes)
  chunkMagic.copy(header, 0)
  header.writeUInt16BE(index, chunkMagic.length)
  header.writeUInt16BE(total, chunkMagic.length + 2)
  Buffer.from(digest).copy(header, chunkMagic.length + 4)
  return Buffer.concat([header, data])
}

function parseChunk(value) {
  const source = Buffer.from(value)
  if (source.length < chunkHeaderBytes || !source.subarray(0, chunkMagic.length).equals(chunkMagic)) throw new Error('The DHT rendezvous record has an invalid chunk header')
  const index = source.readUInt16BE(chunkMagic.length)
  const total = source.readUInt16BE(chunkMagic.length + 2)
  const digest = Buffer.from(source.subarray(chunkMagic.length + 4, chunkHeaderBytes))
  if (total < 1 || total > 128 || index >= total) throw new Error('The DHT rendezvous chunk index is invalid')
  return { index, total, digest, data: Buffer.from(source.subarray(chunkHeaderBytes)) }
}

async function createMutableRecord(signerValue, publicKey, salt, value, sequence, options = {}) {
  if (typeof signerValue === 'string' && /^gpqvault:v1:[0-9a-f]{64}$/.test(signerValue)) {
    if (typeof options.signMutableRecord !== 'function') throw new Error('Native BEP44 signing is unavailable')
    const result = await options.signMutableRecord(signerValue, value, sequence, salt)
    const returnedPublicKey = Buffer.from(String(result?.publicKey || ''), 'base64url')
    const signature = Buffer.from(String(result?.signature || ''), 'base64url')
    if (returnedPublicKey.length !== 32 || !returnedPublicKey.equals(publicKey) || signature.length !== 64) throw new Error('The native BEP44 signer returned an invalid result')
    returnedPublicKey.fill(0)
    return { k: publicKey, salt, seq: sequence, sig: signature, v: value }
  }
  const privateKey = privateKeyFromSeed(Buffer.from(signerValue))
  const signature = sign(null, signableMutableValue(value, sequence, salt), privateKey)
  return { k: publicKey, salt, seq: sequence, sig: signature, v: value }
}

export async function testDhtBootstrap(magnetValue, options = {}) {
  const parsed = parseDhtMagnet(magnetValue)
  const bootstrapNodes = await resolveBootstrapNodes(options.bootstrapNodes)
  const client = new KrpcClient(options.timeoutMs || 3500)
  const nodeId = randomBytes(20)
  const startedAt = Date.now()
  try {
    const result = await discover(client, parsed.target, bootstrapNodes, null, null, { nodeId, maximumQueries: options.maximumQueries || 12, concurrency: options.concurrency || 4 })
    if (!result.respondingNodes.length) throw new Error('No BitTorrent DHT node returned a usable response')
    return { ok: true, target: parsed.target.toString('hex'), latencyMs: Date.now() - startedAt, respondingNodes: result.respondingNodes.length, writableNodes: result.tokenNodes.length, detail: `BEP44 discovery reached ${result.respondingNodes.length} node(s); ${result.tokenNodes.length} returned write tokens.` }
  } finally {
    nodeId.fill(0)
    parsed.capability.fill(0)
    client.close()
  }
}

export async function publishDhtValue(magnetValue, privateSeedValue, payloadValue, options = {}) {
  const parsed = parseDhtMagnet(magnetValue)
  const nativeHandle = typeof privateSeedValue === 'string' && /^gpqvault:v1:[0-9a-f]{64}$/.test(privateSeedValue) ? privateSeedValue : ''
  const privateSeed = nativeHandle ? Buffer.alloc(0) : Buffer.from(privateSeedValue)
  const payload = Buffer.from(payloadValue)
  if (!nativeHandle && privateSeed.length !== 32) throw new Error('The DHT publisher seed is invalid')
  if (!payload.length || payload.length > 96 * 1024) throw new Error('The encrypted DHT rendezvous payload must be between 1 byte and 96 KiB')
  const privateKey = nativeHandle ? null : privateKeyFromSeed(privateSeed)
  const publicKey = nativeHandle ? Buffer.from(parsed.publicKey) : rawPublicKey(privateKey)
  if (!publicKey.equals(parsed.publicKey)) throw new Error('The protected DHT publisher key does not match the magnet capability')
  const digest = createHash('sha256').update(payload).digest()
  const total = Math.ceil(payload.length / chunkPayloadBytes)
  if (total > 128) throw new Error('The encrypted DHT rendezvous payload requires too many chunks')
  const sequence = Math.max(Date.now(), Number(options.minimumSequence || 0) + 1)
  const records = []
  for (let index = 0; index < total; index += 1) {
    const data = payload.subarray(index * chunkPayloadBytes, Math.min(payload.length, (index + 1) * chunkPayloadBytes))
    const salt = chunkSalt(parsed.baseSalt, index)
    records.push({ target: mutableTarget(publicKey, salt), ...await createMutableRecord(nativeHandle || privateSeed, publicKey, salt, buildChunk(data, index, total, digest), sequence, options) })
  }
  const bootstrapNodes = await resolveBootstrapNodes(options.bootstrapNodes)
  const client = new KrpcClient(options.timeoutMs || 4000)
  const nodeId = randomBytes(20)
  try {
    const discovered = await discover(client, parsed.target, bootstrapNodes, parsed.publicKey, chunkSalt(parsed.baseSalt, 0), { nodeId, maximumQueries: options.maximumQueries || 40, concurrency: options.concurrency || 6 })
    const existingSequence = discovered.records.reduce((maximum, record) => Math.max(maximum, record.sequence), 0)
    const effectiveSequence = Math.max(sequence, existingSequence + 1)
    if (effectiveSequence !== sequence) {
      for (let index = 0; index < records.length; index += 1) {
        const salt = chunkSalt(parsed.baseSalt, index)
        const previous = records[index]
        const replacement = { target: mutableTarget(publicKey, salt), ...await createMutableRecord(nativeHandle || privateSeed, publicKey, salt, previous.v, effectiveSequence, options) }
        previous.sig.fill(0)
        records[index] = replacement
      }
    }
    const destinations = discovered.tokenNodes.slice(0, Math.max(1, Math.min(8, Number(options.replicationNodes || 6))))
    if (!destinations.length) throw new Error('No DHT node returned a BEP44 write token')
    const acknowledgements = Array(records.length).fill(0)
    const failures = []
    await Promise.all(destinations.map(async destination => {
      for (let index = 0; index < records.length; index += 1) {
        const record = records[index]
        try {
          await client.query(destination, 'put', { id: nodeId, token: destination.token, k: record.k, salt: record.salt, seq: record.seq, sig: record.sig, v: record.v })
          acknowledgements[index] += 1
        } catch (error) {
          failures.push(`${endpointKey(destination)} chunk ${index + 1}: ${error.message}`)
          break
        }
      }
    }))
    const missing = acknowledgements.findIndex(count => count === 0)
    if (missing >= 0) throw new Error(`DHT publication failed for chunk ${missing + 1} of ${records.length}${failures.length ? `: ${failures[0]}` : ''}`)
    return { ok: true, target: parsed.target.toString('hex'), sequence: effectiveSequence, chunks: records.length, nodes: destinations.length, minimumReplicas: Math.min(...acknowledgements), acknowledgements }
  } finally {
    privateSeed.fill(0)
    payload.fill(0)
    digest.fill(0)
    parsed.capability.fill(0)
    nodeId.fill(0)
    for (const record of records) {
      record.sig.fill(0)
      record.v.fill(0)
    }
    client.close()
  }
}

async function lookupOneRecord(client, target, publicKey, salt, nodeId, bootstrapNodes, preferredNodes, options = {}) {
  const direct = []
  for (const node of preferredNodes.slice(0, 24)) {
    try {
      const result = await client.query(node, 'get', { id: nodeId, target })
      const record = validMutableRecord(result.response, target, publicKey, salt)
      if (record) direct.push({ ...record, node: result.remote || node })
    } catch {}
  }
  if (direct.length) return direct.sort((left, right) => right.sequence - left.sequence)[0]
  const discovered = await discover(client, target, bootstrapNodes, publicKey, salt, { nodeId, maximumQueries: options.maximumQueries || 40, concurrency: options.concurrency || 6 })
  if (!discovered.records.length) return null
  return discovered.records.sort((left, right) => right.sequence - left.sequence)[0]
}

export async function lookupDhtValue(magnetValue, options = {}) {
  const parsed = parseDhtMagnet(magnetValue)
  const bootstrapNodes = await resolveBootstrapNodes(options.bootstrapNodes)
  const client = new KrpcClient(options.timeoutMs || 4000)
  const nodeId = randomBytes(20)
  try {
    const rootSalt = chunkSalt(parsed.baseSalt, 0)
    const discovered = await discover(client, parsed.target, bootstrapNodes, parsed.publicKey, rootSalt, { nodeId, maximumQueries: options.maximumQueries || 48, concurrency: options.concurrency || 6 })
    if (!discovered.records.length) throw new Error('No signed DHT rendezvous record was found')
    const rootRecord = discovered.records.sort((left, right) => right.sequence - left.sequence)[0]
    const rootChunk = parseChunk(rootRecord.value)
    if (rootChunk.index !== 0) throw new Error('The root DHT rendezvous record is not chunk zero')
    const chunks = Array(rootChunk.total)
    chunks[0] = rootChunk
    const preferredNodes = [rootRecord.node, ...discovered.nodes].filter(Boolean)
    let nextChunkIndex = 1
    const workerCount = Math.min(4, Math.max(0, rootChunk.total - 1))
    await Promise.all(Array.from({ length: workerCount }, async () => {
      while (nextChunkIndex < rootChunk.total) {
        const index = nextChunkIndex
        nextChunkIndex += 1
        const salt = chunkSalt(parsed.baseSalt, index)
        const target = mutableTarget(parsed.publicKey, salt)
        const record = await lookupOneRecord(client, target, parsed.publicKey, salt, nodeId, bootstrapNodes, preferredNodes, options)
        if (!record) throw new Error(`DHT rendezvous chunk ${index + 1} of ${rootChunk.total} was not found`)
        if (record.sequence !== rootRecord.sequence) throw new Error('The DHT rendezvous chunks have mismatched sequence numbers')
        const chunk = parseChunk(record.value)
        if (chunk.index !== index || chunk.total !== rootChunk.total || !chunk.digest.equals(rootChunk.digest)) throw new Error('The DHT rendezvous chunks do not belong to one payload')
        chunks[index] = chunk
      }
    }))
    const payload = Buffer.concat(chunks.map(chunk => chunk.data))
    const digest = createHash('sha256').update(payload).digest()
    if (!digest.equals(rootChunk.digest)) {
      payload.fill(0)
      digest.fill(0)
      throw new Error('The reconstructed DHT rendezvous payload failed its SHA-256 check')
    }
    digest.fill(0)
    return { ok: true, target: parsed.target.toString('hex'), sequence: rootRecord.sequence, chunks: chunks.length, payload }
  } finally {
    parsed.capability.fill(0)
    nodeId.fill(0)
    client.close()
  }
}
