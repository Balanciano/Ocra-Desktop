import fs from 'node:fs'
import path from 'node:path'
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto'
import { syncDirectory } from './filesystemDurability.mjs'

const DEFAULT_PIECE_BYTES = 256 * 1024
const MIN_PIECE_BYTES = 64 * 1024
const MAX_PIECE_BYTES = 1024 * 1024
const MAX_ROUTES = 4

function transferKey(value) {
  const text = String(value || '')
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('Invalid bonded-transfer key')
  const key = Buffer.from(text, 'base64url')
  if (key.length !== 32 || key.toString('base64url') !== text) { key.fill(0); throw new Error('Invalid bonded-transfer key') }
  return key
}

function normalizeRoute(route) {
  const type = String(route?.type || '')
  if (!['onion', 'nostr', 'dht', 'webrtc'].includes(type)) throw new Error('Unsupported bonded-transfer route')
  if (type === 'webrtc' && route.explicitlyPermitted !== true) throw new Error('WebRTC bonding requires explicit permission')
  return { id: String(route.id || `${type}-${randomUUID()}`).slice(0, 96), type, priority: Math.max(0, Math.min(100, Number(route.priority ?? 50))), explicitlyPermitted: route.explicitlyPermitted === true, available: route.available !== false, latencyMs: Math.max(0, Number(route.latencyMs || 0)), throughputBps: Math.max(0, Number(route.throughputBps || 0)), failures: 0, successes: 0, inflight: 0, cooldownUntil: 0 }
}

function routeScore(route, now) {
  if (!route.available || route.cooldownUntil > now) return -Infinity
  const typeBias = route.type === 'onion' ? 25 : route.type === 'webrtc' ? 20 : route.type === 'nostr' ? 12 : 10
  return route.priority + typeBias + Math.log2(Math.max(1, route.throughputBps / 1024)) - Math.min(40, route.latencyMs / 50) - route.failures * 8 - route.inflight * 5
}

function pieceAad(manifest, index, hash) {
  return Buffer.from(`GooglePQShare/BondedTransfer/1\0${manifest.transferId}\0${index}\0${hash}`, 'utf8')
}

export function createBondedTransferKey() { const key = randomBytes(32); try { return key.toString('base64url') } finally { key.fill(0) } }

export async function createBondedTransferManifest(sourcePathValue, value = {}) {
  const sourcePath = path.resolve(String(sourcePathValue || ''))
  const stat = await fs.promises.stat(sourcePath)
  if (!stat.isFile()) throw new Error('Bonded-transfer source is not a regular file')
  const pieceBytes = Math.max(MIN_PIECE_BYTES, Math.min(MAX_PIECE_BYTES, Number(value.pieceBytes || DEFAULT_PIECE_BYTES)))
  const transferId = value.transferId || randomUUID()
  const pieceHashes = []
  const wholeHash = createHash('sha256')
  const handle = await fs.promises.open(sourcePath, 'r')
  try {
    for (let offset = 0, index = 0; offset < stat.size; offset += pieceBytes, index += 1) {
      const length = Math.min(pieceBytes, stat.size - offset)
      const bytes = Buffer.alloc(length)
      let read = 0
      while (read < length) { const result = await handle.read(bytes, read, length - read, offset + read); if (!result.bytesRead) throw new Error('Unexpected end of source file'); read += result.bytesRead }
      wholeHash.update(bytes)
      pieceHashes.push(createHash('sha256').update(bytes).digest('hex'))
      bytes.fill(0)
    }
  } finally { await handle.close() }
  return { protocol: 1, transferId, name: String(value.name || path.basename(sourcePath)).replace(/[\\/:*?"<>|\0-\x1f]/g, '_').slice(0, 180), mime: String(value.mime || 'application/octet-stream').slice(0, 128), size: stat.size, pieceBytes, pieceCount: pieceHashes.length, pieceHashes, sha256: wholeHash.digest('hex'), createdAt: Date.now(), sourcePath }
}

export async function readEncryptedPiece(manifest, indexValue, keyValue) {
  const index = Number(indexValue)
  if (!Number.isSafeInteger(index) || index < 0 || index >= manifest.pieceCount) throw new Error('Invalid piece index')
  const offset = index * manifest.pieceBytes
  const length = Math.min(manifest.pieceBytes, manifest.size - offset)
  const clear = Buffer.alloc(length)
  const handle = await fs.promises.open(manifest.sourcePath, 'r')
  try {
    let read = 0
    while (read < length) { const result = await handle.read(clear, read, length - read, offset + read); if (!result.bytesRead) throw new Error('Unexpected end of source file'); read += result.bytesRead }
  } finally { await handle.close() }
  const hash = createHash('sha256').update(clear).digest('hex')
  if (hash !== manifest.pieceHashes[index]) { clear.fill(0); throw new Error('Source piece changed after manifest creation') }
  const key = transferKey(keyValue)
  const nonce = randomBytes(12)
  const aad = pieceAad(manifest, index, hash)
  try {
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(aad)
    const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
    const tag = cipher.getAuthTag()
    return { protocol: 1, transferId: manifest.transferId, index, hash, nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url') }
  } finally { clear.fill(0); key.fill(0); nonce.fill(0); aad.fill(0) }
}

export function decryptBondedPiece(manifest, packet, keyValue) {
  const index = Number(packet?.index)
  if (!Number.isSafeInteger(index) || index < 0 || index >= manifest.pieceCount || packet.transferId !== manifest.transferId || packet.hash !== manifest.pieceHashes[index]) throw new Error('Bonded-transfer piece metadata mismatch')
  const key = transferKey(keyValue)
  const nonce = Buffer.from(String(packet.nonce || ''), 'base64url')
  const ciphertext = Buffer.from(String(packet.ciphertext || ''), 'base64url')
  const tag = Buffer.from(String(packet.tag || ''), 'base64url')
  const aad = pieceAad(manifest, index, packet.hash)
  try {
    if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > manifest.pieceBytes) throw new Error('Malformed bonded-transfer piece')
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(aad); decipher.setAuthTag(tag)
    const clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
    if (createHash('sha256').update(clear).digest('hex') !== packet.hash) { clear.fill(0); throw new Error('Bonded-transfer piece hash mismatch') }
    return clear
  } finally { key.fill(0); nonce.fill(0); ciphertext.fill(0); tag.fill(0); aad.fill(0) }
}

export class BondedTransferScheduler {
  constructor(routes = [], options = {}) {
    this.routes = routes.slice(0, MAX_ROUTES).map(normalizeRoute)
    if (!this.routes.some(route => route.type === 'onion')) throw new Error('An onion control/authentication route is required')
    this.maximumInflight = Math.max(1, Math.min(16, Number(options.maximumInflight || 4)))
    this.completed = new Set()
    this.inflight = new Map()
    this.failed = new Map()
  }
  selectRoute(now = Date.now()) { return this.routes.map(route => ({ route, score: routeScore(route, now) })).sort((a, b) => b.score - a.score)[0]?.route || null }
  next(pieceCount) {
    if (this.inflight.size >= this.maximumInflight) return null
    const route = this.selectRoute()
    if (!route) return null
    for (let index = 0; index < pieceCount; index += 1) {
      if (this.completed.has(index) || this.inflight.has(index)) continue
      this.inflight.set(index, route.id); route.inflight += 1
      return { index, route: { ...route } }
    }
    return null
  }
  succeed(index, routeId, metrics = {}) {
    if (this.completed.has(index)) return false
    const route = this.routes.find(item => item.id === routeId)
    if (route) { route.inflight = Math.max(0, route.inflight - 1); route.successes += 1; route.latencyMs = Number(metrics.latencyMs || route.latencyMs); route.throughputBps = Number(metrics.throughputBps || route.throughputBps) }
    this.inflight.delete(index); this.failed.delete(index); this.completed.add(index); return true
  }
  fail(index, routeId, error) {
    const route = this.routes.find(item => item.id === routeId)
    if (route) { route.inflight = Math.max(0, route.inflight - 1); route.failures += 1; route.cooldownUntil = Date.now() + Math.min(60_000, 1000 * (2 ** Math.min(6, route.failures))) }
    this.inflight.delete(index); this.failed.set(index, String(error || '').slice(0, 240))
  }
  markDuplicate(index) { if (this.completed.has(index)) return true; this.completed.add(index); this.inflight.delete(index); return false }
  progress(pieceCount) { return { completedPieces: this.completed.size, totalPieces: pieceCount, percent: pieceCount ? Math.floor(this.completed.size * 100 / pieceCount) : 100, routes: this.routes.map(route => ({ ...route })) } }
}

export class BondedPieceAssembler {
  constructor(manifest, outputPath, keyValue) {
    this.manifest = structuredClone(manifest)
    delete this.manifest.sourcePath
    this.outputPath = path.resolve(outputPath)
    this.partialPath = `${this.outputPath}.${manifest.transferId}.partial`
    this.checkpointPath = `${this.partialPath}.checkpoint`
    this.key = String(keyValue)
    this.received = new Set()
  }

  async persistCheckpoint() {
    const value = Buffer.from(JSON.stringify({ protocol: 1, transferId: this.manifest.transferId, size: this.manifest.size, pieceCount: this.manifest.pieceCount, received: [...this.received].sort((left, right) => left - right) }), 'utf8')
    const temporary = `${this.checkpointPath}.${randomUUID()}.tmp`
    const handle = await fs.promises.open(temporary, 'wx', 0o600)
    try { await handle.writeFile(value); await handle.sync() } finally { await handle.close(); value.fill(0) }
    await fs.promises.rename(temporary, this.checkpointPath)
    await syncDirectory(path.dirname(this.checkpointPath))
  }

  async initialize() {
    await fs.promises.mkdir(path.dirname(this.outputPath), { recursive: true })
    const partialStat = await fs.promises.stat(this.partialPath).catch(() => null)
    const checkpoint = await fs.promises.readFile(this.checkpointPath, 'utf8').then(value => JSON.parse(value)).catch(() => null)
    const resumable = partialStat?.isFile() && partialStat.size === this.manifest.size && checkpoint?.protocol === 1 && checkpoint.transferId === this.manifest.transferId && checkpoint.size === this.manifest.size && checkpoint.pieceCount === this.manifest.pieceCount && Array.isArray(checkpoint.received)
    if (resumable) {
      for (const index of checkpoint.received) if (Number.isSafeInteger(index) && index >= 0 && index < this.manifest.pieceCount) this.received.add(index)
      return { resumed: true, receivedPieces: this.received.size }
    }
    await fs.promises.rm(this.partialPath, { force: true })
    await fs.promises.rm(this.checkpointPath, { force: true })
    const handle = await fs.promises.open(this.partialPath, 'wx+', 0o600)
    try { await handle.truncate(this.manifest.size); await handle.sync() } finally { await handle.close() }
    await this.persistCheckpoint()
    return { resumed: false, receivedPieces: 0 }
  }

  async accept(packet) {
    const index = Number(packet?.index)
    if (this.received.has(index)) return { duplicate: true, index, complete: this.received.size === this.manifest.pieceCount }
    const clear = decryptBondedPiece(this.manifest, packet, this.key)
    const handle = await fs.promises.open(this.partialPath, 'r+')
    try { await handle.write(clear, 0, clear.length, index * this.manifest.pieceBytes); await handle.sync() } finally { await handle.close(); clear.fill(0) }
    this.received.add(index)
    await this.persistCheckpoint()
    return { duplicate: false, index, complete: this.received.size === this.manifest.pieceCount }
  }

  async finalize() {
    if (this.received.size !== this.manifest.pieceCount) throw new Error('Bonded transfer is incomplete')
    const hash = createHash('sha256')
    const stream = fs.createReadStream(this.partialPath)
    for await (const chunk of stream) { hash.update(chunk); chunk.fill(0) }
    if (hash.digest('hex') !== this.manifest.sha256) throw new Error('Reassembled file hash mismatch')
    await fs.promises.rm(this.outputPath, { force: true })
    await fs.promises.rename(this.partialPath, this.outputPath)
    await fs.promises.rm(this.checkpointPath, { force: true })
    return this.outputPath
  }
}
