import { createDecipheriv, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const allowedKinds = new Set(['delete_message', 'delete_file', 'delete_all_messages', 'delete_all_files', 'delete_all'])
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

function normalizeFingerprint(value) {
  return String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256)
}

function validUuid(value) {
  return uuidPattern.test(String(value || ''))
}

function normalizeRecord(value = {}) {
  const kind = String(value.kind || '')
  if (!allowedKinds.has(kind)) throw new Error('Unsupported deletion operation')
  const peerFingerprint = normalizeFingerprint(value.peerFingerprint)
  if (!peerFingerprint) throw new Error('A verified peer fingerprint is required')
  const id = validUuid(value.id) ? String(value.id).toLowerCase() : randomUUID()
  const targetId = validUuid(value.targetId) ? String(value.targetId).toLowerCase() : ''
  const transferId = validUuid(value.transferId) ? String(value.transferId).toLowerCase() : ''
  if (kind === 'delete_message' && !targetId) throw new Error('A message deletion target is required')
  if (kind === 'delete_file' && (!targetId || !transferId)) throw new Error('A file deletion target is required')
  const createdAt = Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString()
  const attemptValue = Number(value.attempts)
  const attempts = Number.isFinite(attemptValue) ? Math.max(0, Math.min(100000, Math.floor(attemptValue))) : 0
  const lastSentAt = Number.isFinite(Date.parse(value.lastSentAt)) ? new Date(value.lastSentAt).toISOString() : ''
  return { id, peerFingerprint, kind, targetId, transferId, createdAt, attempts, lastSentAt }
}

function openLegacyRecord(key, record, aad) {
  const nonce = Buffer.from(String(record?.nonce || ''), 'base64')
  const ciphertext = Buffer.from(String(record?.ciphertext || ''), 'base64')
  const tag = Buffer.from(String(record?.tag || ''), 'base64')
  if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > 64 * 1024) throw new Error('Invalid encrypted deletion record')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

async function exists(target) {
  return await fs.promises.lstat(target).then(() => true).catch(() => false)
}

export async function readLegacyDeletionRecords({ rootDir, unprotect, maximumRecords = 8192 }) {
  if (typeof unprotect !== 'function') throw new Error('Legacy deletion migration requires a protected-key decoder')
  const root = path.resolve(rootDir)
  const indexFile = path.join(root, 'deletion-ledger.v1.json')
  const keyDirectory = path.join(root, 'deletion-ledger-keys')
  const indexExists = await exists(indexFile)
  const keysExist = await exists(keyDirectory)
  if (!indexExists && !keysExist) return []
  if (!indexExists) throw new Error('The legacy deletion key directory exists without its authenticated index')
  const bytes = await fs.promises.readFile(indexFile)
  if (!bytes.length || bytes.length > 8 * 1024 * 1024) throw new Error('The legacy deletion index has an invalid size')
  const index = JSON.parse(bytes.toString('utf8'))
  if (index?.version !== 1 || !Array.isArray(index.items) || index.items.length > maximumRecords) throw new Error('The legacy deletion index is invalid')
  const records = []
  const ids = new Set()
  const keyRefs = new Set()
  for (const entry of index.items) {
    const id = String(entry?.id || '').toLowerCase()
    const keyRef = String(entry?.keyRef || '').toLowerCase()
    if (!validUuid(id) || !validUuid(keyRef) || ids.has(id) || keyRefs.has(keyRef)) throw new Error('The legacy deletion index contains an invalid or duplicate entry')
    ids.add(id)
    keyRefs.add(keyRef)
    let key = null
    let clear = null
    try {
      const protectedKey = await fs.promises.readFile(path.join(keyDirectory, `${keyRef}.key`))
      const decoded = await unprotect(protectedKey)
      key = Buffer.from(String(decoded || ''), 'base64')
      if (key.length !== 32) throw new Error('Invalid legacy deletion record key')
      clear = openLegacyRecord(key, entry.sealed, `GooglePQShare/deletion/${id}`)
      const record = normalizeRecord(JSON.parse(clear.toString('utf8')))
      if (record.id !== id) throw new Error('The legacy deletion record identifier does not match its index entry')
      records.push(record)
    } finally {
      key?.fill(0)
      clear?.fill(0)
    }
  }
  if (records.length !== index.items.length) throw new Error('The legacy deletion collection did not migrate completely')
  return records
}

export class DeletionLedger {
  constructor({ loadRecords, saveRecords }) {
    if (typeof loadRecords !== 'function' || typeof saveRecords !== 'function') throw new Error('The deletion ledger requires transactional load and save providers')
    this.loadRecordsProvider = loadRecords
    this.saveRecordsProvider = saveRecords
    this.mutation = Promise.resolve()
  }

  async records() {
    const supplied = await this.loadRecordsProvider()
    if (!Array.isArray(supplied) || supplied.length > 8192) throw new Error('The transactional deletion collection is invalid')
    return supplied.map(normalizeRecord)
  }

  async save(records) {
    if (!Array.isArray(records) || records.length > 8192) throw new Error('The transactional deletion collection is invalid')
    const normalized = records.map(normalizeRecord)
    await this.saveRecordsProvider(normalized)
    return normalized
  }

  mutate(operation) {
    const next = this.mutation.then(operation, operation)
    this.mutation = next.catch(() => {})
    return next
  }

  queue(value) {
    return this.mutate(async () => {
      const record = normalizeRecord(value)
      const records = await this.records()
      if (!records.some(item => item.id === record.id)) {
        records.push(record)
        await this.save(records)
      }
      return record
    })
  }

  async pending(peerFingerprint) {
    await this.mutation
    const peer = normalizeFingerprint(peerFingerprint)
    if (!peer) return []
    return (await this.records()).filter(record => record.peerFingerprint === peer).sort((a, b) => a.createdAt.localeCompare(b.createdAt)).slice(0, 2048)
  }

  markSent(peerFingerprint, ids) {
    return this.mutate(async () => {
      const peer = normalizeFingerprint(peerFingerprint)
      const wanted = new Set((Array.isArray(ids) ? ids : []).filter(validUuid).map(value => String(value).toLowerCase()))
      if (!peer || !wanted.size) return 0
      const records = await this.records()
      let changed = 0
      for (const record of records) {
        if (record.peerFingerprint !== peer || !wanted.has(record.id)) continue
        record.attempts = Math.min(100000, record.attempts + 1)
        record.lastSentAt = new Date().toISOString()
        changed += 1
      }
      if (changed) await this.save(records)
      return changed
    })
  }

  acknowledge(peerFingerprint, ids) {
    return this.mutate(async () => {
      const peer = normalizeFingerprint(peerFingerprint)
      const wanted = new Set((Array.isArray(ids) ? ids : []).filter(validUuid).map(value => String(value).toLowerCase()))
      if (!peer || !wanted.size) return 0
      const records = await this.records()
      const kept = records.filter(record => record.peerFingerprint !== peer || !wanted.has(record.id))
      const removed = records.length - kept.length
      if (removed) await this.save(kept)
      return removed
    })
  }

  stats() {
    return this.mutation.then(async () => {
      const records = await this.records()
      return { records: records.length, peers: new Set(records.map(record => record.peerFingerprint)).size }
    })
  }

  wipeAll() {
    return this.mutate(async () => {
      await this.save([])
      return true
    })
  }
}
