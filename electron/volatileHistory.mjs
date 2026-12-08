import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const fileIdPattern = /^file-([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i

function normalizedFingerprint(value) {
  const fingerprint = String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256)
  if (!fingerprint) throw new Error('A verified peer fingerprint is required for volatile history')
  return fingerprint
}

function boundedUtf8(value, maximumCodeUnits, maximumBytes) {
  let text = String(value || '').slice(0, maximumCodeUnits)
  while (Buffer.byteLength(text, 'utf8') > maximumBytes && text.length) text = text.slice(0, Math.max(0, text.length - 64))
  return text
}

function safeIsoDate(value, fallback = new Date().toISOString()) {
  return Number.isFinite(Date.parse(value)) ? new Date(value).toISOString() : fallback
}

function sanitizeHistoryItem(value) {
  const kind = value?.kind === 'fileOffer' ? 'fileOffer' : value?.kind === 'message' ? 'message' : ''
  if (!kind) return null
  const direction = value?.direction === 'outgoing' ? 'outgoing' : value?.direction === 'incoming' ? 'incoming' : ''
  if (!direction) return null
  if (kind === 'message') {
    const id = String(value?.id || '')
    if (!uuidPattern.test(id)) return null
    const text = boundedUtf8(value?.text, 4000, 16384).trim()
    if (!text) return null
    const replyTo = uuidPattern.test(String(value?.replyTo || '')) ? String(value.replyTo) : ''
    const item = { kind, id, direction, text, sentAt: safeIsoDate(value?.sentAt), replyTo }
    if (Number.isFinite(Date.parse(value?.editedAt))) item.editedAt = new Date(value.editedAt).toISOString()
    return item
  }
  const id = String(value?.id || '')
  const transferId = String(value?.transferId || '')
  if (!fileIdPattern.test(id) || !uuidPattern.test(transferId) || id.slice(5).toLowerCase() !== transferId.toLowerCase()) return null
  const name = boundedUtf8(value?.name, 255, 1024).trim()
  const size = /^\d{1,32}$/.test(String(value?.size || '')) ? String(value.size) : '0'
  if (!name) return null
  return { kind, id, transferId, direction, name, size, sentAt: safeIsoDate(value?.sentAt), historyOnly: true }
}

function wipeSealed(record) {
  record?.nonce?.fill(0)
  record?.ciphertext?.fill(0)
  record?.tag?.fill(0)
}

function wipeConversation(conversation) {
  conversation?.key?.fill(0)
  for (const record of conversation?.items?.values?.() || []) wipeSealed(record)
  conversation?.items?.clear?.()
}

function sealRecord(key, peer, item) {
  const clear = Buffer.from(JSON.stringify(item), 'utf8')
  try {
    const nonce = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(Buffer.from(`GooglePQShare/volatile-history/${peer}/${item.id}`, 'utf8'))
    const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
    return { nonce, ciphertext, tag: cipher.getAuthTag(), bytes: nonce.length + ciphertext.length + 16 }
  } finally {
    clear.fill(0)
  }
}

function openRecord(key, peer, id, record) {
  const decipher = createDecipheriv('aes-256-gcm', key, record.nonce)
  decipher.setAAD(Buffer.from(`GooglePQShare/volatile-history/${peer}/${id}`, 'utf8'))
  decipher.setAuthTag(record.tag)
  const clear = Buffer.concat([decipher.update(record.ciphertext), decipher.final()])
  try {
    return sanitizeHistoryItem(JSON.parse(clear.toString('utf8')))
  } finally {
    clear.fill(0)
  }
}

export class VolatileHistoryVault {
  constructor(options = {}) {
    this.maximumConversations = Math.max(1, Math.min(512, Number(options.maximumConversations || 128)))
    this.maximumItems = Math.max(1, Math.min(500, Number(options.maximumItems || 500)))
    this.maximumConversationBytes = Math.max(64 * 1024, Math.min(16 * 1024 * 1024, Number(options.maximumConversationBytes || 2 * 1024 * 1024)))
    this.maximumTotalBytes = Math.max(this.maximumConversationBytes, Math.min(128 * 1024 * 1024, Number(options.maximumTotalBytes || 32 * 1024 * 1024)))
    this.conversations = new Map()
  }

  load(peerValue) {
    const peer = normalizedFingerprint(peerValue)
    const conversation = this.conversations.get(peer)
    if (!conversation) return []
    conversation.updatedAt = Date.now()
    const items = []
    for (const [id, record] of conversation.items) {
      try {
        const item = openRecord(conversation.key, peer, id, record)
        if (item) items.push(item)
      } catch {
        wipeSealed(record)
        conversation.items.delete(id)
        conversation.bytes = Math.max(0, conversation.bytes - Number(record.bytes || 0))
      }
    }
    return items.sort((left, right) => String(left.sentAt).localeCompare(String(right.sentAt))).slice(-this.maximumItems)
  }

  replace(peerValue, values) {
    const peer = normalizedFingerprint(peerValue)
    const deduplicated = new Map()
    for (const value of Array.isArray(values) ? values.slice(-this.maximumItems) : []) {
      const item = sanitizeHistoryItem(value)
      if (item) deduplicated.set(item.id, item)
    }
    if (!deduplicated.size) {
      this.wipePeer(peer)
      return { items: 0, bytes: 0 }
    }
    const key = randomBytes(32)
    const sealed = new Map()
    let bytes = 0
    try {
      for (const item of deduplicated.values()) {
        const record = sealRecord(key, peer, item)
        if (bytes + record.bytes > this.maximumConversationBytes) {
          wipeSealed(record)
          continue
        }
        sealed.set(item.id, record)
        bytes += record.bytes
      }
      if (!sealed.size) throw new Error('The volatile history exceeded its encrypted in-memory limit')
      const previous = this.conversations.get(peer)
      this.conversations.set(peer, { key, items: sealed, bytes, updatedAt: Date.now() })
      if (previous) wipeConversation(previous)
      this.trim()
      return { items: sealed.size, bytes }
    } catch (error) {
      key.fill(0)
      for (const record of sealed.values()) wipeSealed(record)
      throw error
    }
  }

  clear(peerValue, category = 'all') {
    const peer = normalizedFingerprint(peerValue)
    if (category === 'all') return this.wipePeer(peer)
    const items = this.load(peer).filter(item => category === 'messages' ? item.kind !== 'message' : category === 'files' ? item.kind !== 'fileOffer' : true)
    if (!items.length) return this.wipePeer(peer)
    return this.replace(peer, items)
  }

  deleteItem(peerValue, itemIdValue) {
    const peer = normalizedFingerprint(peerValue)
    const itemId = String(itemIdValue || '')
    const conversation = this.conversations.get(peer)
    if (!conversation || !conversation.items.has(itemId)) return { items: 0, bytes: 0 }
    const items = this.load(peer).filter(item => item.id !== itemId)
    if (!items.length) return this.wipePeer(peer)
    return this.replace(peer, items)
  }

  wipePeer(peerValue) {
    const peer = normalizedFingerprint(peerValue)
    const conversation = this.conversations.get(peer)
    if (!conversation) return { items: 0, bytes: 0 }
    const result = { items: conversation.items.size, bytes: conversation.bytes }
    wipeConversation(conversation)
    this.conversations.delete(peer)
    return result
  }

  wipeAll() {
    let items = 0
    let bytes = 0
    for (const conversation of this.conversations.values()) {
      items += conversation.items.size
      bytes += conversation.bytes
      wipeConversation(conversation)
    }
    this.conversations.clear()
    return { items, bytes }
  }

  stats() {
    let items = 0
    let bytes = 0
    for (const conversation of this.conversations.values()) {
      items += conversation.items.size
      bytes += conversation.bytes
    }
    return { conversations: this.conversations.size, items, bytes, storage: 'AES-256-GCM encrypted process memory only' }
  }

  trim() {
    const ordered = [...this.conversations.entries()].sort((left, right) => left[1].updatedAt - right[1].updatedAt)
    let totalBytes = ordered.reduce((total, entry) => total + entry[1].bytes, 0)
    while (ordered.length > this.maximumConversations || totalBytes > this.maximumTotalBytes) {
      const [peer, conversation] = ordered.shift()
      totalBytes -= conversation.bytes
      wipeConversation(conversation)
      this.conversations.delete(peer)
    }
  }
}
