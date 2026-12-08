import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const sessionPattern = /^[0-9a-f]{32}$/
const secretPattern = /^[A-Za-z0-9_-]{43}$/
const noncePattern = /^[0-9a-f]{32}$/
const capabilityPattern = /^gpquser:v1:[0-9a-f]{32}$/

function canonicalGesture(sessionId, sequence, timestamp, nonce) {
  return `${sessionId}\0${sequence}\0${timestamp}\0${nonce}`
}

function macFor(secret, message) {
  return createHmac('sha256', Buffer.from(secret, 'base64url')).update(message, 'utf8').digest()
}

export class UserPresenceCapabilityBroker {
  constructor(options = {}) {
    this.clock = options.clock || (() => Date.now())
    this.gestureLifetimeMs = Math.max(500, Math.min(30000, Number(options.gestureLifetimeMs || 5000)))
    this.capabilityLifetimeMs = Math.max(1000, Math.min(60000, Number(options.capabilityLifetimeMs || 15000)))
    this.maximumCapabilities = Math.max(16, Math.min(4096, Number(options.maximumCapabilities || 512)))
    this.maximumAuditRecords = Math.max(64, Math.min(8192, Number(options.maximumAuditRecords || 1024)))
    this.confirmOperation = typeof options.confirmOperation === 'function' ? options.confirmOperation : async () => true
    this.auditSink = typeof options.auditSink === 'function' ? options.auditSink : null
    this.sessions = new Map()
    this.capabilities = new Map()
    this.auditLog = []
  }

  audit(record) {
    const entry = Object.freeze({
      timestamp: this.clock(),
      senderId: Number(record.senderId || 0),
      channel: String(record.channel || ''),
      purpose: String(record.purpose || ''),
      capabilityId: String(record.capabilityId || ''),
      operation: String(record.operation || ''),
      outcome: String(record.outcome || '')
    })
    this.auditLog.push(entry)
    if (this.auditLog.length > this.maximumAuditRecords) this.auditLog.splice(0, this.auditLog.length - this.maximumAuditRecords)
    try { this.auditSink?.(entry) } catch {}
  }

  registerPreload({ senderId: senderValue, sessionId: sessionValue, secret: secretValue }) {
    const senderId = Number(senderValue)
    const sessionId = String(sessionValue || '')
    const secret = String(secretValue || '')
    if (!Number.isSafeInteger(senderId) || senderId <= 0) throw new Error('A live renderer is required for user-presence registration')
    if (!sessionPattern.test(sessionId) || !secretPattern.test(secret)) throw new Error('The preload user-presence registration is invalid')
    this.revokeRenderer(senderId)
    this.sessions.set(senderId, { senderId, sessionId, secret, lastSequence: 0, lastGestureAt: 0, registeredAt: this.clock() })
    this.audit({ senderId, operation: 'register-preload', outcome: 'allowed' })
    return true
  }

  recordTrustedGesture({ senderId: senderValue, sessionId: sessionValue, sequence: sequenceValue, timestamp: timestampValue, nonce: nonceValue, mac: macValue }) {
    const senderId = Number(senderValue)
    const session = this.sessions.get(senderId)
    const sessionId = String(sessionValue || '')
    const sequence = Number(sequenceValue)
    const timestamp = Number(timestampValue)
    const nonce = String(nonceValue || '')
    const provided = Buffer.from(String(macValue || ''), 'base64url')
    const now = this.clock()
    if (!session || session.sessionId !== sessionId || !Number.isSafeInteger(sequence) || sequence <= session.lastSequence || !Number.isSafeInteger(timestamp) || Math.abs(now - timestamp) > 10000 || !noncePattern.test(nonce)) throw new Error('The trusted-gesture proof is invalid')
    const expected = macFor(session.secret, canonicalGesture(sessionId, sequence, timestamp, nonce))
    const valid = provided.length === expected.length && timingSafeEqual(provided, expected)
    expected.fill(0)
    provided.fill(0)
    if (!valid) throw new Error('The trusted-gesture proof failed authentication')
    session.lastSequence = sequence
    session.lastGestureAt = now
    this.audit({ senderId, operation: 'trusted-gesture', outcome: 'allowed' })
    return true
  }

  async issue({ senderId: senderValue, channel: channelValue, policy, focused = false }) {
    const senderId = Number(senderValue)
    const channel = String(channelValue || '')
    const session = this.sessions.get(senderId)
    const now = this.clock()
    if (!session || !focused || now - session.lastGestureAt > this.gestureLifetimeMs) throw new Error('A recent trusted user gesture in the focused application window is required')
    const purpose = String(policy?.destructiveConfirmationCapability || `gesture:${channel}`)
    if (policy?.destructiveConfirmationCapability) {
      const confirmed = await this.confirmOperation({ senderId, channel, purpose, policy })
      if (!confirmed) throw new Error('The destructive operation was not confirmed')
    }
    this.prune()
    if (this.capabilities.size >= this.maximumCapabilities) throw new Error('The user-presence capability quota was exceeded')
    const token = `gpquser:v1:${randomBytes(16).toString('hex')}`
    this.capabilities.set(token, { token, senderId, channel, purpose, createdAt: now, expiresAt: now + this.capabilityLifetimeMs, remainingUses: 1 })
    session.lastGestureAt = 0
    this.audit({ senderId, channel, purpose, capabilityId: token, operation: 'issue', outcome: 'allowed' })
    return token
  }

  consume({ token: tokenValue, senderId: senderValue, channel: channelValue, purpose: purposeValue }) {
    const token = String(tokenValue || '')
    const senderId = Number(senderValue)
    const channel = String(channelValue || '')
    const purpose = String(purposeValue || '')
    if (!capabilityPattern.test(token)) throw new Error('A valid user-presence capability is required')
    const record = this.capabilities.get(token)
    this.capabilities.delete(token)
    if (!record || record.expiresAt <= this.clock() || record.senderId !== senderId || record.channel !== channel || record.purpose !== purpose || record.remainingUses !== 1) {
      this.audit({ senderId, channel, purpose, capabilityId: token, operation: 'consume', outcome: 'denied' })
      throw new Error('The user-presence capability is unavailable, expired, or outside its operation scope')
    }
    record.remainingUses = 0
    this.audit({ senderId, channel, purpose, capabilityId: token, operation: 'consume', outcome: 'allowed' })
    return true
  }

  revokeRenderer(senderValue) {
    const senderId = Number(senderValue)
    this.sessions.delete(senderId)
    for (const [token, record] of this.capabilities) if (record.senderId === senderId) this.capabilities.delete(token)
  }

  prune() {
    const now = this.clock()
    for (const [token, record] of this.capabilities) if (record.expiresAt <= now) this.capabilities.delete(token)
  }

  auditRecords(limitValue = 200) {
    const limit = Math.max(1, Math.min(this.maximumAuditRecords, Number(limitValue) || 200))
    return this.auditLog.slice(-limit).map(record => ({ ...record }))
  }
}
