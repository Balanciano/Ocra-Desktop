import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const capabilityPattern = /^[A-Za-z0-9_-]{43}$/
const capabilityIdPattern = /^[A-Za-z0-9_-]{22}$/
const pubkeyPattern = /^[0-9a-f]{64}$/
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const defaultCookieWindowSeconds = 1800
const maximumProofDifficulty = 22
const defaultPublicDifficulty = 18
const defaultMaximumPendingJoins = 32
const replayTtlMs = 72 * 60 * 60 * 1000
const rateWindowMs = 10 * 60 * 1000
const rotationCooldownMs = 10 * 60 * 1000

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

function normalizeUuid(value) {
  const text = String(value || '').toLowerCase()
  return uuidPattern.test(text) ? text : ''
}

function normalizePubkey(value) {
  const text = String(value || '').toLowerCase()
  return pubkeyPattern.test(text) ? text : ''
}

function normalizeDifficulty(value) {
  return Math.max(0, Math.min(maximumProofDifficulty, Math.floor(Number(value) || 0)))
}

function normalizeMaximumPending(value) {
  return Math.max(1, Math.min(128, Math.floor(Number(value) || defaultMaximumPendingJoins)))
}

export function createBootstrapCapability() {
  const secret = randomBytes(32)
  try {
    const capability = secret.toString('base64url')
    const capabilityId = createHash('sha256').update('GooglePQShare/GPQG4/capability\0', 'utf8').update(secret).digest().subarray(0, 16).toString('base64url')
    return { capability, capabilityId }
  } finally {
    secret.fill(0)
  }
}

export function sanitizeBootstrapAbusePolicy(value = {}, options = {}) {
  const publiclyPosted = value.publiclyPosted === true
  const suspicious = options.suspicious === true
  let proofOfWorkDifficulty = publiclyPosted ? normalizeDifficulty(value.proofOfWorkDifficulty || defaultPublicDifficulty) : 0
  if (suspicious) proofOfWorkDifficulty = Math.max(publiclyPosted ? defaultPublicDifficulty : 14, proofOfWorkDifficulty)
  return {
    version: 1,
    publiclyPosted,
    proofOfWorkDifficulty,
    cookieWindowSeconds: defaultCookieWindowSeconds,
    singleUse: true,
    maximumPendingJoins: normalizeMaximumPending(value.maximumPendingJoins)
  }
}

export function sanitizeInvitationCapability(value = {}) {
  const capability = String(value.capability || '')
  const capabilityId = String(value.capabilityId || '')
  if (!capabilityPattern.test(capability) || !capabilityIdPattern.test(capabilityId)) throw new Error('The bootstrap invitation capability is invalid')
  const bytes = Buffer.from(capability, 'base64url')
  try {
    const expected = createHash('sha256').update('GooglePQShare/GPQG4/capability\0', 'utf8').update(bytes).digest().subarray(0, 16).toString('base64url')
    if (expected !== capabilityId) throw new Error('The bootstrap invitation capability identifier does not match')
  } finally {
    bytes.fill(0)
  }
  return { capability, capabilityId }
}

function cookieMessage(invite, senderPubkey, requestId, bucket, nonce) {
  return Buffer.from(['GooglePQShare/GPQG4/cookie', invite.groupId, invite.bootstrapPubkey, invite.capabilityId, senderPubkey, requestId, String(bucket), nonce].join('\0'), 'utf8')
}

function computeCookie(invite, senderPubkey, requestId, bucket, nonce) {
  const capability = Buffer.from(invite.capability, 'base64url')
  const message = cookieMessage(invite, senderPubkey, requestId, bucket, nonce)
  try {
    return createHmac('sha256', capability).update(message).digest().toString('base64url')
  } finally {
    capability.fill(0)
    message.fill(0)
  }
}

function powMessage(invite, senderPubkey, requestId, cookie, nonce) {
  return Buffer.from(['GooglePQShare/GPQG4/pow', invite.groupId, invite.capabilityId, senderPubkey, requestId, cookie, nonce].join('\0'), 'utf8')
}

function leadingZeroBits(bytes) {
  let bits = 0
  for (const byte of bytes) {
    if (byte === 0) {
      bits += 8
      continue
    }
    bits += Math.clz32(byte) - 24
    break
  }
  return bits
}

export async function solveBootstrapProofOfWork(invite, senderPubkeyValue, requestIdValue, cookie, difficultyValue) {
  const senderPubkey = normalizePubkey(senderPubkeyValue)
  const requestId = normalizeUuid(requestIdValue)
  const difficulty = normalizeDifficulty(difficultyValue)
  if (!senderPubkey || !requestId || !normalizeBase64Url(cookie, 32)) throw new Error('The bootstrap proof-of-work context is invalid')
  if (!difficulty) return ''
  const nonce = randomBytes(8)
  try {
    for (let counter = 0n; counter <= 0xffffffffffffffffn; counter += 1n) {
      nonce.writeBigUInt64BE(counter)
      const nonceText = nonce.toString('base64url')
      const message = powMessage(invite, senderPubkey, requestId, cookie, nonceText)
      const digest = createHash('sha256').update(message).digest()
      message.fill(0)
      const valid = leadingZeroBits(digest) >= difficulty
      digest.fill(0)
      if (valid) return nonceText
      if ((counter & 4095n) === 4095n) await new Promise(resolve => setImmediate(resolve))
    }
  } finally {
    nonce.fill(0)
  }
  throw new Error('The bootstrap proof-of-work search exhausted its nonce space')
}

export async function createJoinProtection(invite, senderPubkeyValue, requestIdValue) {
  const senderPubkey = normalizePubkey(senderPubkeyValue)
  const requestId = normalizeUuid(requestIdValue)
  if (!senderPubkey || !requestId) throw new Error('The bootstrap challenge identity is invalid')
  const nonce = randomBytes(16)
  try {
    const challengeNonce = nonce.toString('base64url')
    const windowSeconds = Number(invite.abusePolicy?.cookieWindowSeconds || defaultCookieWindowSeconds)
    const bucket = Math.floor(Date.now() / (windowSeconds * 1000))
    const cookie = computeCookie(invite, senderPubkey, requestId, bucket, challengeNonce)
    const proofOfWorkDifficulty = normalizeDifficulty(invite.abusePolicy?.proofOfWorkDifficulty)
    const proofOfWorkNonce = await solveBootstrapProofOfWork(invite, senderPubkey, requestId, cookie, proofOfWorkDifficulty)
    return {
      version: 1,
      capabilityId: invite.capabilityId,
      requestId,
      bucket,
      challengeNonce,
      cookie,
      proofOfWorkDifficulty,
      proofOfWorkNonce
    }
  } finally {
    nonce.fill(0)
  }
}

export function validateJoinProtectionCheap(protectionValue, invite, senderPubkeyValue, now = Date.now()) {
  const senderPubkey = normalizePubkey(senderPubkeyValue)
  const requestId = normalizeUuid(protectionValue?.requestId)
  const capabilityId = String(protectionValue?.capabilityId || '')
  const bucket = Number(protectionValue?.bucket)
  const challengeNonce = normalizeBase64Url(protectionValue?.challengeNonce, 16)
  const cookie = normalizeBase64Url(protectionValue?.cookie, 32)
  const proofOfWorkDifficulty = normalizeDifficulty(protectionValue?.proofOfWorkDifficulty)
  const proofOfWorkNonce = String(protectionValue?.proofOfWorkNonce || '')
  if (Number(protectionValue?.version) !== 1 || !senderPubkey || !requestId || capabilityId !== invite.capabilityId || !Number.isSafeInteger(bucket) || !challengeNonce || !cookie) throw new Error('bootstrap_format')
  const expectedDifficulty = normalizeDifficulty(invite.abusePolicy?.proofOfWorkDifficulty)
  if (proofOfWorkDifficulty !== expectedDifficulty) throw new Error('bootstrap_pow_policy')
  const windowSeconds = Number(invite.abusePolicy?.cookieWindowSeconds || defaultCookieWindowSeconds)
  const currentBucket = Math.floor(now / (windowSeconds * 1000))
  if (Math.abs(currentBucket - bucket) > 1) throw new Error('bootstrap_cookie_expired')
  const expectedCookie = computeCookie(invite, senderPubkey, requestId, bucket, challengeNonce)
  const suppliedBytes = Buffer.from(cookie, 'base64url')
  const expectedBytes = Buffer.from(expectedCookie, 'base64url')
  try {
    if (!timingSafeEqual(suppliedBytes, expectedBytes)) throw new Error('bootstrap_cookie_invalid')
  } finally {
    suppliedBytes.fill(0)
    expectedBytes.fill(0)
  }
  if (expectedDifficulty) {
    if (!normalizeBase64Url(proofOfWorkNonce, 8)) throw new Error('bootstrap_pow_missing')
    const message = powMessage(invite, senderPubkey, requestId, cookie, proofOfWorkNonce)
    const digest = createHash('sha256').update(message).digest()
    message.fill(0)
    const valid = leadingZeroBits(digest) >= expectedDifficulty
    digest.fill(0)
    if (!valid) throw new Error('bootstrap_pow_invalid')
  } else if (proofOfWorkNonce) {
    throw new Error('bootstrap_pow_unexpected')
  }
  return {
    version: 1,
    capabilityId,
    requestId,
    bucket,
    challengeNonce,
    cookie,
    proofOfWorkDifficulty,
    proofOfWorkNonce
  }
}

function emptyCounters() {
  return {
    accepted: 0,
    blockedTotal: 0,
    malformed: 0,
    replay: 0,
    rateLimited: 0,
    backoff: 0,
    pendingLimit: 0,
    capabilityConsumed: 0,
    cookieRejected: 0,
    proofOfWorkRejected: 0,
    decapsulationRejected: 0,
    expired: 0,
    rotations: 0
  }
}

function boundedStats(value = {}) {
  const counters = emptyCounters()
  for (const key of Object.keys(counters)) counters[key] = Math.max(0, Math.min(Number.MAX_SAFE_INTEGER, Math.floor(Number(value[key]) || 0)))
  return counters
}

export function sanitizeBootstrapAbuseStats(value = {}) {
  return {
    version: 1,
    since: Number.isFinite(Number(value.since)) ? Math.max(0, Number(value.since)) : Date.now(),
    updatedAt: Number.isFinite(Number(value.updatedAt)) ? Math.max(0, Number(value.updatedAt)) : Date.now(),
    counters: boundedStats(value.counters),
    currentPending: Math.max(0, Math.min(128, Math.floor(Number(value.currentPending) || 0))),
    replayCacheEntries: Math.max(0, Math.min(8192, Math.floor(Number(value.replayCacheEntries) || 0))),
    activeBackoffs: Math.max(0, Math.min(4096, Math.floor(Number(value.activeBackoffs) || 0))),
    suspiciousScore: Math.max(0, Math.min(100000, Math.floor(Number(value.suspiciousScore) || 0))),
    rotationRecommended: Boolean(value.rotationRecommended),
    lastRotationAt: Number.isFinite(Number(value.lastRotationAt)) ? Math.max(0, Number(value.lastRotationAt)) : 0
  }
}

export class BootstrapAbuseGuard {
  constructor(options = {}) {
    this.sourceLimit = Math.max(1, Math.floor(Number(options.sourceLimit) || 4))
    this.relayLimit = Math.max(this.sourceLimit, Math.floor(Number(options.relayLimit) || 24))
    this.globalLimit = Math.max(this.relayLimit, Math.floor(Number(options.globalLimit) || 64))
    this.rotationThreshold = Math.max(8, Math.floor(Number(options.rotationThreshold) || 24))
    this.processSalt = randomBytes(32)
    this.groups = new Map()
  }

  group(groupId) {
    const id = String(groupId || '').toLowerCase()
    let state = this.groups.get(id)
    if (!state) {
      state = {
        since: Date.now(),
        counters: emptyCounters(),
        global: [],
        sources: new Map(),
        relays: new Map(),
        replay: new Map(),
        pending: new Map(),
        suspicious: [],
        lastRotationAt: 0,
        rotationRecommended: false,
        hydrated: false
      }
      this.groups.set(id, state)
    }
    return state
  }

  sourceKey(value) {
    return createHmac('sha256', this.processSalt).update(String(value || ''), 'utf8').digest('base64url')
  }

  hydrate(groupId, statsValue = {}, pendingRequestIds = [], processedRequestIds = [], expiresAt = 0) {
    const state = this.group(groupId)
    if (!state.hydrated) {
      const stats = sanitizeBootstrapAbuseStats(statsValue)
      state.since = stats.since
      state.counters = boundedStats(stats.counters)
      state.lastRotationAt = stats.lastRotationAt
      state.rotationRecommended = stats.rotationRecommended
      state.hydrated = true
    }
    const processed = new Set((Array.isArray(processedRequestIds) ? processedRequestIds : []).map(item => String(item || '').toLowerCase()))
    const expiry = Math.max(Date.now() + 60 * 1000, Number(expiresAt || Date.now() + replayTtlMs))
    const desired = new Set((Array.isArray(pendingRequestIds) ? pendingRequestIds : []).map(item => String(item || '').toLowerCase()).filter(item => uuidPattern.test(item) && !processed.has(item)))
    for (const requestId of [...state.pending.keys()]) if (!desired.has(requestId)) state.pending.delete(requestId)
    for (const requestId of desired) state.pending.set(requestId, expiry)
    return this.stats(groupId)
  }

  beginInvitation(groupId, statsValue = {}) {
    const state = this.group(groupId)
    if (!state.hydrated) this.hydrate(groupId, statsValue)
    state.global = []
    state.sources.clear()
    state.relays.clear()
    state.replay.clear()
    state.pending.clear()
    state.suspicious = []
    state.rotationRecommended = false
    return this.stats(groupId)
  }

  cleanup(state, now) {
    const cutoff = now - rateWindowMs
    state.global = state.global.filter(value => value > cutoff)
    for (const [key, item] of state.sources) {
      item.events = item.events.filter(value => value > cutoff)
      if (!item.events.length && item.backoffUntil <= now) state.sources.delete(key)
    }
    for (const [key, values] of state.relays) {
      const kept = values.filter(value => value > cutoff)
      if (kept.length) state.relays.set(key, kept)
      else state.relays.delete(key)
    }
    for (const [key, expiresAt] of state.replay) if (expiresAt <= now) state.replay.delete(key)
    for (const [key, expiresAt] of state.pending) if (expiresAt <= now) state.pending.delete(key)
    state.suspicious = state.suspicious.filter(value => value > cutoff)
    if (state.replay.size > 8192) {
      const ordered = [...state.replay.entries()].sort((left, right) => left[1] - right[1])
      for (const [key] of ordered.slice(0, state.replay.size - 8192)) state.replay.delete(key)
    }
  }

  block(state, reason, source, now, weight = 1) {
    state.counters.blockedTotal += 1
    if (reason in state.counters) state.counters[reason] += 1
    for (let index = 0; index < weight; index += 1) state.suspicious.push(now)
    if (source) {
      source.strikes = Math.min(16, source.strikes + 1)
      source.backoffUntil = Math.max(source.backoffUntil, now + Math.min(60 * 60 * 1000, 2000 * (2 ** Math.max(0, source.strikes - 1))))
    }
    if (state.suspicious.length >= this.rotationThreshold && now - state.lastRotationAt >= rotationCooldownMs) state.rotationRecommended = true
    const error = new Error(reason)
    error.code = reason
    throw error
  }

  inspect(value = {}) {
    const now = Number(value.now || Date.now())
    const state = this.group(value.groupId)
    this.cleanup(state, now)
    const sourceKey = this.sourceKey(value.sourcePubkey)
    const relayKey = this.sourceKey(value.relay)
    const source = state.sources.get(sourceKey) || { events: [], strikes: 0, backoffUntil: 0 }
    state.sources.set(sourceKey, source)
    if (source.backoffUntil > now) this.block(state, 'backoff', source, now)
    if (state.global.length >= this.globalLimit) this.block(state, 'rateLimited', source, now, 2)
    if (source.events.length >= this.sourceLimit) this.block(state, 'rateLimited', source, now, 2)
    const relayEvents = state.relays.get(relayKey) || []
    if (relayEvents.length >= this.relayLimit) this.block(state, 'rateLimited', source, now, 2)
    if (state.pending.size >= normalizeMaximumPending(value.maximumPendingJoins)) this.block(state, 'pendingLimit', source, now, 2)
    state.global.push(now)
    source.events.push(now)
    relayEvents.push(now)
    state.relays.set(relayKey, relayEvents)
    let protection
    try {
      protection = validateJoinProtectionCheap(value.protection, value.invite, value.sourcePubkey, now)
    } catch (error) {
      const code = String(error?.message || '')
      if (code.includes('cookie')) this.block(state, 'cookieRejected', source, now, 2)
      if (code.includes('pow')) this.block(state, 'proofOfWorkRejected', source, now, 3)
      this.block(state, 'malformed', source, now, 2)
    }
    if (value.consumedCapabilityId && value.consumedCapabilityId === protection.capabilityId && value.consumedRequestId !== protection.requestId) this.block(state, 'capabilityConsumed', source, now, 3)
    const replayKey = createHash('sha256').update([String(value.eventId || ''), protection.capabilityId, protection.requestId, protection.cookie].join('\0'), 'utf8').digest('hex')
    if (state.replay.has(replayKey)) this.block(state, 'replay', source, now, 2)
    state.replay.set(replayKey, now + replayTtlMs)
    return { protection, sourceKey, replayKey }
  }

  inspectAdmission(value = {}) {
    const now = Number(value.now || Date.now())
    const state = this.group(value.groupId)
    this.cleanup(state, now)
    const sourceKey = this.sourceKey(value.sourcePubkey)
    const relayKey = this.sourceKey(value.relay)
    const source = state.sources.get(sourceKey) || { events: [], strikes: 0, backoffUntil: 0 }
    state.sources.set(sourceKey, source)
    if (source.backoffUntil > now) this.block(state, 'backoff', source, now)
    if (state.global.length >= this.globalLimit) this.block(state, 'rateLimited', source, now, 2)
    if (source.events.length >= this.sourceLimit) this.block(state, 'rateLimited', source, now, 2)
    const relayEvents = state.relays.get(relayKey) || []
    if (relayEvents.length >= this.relayLimit) this.block(state, 'rateLimited', source, now, 2)
    state.global.push(now)
    source.events.push(now)
    relayEvents.push(now)
    state.relays.set(relayKey, relayEvents)
    const eventId = String(value.eventId || '')
    if (!/^[0-9a-f]{64}$/i.test(eventId)) this.block(state, 'malformed', source, now, 2)
    const replayKey = createHash('sha256').update(`admission\0${eventId}`, 'utf8').digest('hex')
    if (state.replay.has(replayKey)) this.block(state, 'replay', source, now, 2)
    state.replay.set(replayKey, now + replayTtlMs)
    return { sourceKey, replayKey }
  }

  accept(groupId, requestId, expiresAt) {
    const state = this.group(groupId)
    state.pending.set(String(requestId || ''), Math.max(Date.now() + 60 * 1000, Number(expiresAt || Date.now() + replayTtlMs)))
    state.counters.accepted += 1
  }

  rejectCheap(groupId, sourcePubkey, reasonValue = 'bootstrap_format') {
    const now = Date.now()
    const state = this.group(groupId)
    this.cleanup(state, now)
    const sourceKey = this.sourceKey(sourcePubkey)
    const source = state.sources.get(sourceKey) || { events: [], strikes: 0, backoffUntil: 0 }
    state.sources.set(sourceKey, source)
    const reason = String(reasonValue || '')
    if (reason.includes('cookie')) this.block(state, 'cookieRejected', source, now, 2)
    if (reason.includes('pow')) this.block(state, 'proofOfWorkRejected', source, now, 3)
    this.block(state, 'malformed', source, now, 2)
  }

  rejectDecapsulation(groupId, sourceKey) {
    const state = this.group(groupId)
    const source = state.sources.get(sourceKey)
    this.block(state, 'decapsulationRejected', source, Date.now(), 4)
  }

  consumePending(groupId, requestIds = []) {
    const state = this.group(groupId)
    for (const requestId of requestIds) state.pending.delete(String(requestId || ''))
  }

  markRotation(groupId) {
    const state = this.group(groupId)
    state.lastRotationAt = Date.now()
    state.rotationRecommended = false
    state.counters.rotations += 1
    state.suspicious = []
    state.replay.clear()
    state.pending.clear()
  }

  stats(groupId) {
    const state = this.group(groupId)
    const now = Date.now()
    this.cleanup(state, now)
    return sanitizeBootstrapAbuseStats({
      since: state.since,
      updatedAt: now,
      counters: state.counters,
      currentPending: state.pending.size,
      replayCacheEntries: state.replay.size,
      activeBackoffs: [...state.sources.values()].filter(value => value.backoffUntil > now).length,
      suspiciousScore: state.suspicious.length,
      rotationRecommended: state.rotationRecommended,
      lastRotationAt: state.lastRotationAt
    })
  }

  close() {
    this.processSalt.fill(0)
    this.groups.clear()
  }
}

export const bootstrapAbuseConstants = Object.freeze({
  defaultPublicDifficulty,
  maximumProofDifficulty,
  defaultMaximumPendingJoins,
  cookieWindowSeconds: defaultCookieWindowSeconds,
  rateWindowMs,
  replayTtlMs
})
