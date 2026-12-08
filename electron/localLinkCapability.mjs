import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { isIP } from 'node:net'

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const fingerprintPattern = /^[0-9a-f]{64}$/i

function integer(value, minimum, maximum, fallback) {
  const number = Number(value)
  return Number.isFinite(number) ? Math.max(minimum, Math.min(maximum, Math.floor(number))) : fallback
}

function normalizedFingerprint(value) {
  const text = String(value || '').trim().toLowerCase()
  return fingerprintPattern.test(text) ? text : ''
}

function normalizedHost(value) {
  const text = String(value || '').trim().toLowerCase()
  if (text === 'localhost') return '127.0.0.1'
  const version = isIP(text)
  if (version === 4) {
    const parts = text.split('.').map(Number)
    if (parts[0] === 10 || parts[0] === 127 || (parts[0] === 192 && parts[1] === 168) || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) || (parts[0] === 169 && parts[1] === 254)) return text
  }
  if (version === 6 && (text === '::1' || /^f[cd]/i.test(text) || /^fe[89ab]/i.test(text))) return text
  return ''
}

export function createLocalLinkCapabilityToken() {
  return randomBytes(32).toString('base64url')
}

export function sanitizeLocalLinkCapabilityProfile(value = {}) {
  const sourceKind = value.sourceKind === 'group' ? 'group' : 'contact'
  const sourceFingerprint = normalizedFingerprint(value.sourceFingerprint)
  const sourceGroupId = sourceKind === 'group' && uuidPattern.test(String(value.sourceGroupId || '')) ? String(value.sourceGroupId).toLowerCase() : ''
  const targetAddress = normalizedHost(value.targetAddress || '127.1.0.1')
  const protocol = value.protocol === 'udp' ? 'udp' : 'tcp'
  const expiresMinutes = integer(value.minutes ?? value.expiresMinutes, 1, 10080, 60)
  return {
    capabilityVersion: 1,
    capabilityId: uuidPattern.test(String(value.capabilityId || '')) ? String(value.capabilityId).toLowerCase() : randomUUID(),
    capabilityToken: /^[A-Za-z0-9_-]{43}$/.test(String(value.capabilityToken || '')) ? String(value.capabilityToken) : createLocalLinkCapabilityToken(),
    label: String(value.label || value.name || 'Local service').replace(/[\x00-\x1f\x7f]/g, '').slice(0, 64) || 'Local service',
    protocol,
    targetAddress,
    targetPort: integer(value.targetPort, 1, 65535, 0),
    allowedAddresses: [...new Set((Array.isArray(value.allowedAddresses) ? value.allowedAddresses : [targetAddress]).map(normalizedHost).filter(Boolean))].slice(0, 16),
    maxConnections: integer(value.maxConnections, 1, 128, 8),
    bandwidthKbps: integer(value.bandwidthKbps, 0, 10_000_000, 0),
    idleTimeoutSeconds: integer(value.idleTimeoutSeconds, 10, 86400, 300),
    minutes: expiresMinutes,
    expiresAt: Date.now() + expiresMinutes * 60_000,
    oneUse: Boolean(value.oneUse),
    reusable: !Boolean(value.oneUse),
    requireUserPresence: value.requireUserPresence !== false,
    sourceKind,
    sourceFingerprint,
    sourceGroupId
  }
}

export function validateLocalLinkCapabilityProfile(profile, context = {}) {
  const normalized = sanitizeLocalLinkCapabilityProfile(profile)
  const errors = []
  if (!normalized.targetAddress || !normalized.targetPort) errors.push('A private or loopback destination host and valid port are required')
  if (!normalized.allowedAddresses.includes(normalized.targetAddress)) errors.push('The destination host is not in the explicit allowlist')
  if (!normalized.sourceFingerprint) errors.push('The capability is not bound to a verified source identity')
  if (normalized.sourceKind === 'group' && !normalized.sourceGroupId) errors.push('A valid source group is required')
  const peer = normalizedFingerprint(context.peerFingerprint)
  if (peer && peer !== normalized.sourceFingerprint) errors.push('The connected peer does not match the capability source')
  if (context.networkMode === 'tor' && !['127.0.0.1', '127.1.0.1', 'localhost', '::1'].includes(normalized.targetAddress)) errors.push('Tor mode limits Local Links to loopback destinations')
  return { ok: errors.length === 0, profile: normalized, errors }
}

export function localLinkCapabilityAllowsUse(capability, usage = {}, now = Date.now()) {
  const normalized = sanitizeLocalLinkCapabilityProfile(capability)
  const expiresAt = Number(capability.expiresAt || normalized.expiresAt)
  const opened = integer(usage.connectionsOpened, 0, 1_000_000, 0)
  const active = integer(usage.activeConnections, 0, 1_000_000, 0)
  const errors = []
  if (expiresAt <= now) errors.push('The capability expired')
  if (opened >= normalized.maxConnections) errors.push('The lifetime connection limit was reached')
  if (active >= normalized.maxConnections) errors.push('The active connection limit was reached')
  if (normalized.oneUse && opened > 0) errors.push('The one-use capability was already consumed')
  if (normalized.requireUserPresence && usage.userPresenceApproved !== true) errors.push('Local user approval is required')
  return { ok: errors.length === 0, errors, profile: { ...normalized, expiresAt } }
}

export function capabilityTokensEqual(left, right) {
  const a = Buffer.from(String(left || ''))
  const b = Buffer.from(String(right || ''))
  return a.length === b.length && a.length === 43 && timingSafeEqual(a, b)
}
