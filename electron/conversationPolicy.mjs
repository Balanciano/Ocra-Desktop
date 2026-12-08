export const CURRENT_SECURITY_PROTOCOL_VERSION = 70300
export const MAX_POLICY_FILE_BYTES = 1024 * 1024 * 1024 * 1024

const transportRanks = new Map([
  ['direct-allowed', 0],
  ['onion-mailbox', 1],
  ['tor-only', 2]
])

const captureRanks = new Map([
  ['none', 0],
  ['discouraged', 1],
  ['required', 2]
])

function boolean(value, fallback) {
  return typeof value === 'boolean' ? value : fallback
}

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value)
  return Number.isFinite(number) ? Math.max(minimum, Math.min(maximum, Math.floor(number))) : fallback
}

function enumValue(value, allowed, fallback) {
  const text = String(value || '')
  return allowed.includes(text) ? text : fallback
}

export function sanitizeConversationPolicy(value = {}) {
  const maximumFileBytes = boundedInteger(value.maximumFileBytes, 0, MAX_POLICY_FILE_BYTES, 0)
  return {
    version: 1,
    transportPolicy: enumValue(value.transportPolicy, ['tor-only', 'onion-mailbox', 'direct-allowed'], 'direct-allowed'),
    filesAllowed: boolean(value.filesAllowed, true),
    maximumFileBytes,
    callsAllowed: boolean(value.callsAllowed, true),
    capturePolicy: enumValue(value.capturePolicy, ['none', 'discouraged', 'required'], 'discouraged'),
    autoDeleteAfterSession: boolean(value.autoDeleteAfterSession, false),
    requireVerifiedIdentity: boolean(value.requireVerifiedIdentity, false),
    minimumProtocolVersion: boundedInteger(value.minimumProtocolVersion, 0, 999999, 0)
  }
}

export function strictestConversationPolicy(...values) {
  const policies = values.flat(Infinity).filter(Boolean).map(sanitizeConversationPolicy)
  if (!policies.length) return sanitizeConversationPolicy()
  const transportPolicy = [...policies].sort((left, right) => transportRanks.get(right.transportPolicy) - transportRanks.get(left.transportPolicy))[0].transportPolicy
  const capturePolicy = [...policies].sort((left, right) => captureRanks.get(right.capturePolicy) - captureRanks.get(left.capturePolicy))[0].capturePolicy
  const positiveMaximums = policies.map(policy => policy.maximumFileBytes).filter(value => value > 0)
  return {
    version: 1,
    transportPolicy,
    filesAllowed: policies.every(policy => policy.filesAllowed),
    maximumFileBytes: positiveMaximums.length ? Math.min(...positiveMaximums) : 0,
    callsAllowed: policies.every(policy => policy.callsAllowed),
    capturePolicy,
    autoDeleteAfterSession: policies.some(policy => policy.autoDeleteAfterSession),
    requireVerifiedIdentity: policies.some(policy => policy.requireVerifiedIdentity),
    minimumProtocolVersion: Math.max(...policies.map(policy => policy.minimumProtocolVersion))
  }
}

function transportAllowed(policy, context) {
  const transport = String(context.transport || '').toLowerCase()
  const networkMode = String(context.networkMode || 'paused').toLowerCase()
  if (policy.transportPolicy === 'tor-only') {
    if (networkMode !== 'tor') return false
    return ['onion', 'tor-onion-tcp', 'onion-media-v1', 'tor-onion-mesh-v1', 'nostr', 'media-relay'].includes(transport)
  }
  if (policy.transportPolicy === 'onion-mailbox') {
    return ['onion', 'tor-onion-tcp', 'onion-media-v1', 'tor-onion-mesh-v1', 'nostr', 'dht', 'media-relay'].includes(transport)
  }
  return ['onion', 'tor-onion-tcp', 'onion-media-v1', 'tor-onion-mesh-v1', 'nostr', 'dht', 'media-relay', 'webrtc', 'direct-webrtc', 'lan', 'stun'].includes(transport)
}

export function evaluateConversationPolicy(policyValue, context = {}) {
  const policy = sanitizeConversationPolicy(policyValue)
  const action = String(context.action || '')
  const violations = []
  if (policy.minimumProtocolVersion > Number(context.protocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION)) violations.push(`Protocol ${policy.minimumProtocolVersion} or newer is required`)
  if (policy.requireVerifiedIdentity && !context.identityVerified) violations.push('A safety-verified identity is required')
  if (['connect', 'message', 'offline-delivery', 'call', 'file-send', 'file-receive', 'bonded-transfer', 'local-link'].includes(action) && !transportAllowed(policy, context)) violations.push(`The ${policy.transportPolicy} transport policy blocks ${String(context.transport || 'this route')}`)
  if (['file-send', 'file-receive', 'bonded-transfer'].includes(action)) {
    if (!policy.filesAllowed) violations.push('File transfers are disabled by the conversation policy')
    const size = Math.max(0, Number(context.fileSize || 0))
    if (policy.maximumFileBytes > 0 && size > policy.maximumFileBytes) violations.push(`The file exceeds the ${policy.maximumFileBytes}-byte policy limit`)
  }
  if (action === 'call' && !policy.callsAllowed) violations.push('Calls are disabled by the conversation policy')
  if (action === 'capture') {
    if (policy.capturePolicy === 'required' && !context.captureProtectionEnabled) violations.push('Capture exclusion must be enabled')
  }
  return { ok: violations.length === 0, policy, violations }
}

export function groupEffectiveConversationPolicy(group = {}) {
  const memberPolicies = (Array.isArray(group.members) ? group.members : []).filter(member => member?.approved).map(member => member.securityPolicy)
  return strictestConversationPolicy(group.securityPolicy, memberPolicies)
}

export function policySummary(policyValue) {
  const policy = sanitizeConversationPolicy(policyValue)
  const fileLimit = policy.maximumFileBytes > 0 ? `${policy.maximumFileBytes} bytes max` : 'unlimited size'
  return `${policy.transportPolicy}; files ${policy.filesAllowed ? fileLimit : 'blocked'}; calls ${policy.callsAllowed ? 'allowed' : 'blocked'}; capture ${policy.capturePolicy}; verified ${policy.requireVerifiedIdentity ? 'required' : 'optional'}; protocol >= ${policy.minimumProtocolVersion || 'any'}`
}
