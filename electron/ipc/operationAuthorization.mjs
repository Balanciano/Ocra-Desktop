const ALL_NETWORK_MODES = Object.freeze(['tor', 'direct', 'paused'])
const ACTIVE_NETWORK_MODES = Object.freeze(['tor', 'direct'])
const DIRECT_NETWORK_MODE = Object.freeze(['direct'])

const networkModeIndependentOperations = new Set([
  'rendezvous:getIdentity'
])

const destructiveCapabilities = Object.freeze({
  'recovery:import': 'recovery-import',
  'privacy:clear': 'privacy-clear',
  'privacy:deleteManagedFiles': 'managed-file-delete',
  'contacts:delete': 'contact-delete',
  'contacts:clearSaved': 'contacts-clear-saved',
  'contacts:deleteAll': 'contacts-delete-all',
  'groups:delete': 'group-delete',
  'identityTransparency:forget': 'identity-history-delete',
  'deletions:queue': 'remote-deletion-queue',
  'tor:destroyOnion': 'onion-destroy',
  'native:panicWipe': 'vault-destroy',
  'native:regenerateDeviceIdentity': 'identity-regenerate',
  'native:removeTrustedPeer': 'trusted-peer-remove'
})

const destructiveDescriptions = Object.freeze({
  'recovery-import': ['Import recovery kit', 'This replaces recoverable identity and encrypted application state. Active sessions will be closed.'],
  'privacy-clear': ['Clear private data', 'This clears volatile history, temporary media, browser storage, and other private runtime data.'],
  'managed-file-delete': ['Delete managed files', 'This permanently removes the selected application-managed files.'],
  'contact-delete': ['Delete saved connection?', 'This removes the selected saved connection from this device.'],
  'contacts-delete-all': ['Delete all contacts', 'This removes every saved contact and associated recoverable contact state.'],
  'group-delete': ['Delete group', 'This removes the permanent group and its local state.'],
  'identity-history-delete': ['Forget identity history', 'This removes the selected peer identity-transparency history.'],
  'remote-deletion-queue': ['Queue destructive deletion', 'This schedules authenticated deletion of the selected messages or files.'],
  'onion-destroy': ['Destroy onion service', 'This permanently destroys the managed onion service and its native credential handle.'],
  'vault-destroy': ['Destroy secure vault', 'This destroys native key handles, disconnects sessions, and clears volatile private state.'],
  'identity-regenerate': ['Regenerate device identity', 'This replaces the device identity and invalidates existing identity verification.'],
  'trusted-peer-remove': ['Remove trusted peer', 'This removes the peer from the native trusted-peer set.']
})

const directOnly = new Set([
  'defender:scan',
  'rendezvous:publishDht', 'rendezvous:lookupDht',
  'native:createOffer', 'native:createAnswer', 'native:applyAnswer'
])

const networkChannels = new Set([
  'backend:sessionCreate',
  'identityTransparency:publishWitness', 'identityTransparency:lookupWitness',
  'mediaRelay:connect', 'mediaRelay:send', 'mediaRelay:setMaximumLayer',
  'groups:bootstrapCreateInvite', 'groups:bootstrapPublishJoin', 'groups:bootstrapSyncRequests',
  'groups:bootstrapPublishAdmission', 'groups:bootstrapSyncAdmissions',
  'tor:createOnion'
])

const networkPrefixes = Object.freeze([
  'rendezvous:', 'mailbox:publish', 'mailbox:sync', 'dataTransport:',
  'native:create', 'native:join', 'native:apply', 'native:send', 'native:edit',
  'native:react', 'native:typing', 'native:markRead', 'native:acceptIncoming',
  'native:rejectIncoming', 'native:setTransferPaused', 'native:setCallActive',
  'native:shareLocalPort', 'native:acceptLocalLink', 'native:rejectLocalLink',
  'native:revokeLocalLink', 'native:approveLocalLinkConnection', 'native:denyLocalLinkConnection',
  'native:trustCurrentPeer', 'native:removeTrustedPeer', 'native:regenerateDeviceIdentity',
  'native:proposeKeyRotation', 'native:voteKeyRotation', 'native:connectionTest',
  'offlineDelivery:'
])

const recoveryAllowed = new Set([
  'diagnostics:summary', 'diagnostics:export', 'recovery:select', 'recovery:verify', 'recovery:import',
  'dialog:selectFile', 'dialog:selectFolder', 'file:inspect', 'image:loadSafe',
  'compromise:status', 'compromise:unlock', 'network:getMode', 'networkPrivacy:state',
  'tor:runtimeStatus', 'tor:discover', 'clipboard:write', 'clipboard:read',
  'window:minimize', 'window:maximize', 'window:close', 'system:rendererReady'
])

const compromiseAlways = new Set([
  'system:rendererReady', 'compromise:status', 'compromise:activate', 'compromise:unlock',
  'native:panicWipe', 'native:disconnect', 'native:shutdown', 'backend:sessionClose',
  'network:getMode', 'network:quiesced', 'privacy:setContentProtection',
  'privacy:getContentProtectionStatus', 'window:minimize', 'window:maximize', 'window:close'
])

const verifiedSessionOperations = new Set([
  'native:getMediaKeys', 'native:shareLocalPort', 'native:acceptLocalLink',
  'native:approveLocalLinkConnection', 'native:proposeKeyRotation', 'native:voteKeyRotation'
])

const groupScoped = new Set([
  'groups:save', 'groups:delete', 'groups:routeAcknowledge', 'groups:deriveMediaMaterial',
  'groups:governanceCreateProposal', 'groups:governanceCreateVote', 'groups:governanceFinalize',
  'groups:governanceApply', 'groups:governanceVerify', 'groups:multicastTopology',
  'groups:bootstrapCreateInvite', 'groups:bootstrapPublishJoin', 'groups:bootstrapSyncRequests',
  'groups:bootstrapPublishAdmission', 'groups:bootstrapSyncAdmissions', 'groups:bootstrapAbuseStats',
  'mailbox:createGroupIdentity', 'mailbox:publishGroup', 'mailbox:syncGroup',
  'dataTransport:publishGroupFrame', 'dataTransport:syncGroupFrames'
])

const contactScoped = new Set(['contacts:save', 'contacts:delete'])

function startsWithAny(value, prefixes) {
  return prefixes.some(prefix => value.startsWith(prefix))
}

function scopePolicy(channel) {
  if (channel === 'groups:save') return Object.freeze({ kind: 'group', fields: Object.freeze(['id']), allowPrimarySession: false })
  if (groupScoped.has(channel)) return Object.freeze({ kind: 'group', fields: Object.freeze(['groupId', 'group.id', 'value.groupId', 'event.groupId', 'packet.groupId', 'proposal.groupId', 'vote.groupId', 'commit.groupId', 'manifest.groupId']), allowPrimarySession: false })
  if (contactScoped.has(channel)) return Object.freeze({ kind: 'conversation', fields: Object.freeze(['id', 'contactId', 'fingerprint', 'value.id', 'value.contactId', 'value.fingerprint']), allowPrimarySession: false })
  if (channel.startsWith('native:') && !['native:getState', 'native:saveSettings', 'native:panicWipe', 'native:regenerateDeviceIdentity', 'native:getDiagnostics', 'native:shutdown'].includes(channel)) {
    return Object.freeze({ kind: 'conversation', fields: Object.freeze(['nativeSessionId', 'securityContext.contactId', 'securityContext.fingerprint']), allowPrimarySession: true })
  }
  return Object.freeze({ kind: 'none', fields: Object.freeze([]), allowPrimarySession: false })
}

function networkModesFor(channel) {
  if (networkModeIndependentOperations.has(channel)) return ALL_NETWORK_MODES
  if (directOnly.has(channel)) return DIRECT_NETWORK_MODE
  if (networkChannels.has(channel) || startsWithAny(channel, networkPrefixes)) return ACTIVE_NETWORK_MODES
  return ALL_NETWORK_MODES
}

function rateFor(channel, destructive) {
  if (destructive) return 3
  if (channel === 'native:typing' || channel === 'native:sendMediaSignal' || channel === 'native:sendOnionMediaChunk' || channel === 'mediaRelay:send') return 6000
  if (channel.includes(':sync') || channel.includes(':lookup') || channel.includes(':refresh')) return 120
  if (channel.startsWith('window:') || channel.startsWith('clipboard:')) return 240
  if (channel.startsWith('native:send') || channel.startsWith('dataTransport:')) return 600
  return 60
}

function concurrencyFor(channel, destructive) {
  if (destructive) return 1
  if (channel === 'mediaRelay:send' || channel === 'native:sendOnionMediaChunk') return 32
  if (channel.includes('Transfer') || channel.startsWith('bondedTransfer:')) return 8
  if (channel.includes(':sync') || channel.includes(':lookup')) return 4
  return 2
}

function localAuthenticationFor(channel, destructive) {
  if (destructive) return true
  if (compromiseAlways.has(channel)) return false
  if (channel.startsWith('window:') || channel.startsWith('clipboard:') || channel.startsWith('dialog:') || channel === 'system:rendererReady') return false
  return true
}

function verifiedPeerFor(channel) {
  return verifiedSessionOperations.has(channel) ? 'session' : 'none'
}

function normalizeFileRights(fileAccess) {
  const rules = Array.isArray(fileAccess?.request) ? fileAccess.request : []
  return Object.freeze(rules.map(rule => Object.freeze({
    field: String(rule.field || ''),
    right: String(rule.right || ''),
    targetKind: String(rule.kind || ''),
    maximumUses: Number(rule.maximumUses || 1)
  })))
}

export function authorizationPolicyFor(channelValue, fileAccess = { request: [] }, overrides = {}) {
  const channel = String(channelValue || '')
  if (!channel) throw new Error('An operation authorization policy requires a channel')
  const destructiveConfirmationCapability = String(overrides.destructiveConfirmationCapability ?? destructiveCapabilities[channel] ?? '')
  const destructive = Boolean(destructiveConfirmationCapability)
  const policy = {
    operation: channel,
    requiredLocalAuthentication: overrides.requiredLocalAuthentication ?? localAuthenticationFor(channel, destructive),
    requiredRecentUserGesture: overrides.requiredRecentUserGesture ?? destructive,
    allowedNetworkModes: Object.freeze([...(overrides.allowedNetworkModes || networkModesFor(channel))]),
    requiredVerifiedPeer: overrides.requiredVerifiedPeer || verifiedPeerFor(channel),
    requiredScope: overrides.requiredScope || scopePolicy(channel),
    requiredFileCapabilityRight: normalizeFileRights(fileAccess),
    maximumCallsPerMinute: Math.max(1, Math.min(60000, Number(overrides.maximumCallsPerMinute || rateFor(channel, destructive)))),
    maximumConcurrentOperations: Math.max(1, Math.min(256, Number(overrides.maximumConcurrentOperations || concurrencyFor(channel, destructive)))),
    recoveryModeRestriction: overrides.recoveryModeRestriction || (recoveryAllowed.has(channel) ? 'allow-read-only' : 'deny-read-only'),
    compromiseModeAvailability: overrides.compromiseModeAvailability || (compromiseAlways.has(channel) ? 'always' : 'unlocked-only'),
    destructiveConfirmationCapability
  }
  if (!['none', 'session', 'saved-contact', 'approved-group-member'].includes(policy.requiredVerifiedPeer)) throw new Error(`Invalid verified-peer policy for ${channel}`)
  if (!['allow-read-only', 'deny-read-only', 'read-only-only'].includes(policy.recoveryModeRestriction)) throw new Error(`Invalid recovery-mode policy for ${channel}`)
  if (!['always', 'unlocked-only', 'locked-only'].includes(policy.compromiseModeAvailability)) throw new Error(`Invalid compromise-mode policy for ${channel}`)
  if (!policy.allowedNetworkModes.length || policy.allowedNetworkModes.some(mode => !['tor', 'direct', 'paused'].includes(mode))) throw new Error(`Invalid network-mode policy for ${channel}`)
  return Object.freeze(policy)
}

export function destructiveConfirmationText(capabilityValue) {
  const capability = String(capabilityValue || '')
  const [title, detail] = destructiveDescriptions[capability] || ['Confirm sensitive operation', 'This operation changes protected application state.']
  return Object.freeze({ title, detail, confirmLabel: title, cancelLabel: 'Cancel' })
}

function valueAtPath(value, pathValue) {
  const path = String(pathValue || '').split('.').filter(Boolean)
  let current = value
  for (const part of path) {
    if (current == null || typeof current !== 'object') return undefined
    current = current[part]
  }
  return current
}

function normalizeScopeValue(value) {
  const text = String(value ?? '').trim()
  return text.length <= 512 ? text : ''
}

export function resolveAuthorizationScope(policy, request = {}) {
  const scope = policy?.requiredScope || { kind: 'none', fields: [] }
  if (scope.kind === 'none') return Object.freeze({ kind: 'none', value: '' })
  for (const field of scope.fields || []) {
    const value = normalizeScopeValue(valueAtPath(request, field))
    if (value) return Object.freeze({ kind: scope.kind, value, field })
  }
  if (scope.kind === 'conversation' && scope.allowPrimarySession) return Object.freeze({ kind: 'conversation', value: 'primary', field: 'primary-session' })
  throw new Error(`The ${policy.operation} operation requires an explicit ${scope.kind} scope`)
}

export class OperationAuthorizationEngine {
  constructor(options = {}) {
    this.presenceCapabilities = options.presenceCapabilities || null
    this.activeRenderer = options.activeRenderer || (() => false)
    this.localAuthentication = options.localAuthentication || (() => false)
    this.networkMode = options.networkMode || (() => 'paused')
    this.recoveryMode = options.recoveryMode || (() => 'normal')
    this.compromiseMode = options.compromiseMode || (() => 'unlocked')
    this.verifyPeer = options.verifyPeer || (() => false)
    this.auditSink = typeof options.auditSink === 'function' ? options.auditSink : null
    this.clock = options.clock || (() => Date.now())
    this.calls = new Map()
    this.concurrent = new Map()
  }

  audit(record) {
    try { this.auditSink?.(Object.freeze({ timestamp: this.clock(), ...record })) } catch {}
  }

  pruneCalls(key, now) {
    const calls = (this.calls.get(key) || []).filter(timestamp => timestamp > now - 60000)
    if (calls.length) this.calls.set(key, calls)
    else this.calls.delete(key)
    return calls
  }

  async authorize({ event, channel, policy, request = {}, authorizationContext = {} }) {
    const senderId = Number(event?.sender?.id || 0)
    if (!Number.isSafeInteger(senderId) || senderId <= 0 || !await this.activeRenderer({ event, senderId, channel })) throw new Error('The IPC sender is not the active renderer')
    if (!policy || policy.operation !== channel) throw new Error(`The ${channel} authorization policy is unavailable or mismatched`)
    const now = this.clock()
    const networkMode = String(await this.networkMode({ event, channel, request }) || 'paused')
    if (!policy.allowedNetworkModes.includes(networkMode)) throw new Error(`The ${channel} operation is not allowed in ${networkMode} network mode`)
    const recoveryMode = String(await this.recoveryMode({ event, channel, request }) || 'normal')
    if (recoveryMode === 'read-only' && policy.recoveryModeRestriction === 'deny-read-only') throw new Error(`The ${channel} operation is unavailable in read-only recovery mode`)
    if (recoveryMode !== 'read-only' && policy.recoveryModeRestriction === 'read-only-only') throw new Error(`The ${channel} operation is available only in read-only recovery mode`)
    const compromiseMode = String(await this.compromiseMode({ event, channel, request }) || 'unlocked')
    if (policy.compromiseModeAvailability === 'unlocked-only' && compromiseMode !== 'unlocked') throw new Error('Compromise mode is active. Local authentication is required before this operation can run.')
    if (policy.compromiseModeAvailability === 'locked-only' && compromiseMode !== 'locked') throw new Error(`The ${channel} operation is available only while compromise mode is locked`)
    if (policy.requiredLocalAuthentication && !await this.localAuthentication({ event, channel, request })) throw new Error(`The ${channel} operation requires local authentication`)
    const scope = resolveAuthorizationScope(policy, request)
    if (policy.requiredVerifiedPeer !== 'none' && !await this.verifyPeer({ event, channel, request, policy, scope })) throw new Error(`The ${channel} operation requires a verified peer`)
    if (policy.requiredRecentUserGesture || policy.destructiveConfirmationCapability) {
      const capability = String(authorizationContext?.presenceCapability || '')
      if (!this.presenceCapabilities) throw new Error('User-presence authorization is unavailable')
      this.presenceCapabilities.consume({ token: capability, senderId, channel, purpose: policy.destructiveConfirmationCapability || `gesture:${channel}` })
    }
    const key = `${senderId}:${channel}`
    const calls = this.pruneCalls(key, now)
    if (calls.length >= policy.maximumCallsPerMinute) throw new Error(`The ${channel} per-minute authorization quota was exceeded`)
    const active = this.concurrent.get(key) || 0
    if (active >= policy.maximumConcurrentOperations) throw new Error(`The ${channel} concurrent-operation authorization quota was exceeded`)
    calls.push(now)
    this.calls.set(key, calls)
    this.concurrent.set(key, active + 1)
    this.audit({ senderId, channel, operation: 'authorize', scopeKind: scope.kind, scopeValue: scope.value === 'primary' ? 'primary' : scope.value ? '[scoped]' : '', outcome: 'allowed' })
    let released = false
    return () => {
      if (released) return
      released = true
      const remaining = (this.concurrent.get(key) || 1) - 1
      if (remaining <= 0) this.concurrent.delete(key)
      else this.concurrent.set(key, remaining)
    }
  }
}
