import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ipcEndpointByChannel, ipcEndpoints } from '../electron/ipc/registry.mjs'
import { authorizationPolicyFor, OperationAuthorizationEngine } from '../electron/ipc/operationAuthorization.mjs'
import { UserPresenceCapabilityBroker } from '../electron/ipc/UserPresenceCapabilityBroker.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const sensitive = Object.freeze({
  'recovery:import': 'recovery-import',
  'privacy:clear': 'privacy-clear',
  'privacy:deleteManagedFiles': 'managed-file-delete',
  'contacts:delete': 'contact-delete',
  'contacts:deleteAll': 'contacts-delete-all',
  'groups:delete': 'group-delete',
  'identityTransparency:forget': 'identity-history-delete',
  'deletions:queue': 'remote-deletion-queue',
  'tor:destroyOnion': 'onion-destroy',
  'native:panicWipe': 'vault-destroy',
  'native:regenerateDeviceIdentity': 'identity-regenerate',
  'native:removeTrustedPeer': 'trusted-peer-remove'
})

for (const endpoint of ipcEndpoints) {
  assert.equal(endpoint.authorization, undefined, `${endpoint.channel} retained a broad authorization level`)
  const policy = endpoint.authorizationPolicy
  assert.equal(policy.operation, endpoint.channel)
  assert.equal(typeof policy.requiredLocalAuthentication, 'boolean')
  assert.equal(typeof policy.requiredRecentUserGesture, 'boolean')
  assert.ok(Array.isArray(policy.allowedNetworkModes) && policy.allowedNetworkModes.length)
  assert.ok(policy.allowedNetworkModes.every(mode => ['tor', 'direct', 'paused'].includes(mode)))
  assert.ok(['none', 'session', 'saved-contact', 'approved-group-member'].includes(policy.requiredVerifiedPeer))
  assert.ok(['none', 'conversation', 'group'].includes(policy.requiredScope.kind))
  assert.ok(Array.isArray(policy.requiredScope.fields))
  assert.ok(Array.isArray(policy.requiredFileCapabilityRight))
  assert.ok(Number.isSafeInteger(policy.maximumCallsPerMinute) && policy.maximumCallsPerMinute > 0)
  assert.ok(Number.isSafeInteger(policy.maximumConcurrentOperations) && policy.maximumConcurrentOperations > 0)
  assert.ok(['allow-read-only', 'deny-read-only', 'read-only-only'].includes(policy.recoveryModeRestriction))
  assert.ok(['always', 'unlocked-only', 'locked-only'].includes(policy.compromiseModeAvailability))
  assert.equal(typeof policy.destructiveConfirmationCapability, 'string')
  const expectedFileRules = (endpoint.fileAccess?.request || []).map(rule => ({ field: rule.field, right: rule.right, targetKind: rule.kind, maximumUses: rule.maximumUses }))
  assert.deepEqual(policy.requiredFileCapabilityRight, expectedFileRules)
}

for (const [channel, purpose] of Object.entries(sensitive)) {
  const policy = ipcEndpointByChannel.get(channel)?.authorizationPolicy
  assert.ok(policy, `missing sensitive endpoint ${channel}`)
  assert.equal(policy.destructiveConfirmationCapability, purpose)
  assert.equal(policy.requiredRecentUserGesture, true)
  assert.equal(policy.requiredLocalAuthentication, true)
  assert.equal(policy.maximumConcurrentOperations, 1)
  assert.ok(policy.maximumCallsPerMinute <= 3)
}

assert.deepEqual(ipcEndpointByChannel.get('rendezvous:publishDht').authorizationPolicy.allowedNetworkModes, ['direct'])
assert.deepEqual(ipcEndpointByChannel.get('rendezvous:getIdentity').authorizationPolicy.allowedNetworkModes, ['tor', 'direct', 'paused'])
assert.deepEqual(ipcEndpointByChannel.get('native:createOffer').authorizationPolicy.allowedNetworkModes, ['direct'])
assert.deepEqual(ipcEndpointByChannel.get('native:sendChat').authorizationPolicy.allowedNetworkModes, ['tor', 'direct'])
assert.deepEqual(ipcEndpointByChannel.get('contacts:load').authorizationPolicy.allowedNetworkModes, ['tor', 'direct', 'paused'])
assert.equal(ipcEndpointByChannel.get('native:shareLocalPort').authorizationPolicy.requiredVerifiedPeer, 'session')
assert.equal(ipcEndpointByChannel.get('groups:governanceApply').authorizationPolicy.requiredScope.kind, 'group')
assert.equal(ipcEndpointByChannel.get('recovery:import').authorizationPolicy.recoveryModeRestriction, 'allow-read-only')
assert.equal(ipcEndpointByChannel.get('contacts:delete').authorizationPolicy.recoveryModeRestriction, 'deny-read-only')
assert.equal(ipcEndpointByChannel.get('native:panicWipe').authorizationPolicy.compromiseModeAvailability, 'always')

let now = 1_000_000
let confirmations = 0
const broker = new UserPresenceCapabilityBroker({
  clock: () => now,
  confirmOperation: async ({ channel, purpose }) => {
    confirmations += 1
    assert.equal(channel, 'contacts:delete')
    assert.equal(purpose, 'contact-delete')
    return true
  }
})
const senderId = 17
const sessionId = 'a'.repeat(32)
const secret = Buffer.alloc(32, 7).toString('base64url')
broker.registerPreload({ senderId, sessionId, secret })
const gestureProof = (sequence, timestamp, nonce, overrideMac = '') => {
  const message = [sessionId, sequence, timestamp, nonce].join('\0')
  const mac = overrideMac || createHmac('sha256', Buffer.from(secret, 'base64url')).update(message, 'utf8').digest('base64url')
  return { senderId, sessionId, sequence, timestamp, nonce, mac }
}
assert.throws(() => broker.recordTrustedGesture(gestureProof(1, now, 'b'.repeat(32), Buffer.alloc(32, 8).toString('base64url'))), /failed authentication/)
assert.equal(broker.recordTrustedGesture(gestureProof(1, now, 'b'.repeat(32))), true)
await assert.rejects(() => broker.issue({ senderId, channel: 'contacts:delete', policy: sensitivePolicy('contacts:delete'), focused: false }), /focused application window/)
const token = await broker.issue({ senderId, channel: 'contacts:delete', policy: sensitivePolicy('contacts:delete'), focused: true })
assert.match(token, /^gpquser:v1:[0-9a-f]{32}$/)
assert.equal(confirmations, 1)
assert.equal(broker.consume({ token, senderId, channel: 'contacts:delete', purpose: 'contact-delete' }), true)
assert.throws(() => broker.consume({ token, senderId, channel: 'contacts:delete', purpose: 'contact-delete' }), /unavailable, expired, or outside/)
assert.equal(broker.auditRecords().some(record => record.capabilityId === token && record.operation === 'consume' && record.outcome === 'allowed'), true)
assert.equal(JSON.stringify(broker.auditRecords()).includes('/'), false)
assert.throws(() => broker.recordTrustedGesture(gestureProof(1, now, 'c'.repeat(32))), /invalid/)
now += 1
assert.equal(broker.recordTrustedGesture(gestureProof(2, now, 'c'.repeat(32))), true)
const wrongScopeToken = await broker.issue({ senderId, channel: 'contacts:delete', policy: sensitivePolicy('contacts:delete'), focused: true })
assert.throws(() => broker.consume({ token: wrongScopeToken, senderId, channel: 'groups:delete', purpose: 'contact-delete' }), /outside its operation scope/)
now += 1
assert.equal(broker.recordTrustedGesture(gestureProof(3, now, 'd'.repeat(32))), true)
const expiringToken = await broker.issue({ senderId, channel: 'contacts:delete', policy: sensitivePolicy('contacts:delete'), focused: true })
now += 20_000
assert.throws(() => broker.consume({ token: expiringToken, senderId, channel: 'contacts:delete', purpose: 'contact-delete' }), /unavailable, expired, or outside/)
broker.revokeRenderer(senderId)

function sensitivePolicy(channel) {
  return ipcEndpointByChannel.get(channel).authorizationPolicy
}

const event = { sender: { id: 23 } }
let networkMode = 'direct'
let recoveryMode = 'normal'
let compromiseMode = 'unlocked'
let locallyAuthenticated = true
let peerVerified = true
const engine = new OperationAuthorizationEngine({
  activeRenderer: ({ senderId: value }) => value === 23,
  localAuthentication: () => locallyAuthenticated,
  networkMode: () => networkMode,
  recoveryMode: () => recoveryMode,
  compromiseMode: () => compromiseMode,
  verifyPeer: () => peerVerified,
  clock: () => now
})
const basePolicy = authorizationPolicyFor('test:operation', { request: [] }, {
  requiredLocalAuthentication: true,
  allowedNetworkModes: ['direct'],
  maximumCallsPerMinute: 2,
  maximumConcurrentOperations: 1,
  recoveryModeRestriction: 'deny-read-only',
  compromiseModeAvailability: 'unlocked-only'
})
const release = await engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} })
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /concurrent-operation/)
release()
const releaseSecond = await engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} })
releaseSecond()
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /per-minute/)
now += 60_001
const releaseThird = await engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} })
releaseThird()
networkMode = 'tor'
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /not allowed in tor/)
networkMode = 'direct'
recoveryMode = 'read-only'
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /read-only recovery mode/)
recoveryMode = 'normal'
compromiseMode = 'locked'
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /Compromise mode is active/)
compromiseMode = 'unlocked'
locallyAuthenticated = false
await assert.rejects(() => engine.authorize({ event, channel: 'test:operation', policy: basePolicy, request: {} }), /requires local authentication/)
locallyAuthenticated = true

const scopedPolicy = authorizationPolicyFor('test:scoped', { request: [] }, {
  requiredLocalAuthentication: false,
  allowedNetworkModes: ['direct'],
  requiredScope: { kind: 'group', fields: ['groupId'], allowPrimarySession: false },
  requiredVerifiedPeer: 'approved-group-member'
})
await assert.rejects(() => engine.authorize({ event, channel: 'test:scoped', policy: scopedPolicy, request: {} }), /explicit group scope/)
peerVerified = false
await assert.rejects(() => engine.authorize({ event, channel: 'test:scoped', policy: scopedPolicy, request: { groupId: 'group-1' } }), /requires a verified peer/)
peerVerified = true
const scopedRelease = await engine.authorize({ event, channel: 'test:scoped', policy: scopedPolicy, request: { groupId: 'group-1' } })
scopedRelease()
const groupSavePolicy = ipcEndpointByChannel.get('groups:save').authorizationPolicy
await assert.rejects(() => engine.authorize({ event, channel: 'groups:save', policy: groupSavePolicy, request: {} }), /explicit group scope/)
const groupSaveRelease = await engine.authorize({ event, channel: 'groups:save', policy: groupSavePolicy, request: { id: '41a2b1d1-23b2-48c9-b74b-fc96cc6bba12', name: 'New group' } })
groupSaveRelease()

const generatedPreload = fs.readFileSync(path.join(root, 'electron', 'ipc', 'generated', 'preloadBindings.cjs'), 'utf8')
assert.match(generatedPreload, /gpq:presence:register:v1/)
assert.match(generatedPreload, /gpq:presence:gesture:v1/)
assert.match(generatedPreload, /gpq:presence:mint:v1/)
assert.match(generatedPreload, /event\.isTrusted !== true/)
assert.match(generatedPreload, /subtle\.sign\('HMAC'/)
assert.match(generatedPreload, /destructiveConfirmationCapability/)
assert.doesNotMatch(generatedPreload, /authorization: ['"](?:renderer|unlocked|network|direct-network)['"]/)

process.stdout.write(`Operation-specific authorization passed for ${ipcEndpoints.length} endpoints and ${Object.keys(sensitive).length} destructive capabilities\n`)
