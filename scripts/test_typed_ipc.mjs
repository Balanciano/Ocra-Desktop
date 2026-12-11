import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ipcEndpointByChannel, ipcEndpoints, ipcEvents } from '../electron/ipc/registry.mjs'
import { CommonSchemas } from '../electron/ipc/contracts.mjs'
import { rendererEventSchemas } from '../electron/ipc/eventContracts.mjs'
import { endpointResponseSchemas } from '../electron/ipc/responseContracts.mjs'
import { brandNames, validateSchema } from '../electron/ipc/schemas.mjs'
import codec from '../electron/ipc/codec.cjs'
import { FileCapabilityBroker } from '../electron/ipc/FileCapabilityBroker.mjs'
import { TypedIpcRouter } from '../electron/ipc/TypedIpcRouter.mjs'
import { createBackendController } from '../electron/ipc/controllers/backendController.mjs'
import { createHistoryController } from '../electron/ipc/controllers/historyController.mjs'
import { createIdentityController } from '../electron/ipc/controllers/identityController.mjs'
import { createLifecycleController } from '../electron/ipc/controllers/lifecycleController.mjs'
import { createLocalDataController } from '../electron/ipc/controllers/localDataController.mjs'
import { createMessagingController } from '../electron/ipc/controllers/messagingController.mjs'
import { createNetworkSecurityController } from '../electron/ipc/controllers/networkSecurityController.mjs'
import { createTorController } from '../electron/ipc/controllers/torController.mjs'
import { createTransferController } from '../electron/ipc/controllers/transferController.mjs'
import { assertGeneratedRegistry } from '../electron/ipc/generated/mainBindings.mjs'
import { internalNativeCommandDefinitions, nativeBackendCommandDefinitions, nativeCommandDefinitions } from '../electron/ipc/nativeCommands.mjs'
import { protocolSchemaManifest } from '../electron/protocolSerialization.mjs'
import { collaborationWirePayload, createCollaborationSendQueue } from '../ui/src/features/app/collaborationSendQueue.js'
import { DeletionLedger } from '../electron/deletionLedger.mjs'

const deletionRecord = {
  id: '11111111-1111-4111-8111-111111111111',
  kind: 'delete_message',
  targetId: '22222222-2222-4222-8222-222222222222',
  transferId: '',
  createdAt: '2026-01-01T00:00:00.000Z',
  peerFingerprint: 'a'.repeat(64),
  attempts: 0,
  lastSentAt: ''
}
const deletionRequest = collaborationWirePayload({ event: { kind: 'deletion_batch', operations: [deletionRecord] } })
const [wireDeletion] = deletionRequest.event.operations
assert.deepEqual(wireDeletion, { id: deletionRecord.id, kind: deletionRecord.kind, targetId: deletionRecord.targetId, createdAt: deletionRecord.createdAt })
assert.doesNotThrow(() => validateSchema(deletionRequest, ipcEndpointByChannel.get('native:sendCollaborationEvent').request))
const chatEventSchema = rendererEventSchemas.get('chatEvent')
assert.doesNotThrow(() => validateSchema({ ...deletionRequest.event, direction: 'incoming' }, chatEventSchema))
assert.throws(() => validateSchema({ ...deletionRequest.event, direction: 'incoming', operations: [{ ...wireDeletion, targetId: '' }] }, chatEventSchema))
assert.throws(() => validateSchema({ ...deletionRequest.event, direction: 'incoming', operations: [deletionRecord] }, chatEventSchema))
let persistedDeletions = []
const deletionLedger = new DeletionLedger({ loadRecords: async () => persistedDeletions, saveRecords: async records => { persistedDeletions = records } })
const fileDeletion = {
  kind: 'delete_file', peerFingerprint: deletionRecord.peerFingerprint,
  targetId: deletionRecord.targetId, transferId: deletionRecord.targetId
}
assert.doesNotThrow(() => validateSchema(fileDeletion, ipcEndpointByChannel.get('deletions:queue').request))
const queuedFile = await deletionLedger.queue(fileDeletion)
await deletionLedger.markSent(fileDeletion.peerFingerprint, [queuedFile.id])
assert.equal((await deletionLedger.pending(fileDeletion.peerFingerprint)).length, 1)
await deletionLedger.acknowledge(fileDeletion.peerFingerprint, [queuedFile.id])
assert.deepEqual(await deletionLedger.pending(fileDeletion.peerFingerprint), [])

const collaborationQueue = createCollaborationSendQueue(3)
let completeFirst
const firstGate = new Promise(resolve => { completeFirst = resolve })
const sentCollaboration = []
let oldSessionCurrent = true
const firstCollaboration = collaborationQueue(async () => { sentCollaboration.push('first'); await firstGate }, () => true)
const staleCollaboration = collaborationQueue(() => sentCollaboration.push('stale'), () => oldSessionCurrent)
const currentCollaboration = collaborationQueue(() => sentCollaboration.push('current'), () => true)
await assert.rejects(collaborationQueue(() => {}, () => true), /too many pending/)
assert.deepEqual(sentCollaboration, ['first'])
oldSessionCurrent = false
completeFirst()
await assert.rejects(staleCollaboration, /conversation changed/)
await Promise.all([firstCollaboration, currentCollaboration])
assert.deepEqual(sentCollaboration, ['first', 'current'])

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const serviceProxy = new Proxy({}, {
  get: (_target, key) => {
    if (key === 'gatewayRoutesByNativeSession' || key === 'networkQuiescenceRequests' || key === 'bondedTransferSessions' || key === 'bondedReceiveSessions') return new Map()
    if (key === 'secureVaultHandlePattern') return /^gpqvault:v1:[0-9a-f]{64}$/
    if (key === 'fileCapabilities') return { resolveCapabilities: value => value, expose: value => value }
    if (key === 'setApplicationNetworkMode') return async () => ({})
    return () => null
  }
})
const controllers = [
  createLifecycleController(serviceProxy),
  createBackendController(serviceProxy),
  createLocalDataController(serviceProxy),
  createNetworkSecurityController(serviceProxy),
  createIdentityController(serviceProxy),
  createHistoryController(serviceProxy),
  createTransferController(serviceProxy),
  createMessagingController(serviceProxy),
  createTorController(serviceProxy)
]
const ownership = new Map()
for (const item of controllers) {
  assert.match(item.name, /^[a-z][a-z-]+$/)
  for (const [channel, handler] of Object.entries(item.handlers)) {
    assert.equal(typeof handler, 'function')
    assert.equal(ownership.has(channel), false, `duplicate controller ownership for ${channel}`)
    ownership.set(channel, item.name)
  }
}

assert.equal(ownership.size, ipcEndpoints.length)
assert.deepEqual([...ownership.keys()].sort(), ipcEndpoints.map(item => item.channel).sort())
assertGeneratedRegistry(ipcEndpoints, ipcEvents)
assert.equal(ipcEndpointByChannel.has('backend:request'), false)
assert.equal(ipcEndpointByChannel.has('backend:sessionRequest'), false)
assert.equal(nativeCommandDefinitions.every(item => ipcEndpointByChannel.has(item.channel)), true)
assert.equal(new Set(nativeBackendCommandDefinitions.map(item => item.command)).size, nativeBackendCommandDefinitions.length)
assert.equal(endpointResponseSchemas.size, ipcEndpoints.filter(item => !item.channel.startsWith('native:')).length)
const dhtTestResult = {
  ok: true, target: 'a'.repeat(40), latencyMs: 40,
  respondingNodes: 5, writableNodes: 3, detail: 'BEP44 discovery reached 5 nodes.'
}
const dhtTestResponse = endpointResponseSchemas.get('rendezvous:testDht')
assert.doesNotThrow(() => validateSchema(dhtTestResult, dhtTestResponse))
assert.throws(() => validateSchema({ ...dhtTestResult, target: 'a'.repeat(64) }, dhtTestResponse), /target: string format is invalid/)
assert.equal(rendererEventSchemas.size, ipcEvents.length)
assert.equal(new Set(rendererEventSchemas.values()).size, ipcEvents.length)
assert.equal(internalNativeCommandDefinitions.every(item => item.request.kind === 'object' && item.response.kind === 'object'), true)

function visitSchema(definition, seen = new Set()) {
  if (!definition || seen.has(definition)) return
  seen.add(definition)
  assert.notEqual(definition.kind, 'any')
  assert.notEqual(definition.kind, 'json')
  if (definition.kind === 'object') {
    assert.ok(definition.required && definition.optional)
    assert.equal(definition.unknown, false)
    Object.values(definition.required).forEach(value => visitSchema(value, seen))
    Object.values(definition.optional).forEach(value => visitSchema(value, seen))
  } else if (definition.kind === 'array') visitSchema(definition.items, seen)
  else if (definition.kind === 'tuple') definition.items.forEach(value => visitSchema(value, seen))
  else if (definition.kind === 'record') visitSchema(definition.values, seen)
  else if (definition.kind === 'optional' || definition.kind === 'nullable') visitSchema(definition.value, seen)
  else if (definition.kind === 'union') definition.variants.forEach(value => visitSchema(value, seen))
  else if (definition.kind === 'discriminatedUnion') Object.values(definition.variants).forEach(value => visitSchema(value, seen))
}

const methods = new Set()
for (const endpoint of ipcEndpoints) {
  assert.equal(typeof endpoint.channel, 'string')
  assert.equal(methods.has(endpoint.binding.method), false)
  methods.add(endpoint.binding.method)
  assert.equal(endpoint.request.kind, 'object')
  assert.ok(endpoint.response)
  assert.notEqual(endpoint.response, CommonSchemas.dataValue, `generic root response for ${endpoint.channel}`)
  assert.equal(endpoint.authorization, undefined)
  const policy = endpoint.authorizationPolicy
  assert.equal(policy.operation, endpoint.channel)
  assert.equal(typeof policy.requiredLocalAuthentication, 'boolean')
  assert.equal(typeof policy.requiredRecentUserGesture, 'boolean')
  assert.ok(Array.isArray(policy.allowedNetworkModes) && policy.allowedNetworkModes.length > 0)
  assert.ok(policy.allowedNetworkModes.every(mode => ['tor', 'direct', 'paused'].includes(mode)))
  assert.ok(['none', 'session', 'saved-contact', 'approved-group-member'].includes(policy.requiredVerifiedPeer))
  assert.ok(['none', 'conversation', 'group'].includes(policy.requiredScope.kind))
  assert.ok(Array.isArray(policy.requiredFileCapabilityRight))
  assert.ok(Number.isSafeInteger(policy.maximumCallsPerMinute) && policy.maximumCallsPerMinute > 0)
  assert.ok(Number.isSafeInteger(policy.maximumConcurrentOperations) && policy.maximumConcurrentOperations > 0)
  assert.ok(['allow-read-only', 'deny-read-only', 'read-only-only'].includes(policy.recoveryModeRestriction))
  assert.ok(['always', 'unlocked-only', 'locked-only'].includes(policy.compromiseModeAvailability))
  assert.equal(typeof policy.destructiveConfirmationCapability, 'string')
  assert.ok(Number.isSafeInteger(endpoint.requestBytes) && endpoint.requestBytes >= 1024)
  assert.ok(Number.isSafeInteger(endpoint.responseBytes) && endpoint.responseBytes >= 1024)
  assert.ok(['none', 'brokered', 'preload-only'].includes(endpoint.filesystem))
  visitSchema(endpoint.request)
  visitSchema(endpoint.response)
  if (Object.keys(endpoint.request.required).length === 0) validateSchema({}, endpoint.request, `${endpoint.channel}.request`)
}

assert.ok(ipcEvents.length > 40)
assert.equal(ipcEvents.some(item => item.channel === 'backend:event'), false)
assert.equal(new Set(ipcEvents.map(item => item.channel)).size, ipcEvents.length)
assert.ok(new Set(ipcEvents.map(item => item.maximumBytes)).size > 3)
for (const event of ipcEvents) {
  assert.equal(event.channel, `event:${event.name}`)
  assert.ok(Number.isSafeInteger(event.maximumBytes) && event.maximumBytes >= 1024)
  assert.notEqual(event.payload, CommonSchemas.dataValue, `generic root event payload for ${event.name}`)
  visitSchema(event.payload)
}
for (const definition of internalNativeCommandDefinitions) {
  assert.notEqual(definition.request, CommonSchemas.dataValue, `generic internal request for ${definition.command}`)
  assert.notEqual(definition.response, CommonSchemas.dataValue, `generic internal response for ${definition.command}`)
  visitSchema(definition.request)
  visitSchema(definition.response)
}

assert.throws(
  () => validateSchema({}, ipcEndpointByChannel.get('native:sendChat').request),
  /required field is missing/
)
assert.doesNotThrow(
  () => validateSchema({ text: 'hello', expiresSeconds: 0, replyTo: '' }, ipcEndpointByChannel.get('native:sendChat').request, 'native:sendChat.request')
)
assert.doesNotThrow(
  () => validateSchema({
    channel: 'media',
    transport: 'onion-media-v1',
    peer: 'Peer B',
    latencyMs: 42,
    success: true
  }, ipcEndpointByChannel.get('networkPrivacy:reportRoute').request, 'networkPrivacy:reportRoute.request.peer')
)
assert.doesNotThrow(
  () => validateSchema({
    action: 'capture',
    contactId: '',
    groupId: '',
    participantPolicies: [],
    securityPolicy: {},
    transport: 'tor-onion-tcp',
    identityVerified: true,
    protocolVersion: 70300,
    fileSize: 0
  }, ipcEndpointByChannel.get('securityPolicy:evaluate').request, 'securityPolicy:evaluate.request.fresh-onion-session')
)
const transferQueueFixture = {
  id: '123e4567-e89b-42d3-a456-426614174001',
  path: 'gpqfile:v1:0123456789abcdef0123456789abcdef',
  fileName: 'transfer-test.bin',
  size: '4096',
  modifiedAt: '1760000000000',
  sha256: 'a'.repeat(64),
  mime: 'application/octet-stream',
  detectedType: 'Binary data',
  extension: 'bin',
  extensionMismatch: false,
  risk: 'low',
  activeContent: false,
  kind: 'file',
  status: 'queued',
  completed: '0',
  peerFingerprint: 'b'.repeat(64),
  createdAt: '2026-10-03T04:30:00.000Z',
  error: '',
  groupId: '',
  groupName: '',
  fanoutId: '',
  fanoutRecipientCount: 0,
  sending: true
}
assert.doesNotThrow(
  () => validateSchema({ value: [transferQueueFixture] }, ipcEndpointByChannel.get('transfer-queue:save').request, 'transfer-queue:save.request.renderer-queue')
)
assert.doesNotThrow(
  () => validateSchema({ value: [{ ...transferQueueFixture, status: 'offering' }] }, ipcEndpointByChannel.get('transfer-queue:save').request, 'transfer-queue:save.request.offering-state')
)

assert.doesNotThrow(
  () => validateSchema({
    action: 'file-send',
    contactId: '123e4567-e89b-42d3-a456-426614174000',
    participantPolicies: [{}],
    securityPolicy: {},
    transport: 'direct-webrtc',
    identityVerified: true,
    protocolVersion: 70300,
    fileSize: 1024
  }, ipcEndpointByChannel.get('securityPolicy:evaluate').request, 'securityPolicy:evaluate.request.file-send')
)
assert.doesNotThrow(
  () => validateSchema({
    routeBindings: [{ routeVersion: 0, endpoints: { onion: '', nostrRelays: [], nostrPubkey: '', rendezvousSecret: '', nostrTopic: '', magnetDht: '', googleStun: false } }],
    presentedRoutes: { onion: '', nostrRelays: [], nostrPubkey: '', rendezvousSecret: '', nostrTopic: '', magnetDht: '', googleStun: false },
    deviceLabel: 'Primary device',
    revokedDevices: [],
    checkpointIntervalMs: 60000,
    lookupEpoch: 1,
    checkpointExpiresMs: 60000
  }, ipcEndpointByChannel.get('identityTransparency:prepare').request, 'identityTransparency:prepare.request')
)

const transparencyFixtureFingerprint = 'a'.repeat(64)
const transparencyFixtureHash = 'b'.repeat(64)
const transparencyLongSignature = 'A'.repeat(5000)
const transparencyBundleFixture = {
  protocol: 'GPQ-IdentityLog/1',
  historyTail: [{
    identityFingerprint: transparencyFixtureFingerprint,
    sequence: 1,
    recordHash: transparencyFixtureHash,
    signature: transparencyLongSignature,
    devices: [{ authorizationSignature: transparencyLongSignature }]
  }],
  presentedRoutes: { googleStun: false },
  claims: [],
  witnessBundle: null
}
assert.doesNotThrow(
  () => validateSchema({
    endpoints: { googleStun: false }
  }, ipcEndpointByChannel.get('contacts:save').request, 'contacts:save.request')
)
assert.doesNotThrow(
  () => validateSchema({
    bundle: transparencyBundleFixture,
    summaries: {
      protocol: 'GPQ-IdentityLog/1',
      local: { deviceCertificates: [{ authorizationSignature: transparencyLongSignature }] },
      peers: {}
    },
    appended: true,
    checkpointAppended: false,
    checkpoint: null,
    witnessAssessment: null
  }, ipcEndpointByChannel.get('identityTransparency:prepare').response, 'identityTransparency:prepare.response')
)

const transparencyCheckpointFixture = {
  protocol: 'GPQ-TransparencyCheckpoint/1',
  identityFingerprint: transparencyFixtureFingerprint,
  identityPublicKey: 'PUBLIC-KEY',
  sequence: 1,
  previousCheckpointHash: '',
  identityRecordSequence: 1,
  identityRecordHash: transparencyFixtureHash,
  historyRoot: 'c'.repeat(64),
  routeCommitment: 'd'.repeat(64),
  deviceCommitment: 'e'.repeat(64),
  issuedAt: '2026-10-01T00:00:00.000Z',
  expiresAt: '2026-10-08T00:00:00.000Z',
  lookup: { epoch: '2026-10-01', tag: 'f'.repeat(64) },
  signature: transparencyLongSignature,
  checkpointHash: '1'.repeat(64),
  witnesses: []
}
assert.doesNotThrow(
  () => validateSchema({
    bundle: transparencyBundleFixture,
    summaries: { protocol: 'GPQ-IdentityLog/1', local: null, peers: {} },
    appended: true,
    checkpointAppended: true,
    checkpoint: transparencyCheckpointFixture,
    witnessAssessment: { level: 'warning' }
  }, ipcEndpointByChannel.get('identityTransparency:prepare').response, 'identityTransparency:prepare.response.checkpoint')
)
assert.doesNotThrow(
  () => validateSchema({
    peer: { records: transparencyBundleFixture.historyTail },
    changedFingerprints: [transparencyFixtureFingerprint],
    rejected: false,
    summaries: { protocol: 'GPQ-IdentityLog/1', local: null, peers: {} }
  }, ipcEndpointByChannel.get('identityTransparency:ingest').response, 'identityTransparency:ingest.response')
)
assert.doesNotThrow(
  () => validateSchema({
    reporterFingerprint: transparencyFixtureFingerprint,
    expectedFingerprint: transparencyFixtureFingerprint,
    historyTail: transparencyBundleFixture.historyTail,
    presentedRoutes: transparencyBundleFixture.presentedRoutes,
    claims: [],
    witnessBundle: null
  }, ipcEndpointByChannel.get('identityTransparency:ingest').request, 'identityTransparency:ingest.request')
)
assert.doesNotThrow(
  () => validateSchema({
    event: { kind: 'identity_transparency', ...transparencyBundleFixture }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request, 'native:sendCollaborationEvent.request')
)
assert.throws(
  () => validateSchema({
    event: {
      kind: 'identity_transparency',
      ...transparencyBundleFixture,
      historyTail: [{ signature: 'A'.repeat(65537) }]
    }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request),
  /value did not match any union variant/
)
{
  const pendingController = createHistoryController({
    fileCapabilities: { expose: value => { assert.equal(Array.isArray(value), true); return value } },
    deletionLedger: () => ({ pending: async () => [] })
  })
  assert.deepEqual(await pendingController.handlers['deletions:pending']({ fingerprint: 'AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA' }, {}), [])
}
assert.throws(
  () => validateSchema({
    id: 'contact-12345678',
    endpoints: {
      onion: '',
      nostrRelays: [],
      nostrPubkey: '',
      rendezvousSecret: '',
      nostrTopic: '',
      magnetDht: '',
      googleStun: true,
      injected: true
    }
  }, ipcEndpointByChannel.get('contacts:save').request),
  /unknown field injected/
)
assert.throws(
  () => validateSchema({ id: 'gpqfile:v1:0123456789abcdef0123456789abcdef' }, ipcEndpointByChannel.get('contacts:delete').request),
  /expected ContactId/
)
assert.throws(
  () => validateSchema({ paths: Array.from({ length: 1025 }, (_, index) => `gpqfile:v1:${index.toString(16).padStart(32, '0')}`) }, ipcEndpointByChannel.get('privacy:deleteManagedFiles').request),
  /maximum item count is 1024/
)
assert.throws(
  () => validateSchema({ signal: { type: 'unsupported-media-variant' } }, ipcEndpointByChannel.get('native:sendMediaSignal').request),
  /invalid union variant/
)
assert.throws(
  () => validateSchema({ mode: 'paused', injected: true }, ipcEndpointByChannel.get('network:setMode').request),
  /unknown field injected/
)
assert.throws(
  () => validateSchema({ fingerprint: 'not-a-fingerprint' }, ipcEndpointByChannel.get('history:load').request),
  /expected Fingerprint/
)
assert.doesNotThrow(
  () => validateSchema({ fingerprint: 'AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA' }, ipcEndpointByChannel.get('history:load').request)
)

assert.throws(
  () => validateSchema({ password: 'correct horse battery staple' }, ipcEndpointByChannel.get('recovery:export').request),
  /confirmPassword.*required field is missing/
)
assert.throws(
  () => validateSchema({
    localFingerprint: 'a'.repeat(64),
    targetFingerprint: 'b'.repeat(64),
    event: { kind: 'unsupported_mailbox_event' }
  }, ipcEndpointByChannel.get('mailbox:publishDirect').request),
  /invalid union variant/
)
assert.throws(
  () => validateSchema({
    localFingerprint: 'a'.repeat(64),
    targetFingerprint: 'b'.repeat(64),
    event: { kind: 'message', text: 'hello', nestedUnknown: true }
  }, ipcEndpointByChannel.get('mailbox:publishDirect').request),
  /unknown field nestedUnknown/
)
assert.throws(
  () => validateSchema({ deleted: 1, injected: true }, ipcEndpointByChannel.get('contacts:delete').response),
  /unknown field injected/
)
assert.throws(
  () => validateSchema({ packet: new Uint8Array(1024 * 1024 + 1) }, ipcEndpointByChannel.get('mediaRelay:send').request),
  /maximum byte length is 1048576/
)
assert.throws(
  () => validateSchema({ event: { kind: 'not_registered' } }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request),
  /invalid union variant/
)
assert.doesNotThrow(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    size: '4096',
    kind: 'file',
    mime: 'text/plain',
    sha256: 'a'.repeat(64),
    width: 0,
    height: 0,
    detectedType: 'text/plain',
    extension: '.txt',
    extensionMismatch: false,
    risk: 'low',
    resumableBytes: '0',
    pieceBytes: '262144',
    transferFormat: 'GPQSeed/2',
    compression: 'zstd-adaptive',
    nativeSessionId: '123e4567-e89b-42d3-a456-426614174068',
    expectedFingerprint: ''
  }, rendererEventSchemas.get('incomingFile'), 'event:incomingFile')
)
assert.throws(
  () => validateSchema({ transferId: '123e4567-e89b-42d3-a456-426614174067', unexpected: true }, rendererEventSchemas.get('incomingFile'), 'event:incomingFile'),
  /unknown field unexpected/
)
assert.throws(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    size: '4096',
    kind: 'file',
    mime: '',
    sha256: 'a'.repeat(64),
    width: 0,
    height: 0,
    detectedType: '',
    extension: '',
    extensionMismatch: false,
    risk: '',
    resumableBytes: '0',
    pieceBytes: '262144',
    transferFormat: 'GPQSeed/2',
    compression: 'zstd-adaptive'
  }, rendererEventSchemas.get('incomingFile'), 'event:incomingFile'),
  /value is not in the allowed set/
)
assert.throws(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    size: '4096',
    kind: 'file',
    mime: '',
    sha256: 'a'.repeat(64),
    width: 0,
    height: 0,
    detectedType: '',
    extension: '',
    extensionMismatch: false,
    resumableBytes: '0',
    pieceBytes: '262144',
    transferFormat: 'GPQSeed/2',
    compression: 'zstd-adaptive'
  }, rendererEventSchemas.get('incomingFile'), 'event:incomingFile'),
  /required field is missing/
)
assert.doesNotThrow(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    size: '4096',
    kind: 'file',
    mime: '',
    sha256: 'a'.repeat(64),
    width: 0,
    height: 0,
    detectedType: '',
    extension: '',
    extensionMismatch: false,
    risk: 'unknown',
    resumableBytes: '0',
    pieceBytes: '262144',
    transferFormat: 'GPQSeed/2',
    compression: 'zstd-adaptive',
    nativeSessionId: '123e4567-e89b-42d3-a456-426614174068'
  }, rendererEventSchemas.get('incomingFile'), 'event:incomingFile')
)
assert.doesNotThrow(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    path: '',
    sending: true,
    verified: true,
    detail: 'Receiver verification passed',
    kind: 'file',
    mime: '',
    width: 0,
    height: 0,
    nativeSessionId: '123e4567-e89b-42d3-a456-426614174068'
  }, rendererEventSchemas.get('transferFinished'), 'event:transferFinished')
)
assert.doesNotThrow(
  () => validateSchema({
    transferId: '123e4567-e89b-42d3-a456-426614174067',
    fileName: 'sandbox-A-message.txt',
    path: 'gpqfile:v1:' + 'b'.repeat(32),
    sending: false,
    verified: true,
    detail: 'Every GPQSeed/2 piece and the final SHA-256 digest verified',
    kind: 'file',
    mime: '',
    width: 0,
    height: 0,
    nativeSessionId: '123e4567-e89b-42d3-a456-426614174068'
  }, rendererEventSchemas.get('transferFinished'), 'event:transferFinished')
)
assert.doesNotThrow(
  () => validateSchema({
    event: {
      kind: 'contact_consent',
      action: 'request',
      contactId: 'contact-12345678',
      endpoints: {
        onion: '',
        nostrRelays: [],
        nostrPubkey: '',
        rendezvousSecret: '',
        nostrTopic: '',
        magnetDht: '',
        googleStun: true
      }
    }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request)
)
assert.doesNotThrow(
  () => validateSchema({
    event: {
      kind: 'group_intro',
      groupId: '123e4567-e89b-12d3-a456-426614174000',
      mailboxSecret: `gpqvault:v1:${'a'.repeat(64)}`,
      mailboxRoutingSecret: `gpqvault:v1:${'b'.repeat(64)}`,
      members: [{ fingerprint: '', approved: false }]
    }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request)
)
assert.throws(
  () => validateSchema({
    event: {
      kind: 'group_intro',
      groupId: '123e4567-e89b-12d3-a456-426614174000',
      mailboxSecret: 'A'.repeat(43),
      mailboxRoutingSecret: 'B'.repeat(43)
    }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request),
  /mailboxSecret/
)

assert.doesNotThrow(
  () => validateSchema({
    event: {
      kind: 'security_policy_hello',
      protocolVersion: 1,
      securityPolicy: {
        version: 1,
        transportPolicy: 'direct-allowed',
        filesAllowed: true,
        maximumFileBytes: '0',
        callsAllowed: true,
        capturePolicy: 'none',
        autoDeleteAfterSession: false,
        requireVerifiedIdentity: false,
        minimumProtocolVersion: 1
      }
    }
  }, ipcEndpointByChannel.get('native:sendCollaborationEvent').request)
)


const nativeStateFixture = {
  settings: {
    displayName: 'Tester',
    receiveDirectory: 'gpqdir:v1:0123456789abcdef0123456789abcdef',
    receiveDirectoryLabel: 'Downloads',
    shareDisplayName: false,
    uploadLimitKbps: '0',
    downloadLimitKbps: '0',
    concurrentTransfers: 2,
    keyRotationHours: 1,
    torOnly: true,
    torSocksHost: '127.1.0.1',
    torSocksPort: 9050,
    trafficCamouflage: 'high-privacy',
    highPrivacyRecordBytes: 262144,
    highPrivacyIntervalMs: 100,
    highPrivacyMaxDeliveryDelayMs: 350,
    highPrivacyFilePaddingRecords: 8,
    highPrivacyStartPaddingRecords: 12,
    highPrivacyStopPaddingRecords: 12,
    serviceProfiles: []
  },
  secureVault: {
    version: 2,
    initialized: true,
    processHardened: true,
    allMemoryLocked: true,
    entries: 2,
    persistentEntries: 2,
    antiRollbackValues: 1,
    purposes: { 'kem-private': 1, 'offline-delivery': 1 }
  },
  status: 'Not connected',
  secure: false,
  safetyCode: '',
  sessionBinding: '',
  peerName: '',
  identity: {
    available: true,
    algorithm: 'ML-DSA-65',
    fingerprint: 'a'.repeat(64),
    publicKey: 'QUJDRA',
    peerFingerprint: '',
    peerSignatureValid: false,
    peerTrusted: false
  },
  trustedPeers: [{ fingerprint: 'b'.repeat(64), label: 'Peer', firstSeen: '1', lastSeen: '2' }],
  keyRotation: { hours: 1, nextRotationAt: '0', proposalActive: false, awaitingConfirmation: false },
  diagnostics: {
    secure: false,
    role: 'none',
    transport: 'direct-webrtc',
    dataChannelOpen: false,
    bufferedAmount: '0',
    remoteDescriptionApplied: false,
    rttMs: '0',
    callActive: false,
    onionMedia: 'unavailable',
    onionMultiplex: false,
    onionMediaStreams: 0,
    peerIdentityValid: false,
    peerTrusted: false,
    metadataPrivacy: {
      enabled: false,
      profile: 'maximum',
      recordBytes: 262144,
      intervalMs: 100,
      constantRateMbpsPerDirection: 0,
      maximumDeliveryDelayMs: 350,
      queuedRecords: 0,
      queuedBytes: '0',
      typingAndReceiptsBatched: false,
      fileCompletionPadding: false,
      voiceSilencePadding: false
    },
    keyRotation: { hours: 1, nextRotationAt: '0', proposalActive: false, awaitingConfirmation: false },
    crypto: { applicationCipher: 'Not established' }
  },
  localVerified: false,
  peerVerified: false,
  readyToContinue: false
}
assert.doesNotThrow(() => validateSchema(nativeStateFixture, ipcEndpointByChannel.get('native:getState').response))
assert.doesNotThrow(() => validateSchema({
  suite: 'GPQ-Media/2 ML-KEM-768+X25519/HKDF-SHA-256/AES-256-GCM',
  epoch: '4',
  sendAudioKey: 'QUJDRA',
  receiveAudioKey: 'QUJDRA',
  sendVideoKey: 'QUJDRA',
  receiveVideoKey: 'QUJDRA',
  sendAudioNoncePrefix: 'QUJDRA',
  receiveAudioNoncePrefix: 'QUJDRA',
  sendVideoNoncePrefix: 'QUJDRA',
  receiveVideoNoncePrefix: 'QUJDRA'
}, ipcEndpointByChannel.get('native:getMediaKeys').response))
assert.doesNotThrow(() => validateSchema({
  inviteCode: 'GPQO2:AA',
  transport: 'tor-onion-tcp',
  multiplexGateway: true,
  localListenPort: 19374,
  onionSessionId: 'ABCDEFGHJKLMNPQRST23',
  gateway: { listening: true, host: '127.1.0.1', port: 19354, routes: 1, connections: 0, maximumRoutes: 24 }
}, ipcEndpointByChannel.get('native:createOnionOffer').response, 'native:createOnionOffer.response'))

assert.doesNotThrow(() => validateSchema({
  kind: 'message',
  id: 'message-12345678',
  text: 'hello',
  sentAt: '1',
  expiresAt: '0',
  direction: 'outgoing'
}, ipcEndpointByChannel.get('native:sendChat').response))

const binary = Buffer.from([0, 1, 2, 254, 255])
const decoded = codec.decodePayload(codec.encodePayload({ binary, count: 9n }))
assert.deepEqual(decoded.binary, binary)
assert.equal(decoded.count, 9n)

const temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'gpq-ipc-'))
const temporaryFile = path.join(temporaryDirectory, 'sample.bin')
fs.writeFileSync(temporaryFile, binary)
const broker = new FileCapabilityBroker({ lifetimeMs: 60_000 })
const rendererId = 7
const inspectContext = {
  event: { sender: { id: rendererId } },
  channel: 'file:inspect',
  definition: ipcEndpointByChannel.get('file:inspect')
}
const handle = broker.register(temporaryFile, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['read', 'delete', 'open', 'reveal'] })
const secondHandle = broker.register(temporaryFile, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['read'] })
assert.match(handle, /^gpqfile:v1:[0-9a-f]{32}$/)
assert.notEqual(handle, secondHandle)
assert.equal(broker.resolve(handle, broker.context(inspectContext, { kind: 'file', right: 'read', field: 'path' })), temporaryFile)
assert.throws(() => broker.resolve(temporaryFile), /valid filesystem capability/)
const exposed = broker.expose({ path: temporaryFile, nested: { sourcePath: temporaryFile } }, { rendererId, issuerEndpoint: 'native:getState' })
assert.match(exposed.path, /^gpqfile:v1:/)
assert.match(exposed.nested.sourcePath, /^gpqfile:v1:/)
assert.notEqual(exposed.path, exposed.nested.sourcePath)
assert.equal(JSON.stringify(exposed).includes(temporaryDirectory), false)
assert.throws(() => broker.register('relative.bin'), /absolute path/)
assert.throws(() => broker.register(path.join(temporaryDirectory, 'missing.bin')), /does not exist/)
const networkController = createNetworkSecurityController({
  fileCapabilities: broker,
  setApplicationNetworkMode: async mode => ({
    networkMode: mode,
    torOnly: mode === 'tor',
    directNetworkConsent: mode === 'direct',
    torControlCookiePath: temporaryFile,
    torBinaryPath: temporaryFile
  })
})
const networkContext = {
  event: { sender: { id: rendererId } },
  channel: 'network:setMode',
  definition: ipcEndpointByChannel.get('network:setMode')
}
const routedPreferences = await networkController.handlers['network:setMode']({ mode: 'tor' }, networkContext)
assert.match(routedPreferences.torControlCookiePath, /^gpqfile:v1:[0-9a-f]{32}$/)
assert.match(routedPreferences.torBinaryPath, /^gpqfile:v1:[0-9a-f]{32}$/)
assert.notEqual(routedPreferences.torControlCookiePath, routedPreferences.torBinaryPath)
assert.equal(JSON.stringify(routedPreferences).includes(temporaryDirectory), false)
assert.doesNotThrow(() => validateSchema(routedPreferences, ipcEndpointByChannel.get('network:setMode').response, 'network:setMode.response'))
const preferenceSaveRecords = []
const localDataController = createLocalDataController({
  fileCapabilities: {
    resolveCapabilities: value => value,
    context: () => ({}),
    expose: value => value
  },
  loadUiPreferences: async () => ({
    networkMode: 'direct',
    torOnly: false,
    directNetworkConsent: true,
    torSocksHost: '127.0.0.1',
    torSocksPort: 19050,
    theme: 'system',
    screenCaptureProtection: true,
    networkPrivacyContinuousTest: false,
    networkPrivacyTestIntervalSeconds: 300
  }),
  sanitizeUiPreferences: value => ({ ...value }),
  networkMode: value => ['tor', 'paused', 'direct'].includes(value?.networkMode) ? value.networkMode : value?.torOnly ? 'tor' : value?.directNetworkConsent ? 'direct' : 'paused',
  saveUiPreferences: async value => { preferenceSaveRecords.push({ ...value }); return { ...value } },
  setContentProtectionEnabled: () => {},
  applyContentProtection: () => {},
  mainWindow: () => null,
  configureChromiumNetworkPolicy: async () => { throw new Error('Unchanged network policy must not be reconfigured') },
  networkPrivacyMonitor: () => null
})
const stalePreferenceSave = await localDataController.handlers['ui-preferences:save']({
  networkMode: 'tor',
  torOnly: true,
  directNetworkConsent: false,
  torSocksHost: '127.0.0.1',
  torSocksPort: 19050,
  theme: 'dark',
  screenCaptureProtection: true,
  networkPrivacyContinuousTest: false,
  networkPrivacyTestIntervalSeconds: 300
}, { channel: 'ui-preferences:save', event: { sender: { id: rendererId } } })
assert.equal(stalePreferenceSave.networkMode, 'direct')
assert.equal(stalePreferenceSave.torOnly, false)
assert.equal(stalePreferenceSave.directNetworkConsent, true)
assert.equal(stalePreferenceSave.theme, 'dark')
assert.equal(preferenceSaveRecords.length, 1)
assert.equal(preferenceSaveRecords[0].networkMode, 'direct')
const torController = createTorController({
  fileCapabilities: broker,
  loadUiPreferences: async () => ({
    torControlHost: '127.0.0.1',
    torControlPort: 9051,
    torControlCookiePath: temporaryFile
  }),
  managedOnionStatus: async value => {
    assert.equal(value.cookiePath, temporaryFile)
    return { configured: false, active: false }
  }
})
const onionContext = {
  event: { sender: { id: rendererId } },
  channel: 'tor:onionStatus',
  definition: ipcEndpointByChannel.get('tor:onionStatus')
}
const onionStatus = await torController.handlers['tor:onionStatus']({ cookiePath: routedPreferences.torControlCookiePath }, onionContext)
assert.deepEqual(onionStatus, { configured: false, active: false })
assert.doesNotThrow(() => validateSchema(onionStatus, ipcEndpointByChannel.get('tor:onionStatus').response, 'tor:onionStatus.response'))
assert.doesNotThrow(() => validateSchema({}, ipcEndpointByChannel.get('tor:onionStatus').request, 'tor:onionStatus.request'))
const storedOnionStatus = await torController.handlers['tor:onionStatus']({}, onionContext)
assert.deepEqual(storedOnionStatus, { configured: false, active: false })
broker.clear()
assert.throws(() => broker.resolve(handle), /unavailable or expired/)
fs.rmSync(temporaryDirectory, { recursive: true, force: true })

let transportHandler = null
const authorizationChecks = []
const router = new TypedIpcRouter({
  ipcMain: {
    handle: (channel, handler) => {
      assert.equal(channel, 'gpq:invoke:v1')
      transportHandler = handler
    }
  },
  authorize: value => {
    authorizationChecks.push(value)
    return true
  }
})
for (const item of controllers) router.registerController(item.name, item.handlers)
router.install()
const event = { sender: { id: 7 } }
await assert.rejects(
  () => transportHandler(event, 'unknown:channel', codec.encodePayload({})),
  /not registered/
)
await assert.rejects(
  () => transportHandler(event, 'network:setMode', 'x'.repeat(ipcEndpointByChannel.get('network:setMode').requestBytes + 1)),
  /channel limit/
)
await assert.rejects(
  () => transportHandler(event, 'network:setMode', codec.encodePayload({ mode: 'paused', injected: true })),
  /unknown field injected/
)
await assert.rejects(
  () => transportHandler(event, 'native:sendFile', codec.encodePayload({ path: temporaryFile, kind: 'file' })),
  /expected FileHandle/
)
const routeResult = codec.decodePayload(await transportHandler(event, 'network:setMode', codec.encodePayload({ mode: 'paused' })))
assert.deepEqual(routeResult, {})
assert.equal(authorizationChecks.at(-1).policy.operation, 'network:setMode')
assert.equal(authorizationChecks.at(-1).policy.requiredLocalAuthentication, true)
assert.deepEqual(authorizationChecks.at(-1).policy.allowedNetworkModes, ['tor', 'direct', 'paused'])

const preloadSource = fs.readFileSync(path.join(root, 'electron', 'preload.cjs'), 'utf8')
assert.match(preloadSource, /createPreloadBindings/)
assert.doesNotMatch(preloadSource, /require\(['"]\.\.?\//, 'production sandbox preload must not require local modules')
const directPreloadChannels = [...preloadSource.matchAll(/ipcRenderer\.(?:invoke|send)\(['"]([^'"]+)['"]/g)].map(match => match[1])
const permittedPreloadTransportChannels = new Set(['gpq:invoke:v1', 'gpq:presence:register:v1', 'gpq:presence:gesture:v1', 'gpq:presence:mint:v1'])
for (const channel of directPreloadChannels) assert.ok(permittedPreloadTransportChannels.has(channel), `preload bypasses typed transport via ${channel}`)
const generatedPreload = fs.readFileSync(path.join(root, 'electron', 'ipc', 'generated', 'preloadBindings.cjs'), 'utf8')
assert.match(generatedPreload, /gpq:invoke:v1/)
assert.match(generatedPreload, /gpq:event:v1/)
assert.doesNotMatch(generatedPreload, /backend:event/)
assert.doesNotMatch(generatedPreload, /requestNativeSession|request: \(/)

const generatedTypes = fs.readFileSync(path.join(root, 'ui', 'src', 'ipc', 'ipcTypes.d.ts'), 'utf8')
for (const brand of brandNames) assert.match(generatedTypes, new RegExp(`export type ${brand} = Brand`))
assert.match(generatedTypes, /export type ProtocolMessage =/)
assert.match(generatedTypes, /schema: "governance_proposal"/)
assert.match(generatedTypes, /export type GpqEvent =/)
assert.doesNotMatch(generatedTypes, /interface GpqEvent \{ event: string/)
assert.equal(Object.keys(protocolSchemaManifest()).length, 33)

const generatedCpp = fs.readFileSync(path.join(root, 'backend', 'src', 'generated', 'IpcContracts.hpp'), 'utf8')
assert.match(generatedCpp, /enum class NativeCommand/)
assert.match(generatedCpp, /struct NativeSendChatRequest/)
assert.match(generatedCpp, /struct NativeSecureVaultGenerateRequest/)
assert.match(generatedCpp, /struct ContactsSaveRequest/)
assert.match(generatedCpp, /using ProtocolMessage = std::variant</)
assert.match(generatedCpp, /parseNativeCommand/)
assert.match(generatedCpp, /dispatchNativeCommand/)
assert.match(generatedCpp, /std::integral_constant<NativeCommand/)

const backendBridgeSource = fs.readFileSync(path.join(root, 'backend', 'src', 'BackendBridge.cpp'), 'utf8')
assert.match(backendBridgeSource, /dispatchNativeCommand\(\*parsedCommand/)
for (const definition of nativeBackendCommandDefinitions) assert.match(backendBridgeSource, new RegExp(`\"${definition.command}\"`), `native handler is missing ${definition.command}`)

const mainSource = [path.join(root, 'electron', 'main.mjs'), path.join(root, 'electron', 'MainProcessRuntime.mjs'), path.join(root, 'electron', 'app', 'IpcCompositionRoot.mjs')].map(file => fs.readFileSync(file, 'utf8')).join('\n')
assert.doesNotMatch(mainSource, /ipcMain\.(?:handle|on)\(/)
assert.doesNotMatch(mainSource, /allowedBackendCommands/)
assert.match(mainSource, /ipcEventByName/)
assert.match(mainSource, /installTypedIpc\(\)/)
assert.match(mainSource, /FileCapabilityBroker/)

const rendererFiles = []
function collectRenderer(directory) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const target = path.join(directory, entry.name)
    if (entry.isDirectory()) collectRenderer(target)
    else if (/\.(?:js|jsx)$/.test(entry.name)) rendererFiles.push(target)
  }
}
collectRenderer(path.join(root, 'ui', 'src'))
const appSource = rendererFiles.map(file => fs.readFileSync(file, 'utf8')).join('\n')
assert.doesNotMatch(appSource, /window\.gpq\.(?:request|requestNativeSession)\b/)
assert.match(appSource, /invokeNativeCommand/)
const usedMethods = [...appSource.matchAll(/window\.gpq\.([A-Za-z0-9_]+)/g)].map(match => match[1])
const customMethods = new Set(['onEvent', 'onNetworkPrivacyUpdate', 'onMediaRelayPacket', 'onMediaRelayStatus', 'getPathForFile'])
for (const method of usedMethods) assert.ok(methods.has(method) || customMethods.has(method), `renderer method ${method} is missing from the IPC registry`)

process.stdout.write(`Typed IPC invariants passed for ${ipcEndpoints.length} endpoints, ${ipcEvents.length} events, ${nativeBackendCommandDefinitions.length} native commands, and ${controllers.length} exhaustive controllers.\n`)
