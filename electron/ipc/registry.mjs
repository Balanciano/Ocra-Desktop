import { brands, object, optionalObject, schema } from './schemas.mjs'
import {
  BootstrapAbuseStatsSchema,
  ChatEventSchema,
  CommonSchemas,
  ContactInputSchema,
  ConversationPolicySchema,
  GovernanceCommitSchema,
  GovernanceProposalSchema,
  GovernanceVoteSchema,
  GroupInputSchema,
  MailboxIdentitySchema,
  MailboxPublishResultSchema,
  MailboxSyncResultSchema,
  MediaPacketSchema,
  MediaRelayStatusSchema,
  NativeSessionSummarySchema,
  OfflineAcknowledgementSchema,
  OfflineBundleSchema,
  OnionStatusSchema,
  PreferencesSchema,
  RecoveryMetadataSchema,
  RecoveryResultSchema,
  TorRuntimeStatusSchema,
  TransferProgressSchema,
  TransferQueueItemSchema,
  ContactEndpointsInputSchema,
  TransparencyDataValueSchema
} from './contracts.mjs'
import { nativeCommandDefinitions } from './nativeCommands.mjs'
import { authorizationPolicyFor } from './operationAuthorization.mjs'
import { responseSchemaForChannel } from './responseContracts.mjs'
import { eventSchemaForName } from './eventContracts.mjs'
import {
  BondedTransferAcceptRequestSchema,
  BondedTransferBeginRequestSchema,
  BondedTransferCreateRequestSchema,
  BondedTransferFinalizeRequestSchema,
  BondedTransferNextRequestSchema,
  BondedTransferPieceResultRequestSchema,
  BootstrapCreateInviteRequestSchema,
  BootstrapPublishAdmissionRequestSchema,
  BootstrapPublishJoinRequestSchema,
  BootstrapSyncAdmissionsRequestSchema,
  BootstrapSyncRequestsRequestSchema,
  ConversationPolicyEvaluateRequestSchema,
  ConversationPolicyNormalizeRequestSchema,
  GovernanceApplyRequestSchema,
  GovernanceCreateProposalRequestSchema,
  GovernanceCreateVoteRequestSchema,
  GovernanceFinalizeRequestSchema,
  GovernanceVerifyRequestSchema,
  GroupRouteAcknowledgementRequestSchema,
  MailboxCreateGroupIdentityRequestSchema,
  MailboxPublishDirectRequestSchema,
  MailboxPublishGroupRequestSchema,
  MailboxSyncDirectRequestSchema,
  MailboxSyncGroupRequestSchema,
  MediaRelayConnectRequestSchema,
  MediaRelayLayerRequestSchema,
  MediaRelaySendRequestSchema,
  MulticastTopologyRequestSchema,
  PreferencesSaveRequestSchema,
  PublishDirectFrameRequestSchema,
  PublishGroupFrameRequestSchema,
  RecoveryExportRequestSchema,
  RecoveryOpenRequestSchema,
  RecoverySaveCodesRequestSchema,
  SyncDirectFramesRequestSchema,
  SyncGroupFramesRequestSchema,
  TorControlRequestSchema,
  TorOnionRequestSchema,
  TransferQueueSaveRequestSchema
} from './requestContracts.mjs'

const KiB = 1024
const MiB = 1024 * KiB
const text = schema.string({ maximum: 4096 })
const shortText = schema.string({ maximum: 512 })
const longText = schema.string({ maximum: 1024 * 1024 })
const boolean = schema.boolean
const number = schema.number({})
const integer = schema.integer({})
const json = CommonSchemas.dataValue
const empty = schema.object({})
const maybeFingerprint = schema.brand('Fingerprint', { pattern: /^(?:|[0-9a-fA-F]{64}|[0-9A-F]{2}(?::[0-9A-F]{2}){31})$/ })
const maybeGroupId = schema.brand('GroupId', { pattern: /^(?:|[0-9a-fA-F-]{36})$/ })
const maybeCapabilityId = schema.brand('CapabilityId', { pattern: /^(?:|[0-9a-fA-F-]{36}|[A-Za-z0-9_-]{22})$/ })
const maybeFileHandle = schema.brand('FileHandle', { pattern: /^(?:|gpqfile:v1:[0-9a-f]{32})$/ })
const maybeDirectoryHandle = schema.brand('DirectoryHandle', { pattern: /^(?:|gpqdir:v1:[0-9a-f]{32})$/ })

function strict(fields = {}) {
  return optionalObject(fields)
}

function required(requiredFields = {}, optionalFields = {}) {
  return object(requiredFields, optionalFields)
}

function jsonRecord(names, overrides = {}) {
  return strict(Object.fromEntries(names.map(name => [name, overrides[name] || json])))
}

const transparencyClaimSchema = object({
  identityFingerprint: brands.Fingerprint,
  sequence: schema.integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  recordHash: schema.string({ maximum: 64, pattern: /^(?:|[0-9a-fA-F]{64})$/ })
})
const transparencyIngestRequestSchema = object({
  reporterFingerprint: brands.Fingerprint,
  historyTail: schema.array(TransparencyDataValueSchema, { maximum: 32 })
}, {
  expectedFingerprint: brands.Fingerprint,
  protocol: schema.string({ maximum: 128 }),
  presentedRoutes: ContactEndpointsInputSchema,
  claims: schema.array(transparencyClaimSchema, { maximum: 64 }),
  witnessBundle: schema.nullable(TransparencyDataValueSchema),
  witnessesReachable: schema.boolean
})

function fileRule(field, right, kind, maximumUses = 1) {
  return Object.freeze({ field, right, kind, maximumUses })
}

const fileAccessPolicies = Object.freeze({
  'recovery:verify': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file')]) }),
  'recovery:import': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file')]) }),
  'dialog:selectFolder': Object.freeze({ request: Object.freeze([fileRule('initialPath', 'read', 'directory', 8)]) }),
  'file:inspect': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file', 32)]) }),
  'file:createChild': Object.freeze({ request: Object.freeze([fileRule('directory', 'write', 'directory', 64)]) }),
  'file:exportCopy': Object.freeze({ request: Object.freeze([fileRule('source', 'export', 'file'), fileRule('destination', 'write', 'directory', 64), fileRule('destinationFile', 'write', 'file')]) }),
  'transfer-queue:save': Object.freeze({ request: Object.freeze([fileRule('**', 'read', 'file', 256), fileRule('**', 'read', 'directory', 256)]) }),
  'defender:scan': Object.freeze({ request: Object.freeze([fileRule('path', 'scan', 'file')]) }),
  'image:sanitize': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file')]) }),
  'image:loadSafe': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file', 8)]) }),
  'voice:loadClip': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file', 8)]) }),
  'ui-preferences:save': Object.freeze({ request: Object.freeze([fileRule('**', 'read', 'file', 64), fileRule('**', 'read', 'directory', 64)]) }),
  'history:replace': Object.freeze({ request: Object.freeze([fileRule('**', 'read', 'file', 256), fileRule('**', 'read', 'directory', 256)]) }),
  'deletions:queue': Object.freeze({ request: Object.freeze([fileRule('**', 'delete', 'file')]) }),
  'bondedTransfer:create': Object.freeze({ request: Object.freeze([fileRule('sourceHandle', 'read', 'file')]) }),
  'bondedTransfer:beginReceive': Object.freeze({ request: Object.freeze([fileRule('outputHandle', 'write', 'file'), fileRule('manifest.sourcePath', 'read', 'file')]) }),
  'mailbox:publishDirect': Object.freeze({ request: Object.freeze([fileRule('event.filePath', 'read', 'file')]) }),
  'mailbox:publishGroup': Object.freeze({ request: Object.freeze([fileRule('event.filePath', 'read', 'file')]) }),
  'dataTransport:publishDirectFrame': Object.freeze({ request: Object.freeze([fileRule('**', 'read', 'file', 64)]) }),
  'dataTransport:publishGroupFrame': Object.freeze({ request: Object.freeze([fileRule('**', 'read', 'file', 64)]) }),
  'privacy:deleteManagedFiles': Object.freeze({ request: Object.freeze([fileRule('paths[]', 'delete', 'file')]) }),
  'tor:controlTest': Object.freeze({ request: Object.freeze([fileRule('cookiePath', 'read', 'file', 8)]) }),
  'tor:onionStatus': Object.freeze({ request: Object.freeze([fileRule('cookiePath', 'read', 'file', 8)]) }),
  'tor:createOnion': Object.freeze({ request: Object.freeze([fileRule('cookiePath', 'read', 'file', 8)]) }),
  'tor:stopOnion': Object.freeze({ request: Object.freeze([fileRule('cookiePath', 'read', 'file', 8)]) }),
  'tor:destroyOnion': Object.freeze({ request: Object.freeze([fileRule('cookiePath', 'read', 'file', 8)]) }),
  'shell:openPath': Object.freeze({ request: Object.freeze([fileRule('target', 'open', 'file')]) }),
  'shell:showItem': Object.freeze({ request: Object.freeze([fileRule('target', 'reveal', 'file')]) }),
  'native:saveSettings': Object.freeze({ request: Object.freeze([fileRule('receiveDirectory', 'read', 'directory', 64)]) }),
  'native:sendFile': Object.freeze({ request: Object.freeze([fileRule('path', 'read', 'file')]) }),
  'native:acceptIncoming': Object.freeze({ request: Object.freeze([fileRule('path', 'write', 'file'), fileRule('outputHandle', 'write', 'file')]) })
})

function fileAccessForChannel(channel) {
  return fileAccessPolicies[channel] || Object.freeze({ request: Object.freeze([]) })
}

function binding(method, style = 'empty', args = []) {
  return Object.freeze({ method, style, args: Object.freeze([...args]) })
}

function controllerForChannel(channel) {
  if (channel.startsWith('native:') || channel.startsWith('backend:')) return 'backend'
  if (['system:', 'file:registerDropped', 'privacy:setContentProtection', 'privacy:getContentProtectionStatus', 'privacy:clear', 'clipboard:', 'shell:', 'window:'].some(prefix => channel.startsWith(prefix))) return 'lifecycle'
  if (['diagnostics:', 'recovery:', 'dialog:', 'file:', 'transfer-queue:', 'defender:', 'image:', 'voice:', 'media:get', 'ui-preferences:'].some(prefix => channel.startsWith(prefix))) return 'local-data'
  if (['network:', 'networkPrivacy:', 'compromise:', 'securityPolicy:'].some(prefix => channel.startsWith(prefix))) return 'network-security'
  if (['contacts:', 'identityTransparency:', 'groups:load', 'groups:save', 'groups:delete', 'groups:routeAcknowledge'].some(prefix => channel.startsWith(prefix))) return 'identity'
  if (['history:', 'deletions:'].some(prefix => channel.startsWith(prefix))) return 'history-and-deletion'
  if (['rendezvous:', 'offlineDelivery:', 'bondedTransfer:'].some(prefix => channel.startsWith(prefix))) return 'rendezvous-and-transfer'
  if (['mailbox:', 'dataTransport:', 'groups:', 'mediaRelay:', 'privacy:deleteManagedFiles'].some(prefix => channel.startsWith(prefix))) return 'messaging-and-groups'
  if (channel.startsWith('tor:')) return 'tor-runtime'
  throw new Error(`No controller owner for ${channel}`)
}

function responseSchemaFor(channel) {
  return responseSchemaForChannel(channel)
}

function endpoint(channel, method, request, options = {}) {
  const response = options.response || responseSchemaFor(channel)
  if (!response) throw new Error(`Missing response schema for ${channel}`)
  const fileAccess = options.fileAccess || fileAccessForChannel(channel)
  const authorizationPolicy = authorizationPolicyFor(channel, fileAccess, options.authorizationPolicy || {})
  return Object.freeze({
    channel,
    controller: options.controller || controllerForChannel(channel),
    binding: binding(method, options.style, options.args),
    request,
    response,
    authorizationPolicy,
    requestBytes: options.requestBytes || MiB,
    responseBytes: options.responseBytes || 8 * MiB,
    filesystem: options.filesystem || 'none',
    fileAccess,
    expose: options.expose !== false
  })
}

const contactRecord = ContactInputSchema
const groupRecord = GroupInputSchema

const preferenceFields = [
  'audioinput', 'videoinput', 'audiooutput', 'outputVolume', 'microphoneVolume', 'pushToTalk',
  'pushToTalkKey', 'voiceActivation', 'voiceActivationThreshold', 'voiceActivationHangoverMs',
  'callQuality', 'groupMediaTransport', 'mediaRelayUrls', 'screenQuality', 'screenFrameRate',
  'screenCursor', 'shareSystemAudio', 'preferHardwareMedia', 'videoCodec', 'screenContentMode',
  'onboardingComplete', 'username', 'screenCaptureProtection', 'onionAddress', 'nostrRelays',
  'magnetDht', 'trafficCamouflage', 'highPrivacyRecordBytes', 'highPrivacyIntervalMs', 'highPrivacyGroupCalls', 'highPrivacyGroupEpochMs', 'highPrivacyGroupStopPaddingEpochs', 'highPrivacyGroupRelayMode', 'highPrivacyGroupBatchSlots', 'highPrivacyGroupIdentifierEpochs',
  'highPrivacyMaxDeliveryDelayMs', 'highPrivacyFilePaddingRecords', 'highPrivacyStartPaddingRecords',
  'highPrivacyStopPaddingRecords', 'networkPrivacyContinuousTest', 'networkPrivacyTestIntervalSeconds',
  'networkMode', 'torOnly', 'directNetworkConsent', 'torSocksHost', 'torSocksPort',
  'torControlHost', 'torControlPort', 'torControlCookiePath', 'torBinaryPath', 'torRuntimeManaged',
  'torRuntimeAutoStart', 'onionVirtualPort', 'onionLocalPort', 'onionAutoStart', 'uploadLimitKbps',
  'downloadLimitKbps', 'concurrentTransfers', 'defenderMode', 'theme', 'density', 'fontScale',
  'reducedMotion', 'highContrast', 'colorBlindMode', 'underlineLinks', 'readReceipts',
  'typingIndicators', 'emojiSkinTone', 'recentEmoji', 'serviceProfiles', 'receiveDirectory',
  'receiveDirectoryLabel'
]

const conversationPolicyFields = [
  'routePolicy', 'filesAllowed', 'maximumFileBytes', 'callsAllowed', 'capturePolicy',
  'deleteAfterSession', 'requireVerifiedIdentity', 'minimumProtocolVersion'
]

const mailboxFields = [
  'groupId', 'groupSecret', 'groupRoutingSecret', 'localFingerprint', 'senderFingerprint',
  'receiverFingerprint', 'recipientFingerprint', 'recipientPubkey', 'recipientPrivateKey',
  'recipientKemPrivateKey', 'relays', 'transports', 'event', 'events', 'since', 'limit',
  'cursor', 'topic', 'magnet', 'nostrPubkey', 'rendezvousSecret', 'nostrTopic', 'magnetDht',
  'expiresSeconds', 'securityPolicy', 'participantPolicies', 'protocolVersion', 'fileHandle',
  'filePath', 'privateKey', 'publicKey', 'capability', 'scope', 'metadata'
]

const bootstrapFields = [
  'group', 'groupId', 'localFingerprint', 'relays', 'expiresSeconds', 'abusePolicy', 'inviteCode',
  'requestId', 'since', 'contact', 'nickname', 'username', 'route', 'proposal', 'vote', 'commit',
  'member', 'proofOfWorkNonce', 'replyKemPublicKey', 'replyPubkey'
]

const rendezvousFields = [
  'targetFingerprint', 'fingerprint', 'relays', 'relay', 'url', 'magnet', 'topic', 'nostrTopic',
  'nostrPubkey', 'rendezvousSecret', 'payload', 'record', 'expiresSeconds', 'since', 'limit',
  'compression', 'networkMode', 'transports', 'capability', 'privateKey', 'publicKey',
  'inviteCode', 'authorFingerprint', 'expectedFingerprint', 'localFingerprint'
]
const rendezvousRequestSchema = jsonRecord(rendezvousFields, {
  inviteCode: schema.string({ maximum: 65536 }),
  authorFingerprint: maybeFingerprint,
  expectedFingerprint: maybeFingerprint,
  localFingerprint: maybeFingerprint,
})

const transferFields = [
  'transferId', 'sourcePath', 'sourceHandle', 'outputPath', 'outputHandle', 'encryptionKey',
  'routes', 'maximumInflight', 'pieceBytes', 'index', 'routeId', 'ok', 'metrics', 'error',
  'manifest', 'packet', 'name', 'mime', 'size', 'sha256', 'metadata', 'expiresAt', 'scope'
]

const offlineFields = [
  'bundle', 'bundleId', 'encryptionKey', 'recipientFingerprint', 'senderFingerprint',
  'recipientAllowsOffline', 'plaintext', 'payload', 'expiresAt', 'expiresSeconds', 'groupId',
  'maximumRetentionSeconds', 'routes', 'ack', 'reason', 'createdAt', 'nonce', 'replayId'
]

const governanceFields = [
  'group', 'proposal', 'vote', 'commit', 'action', 'payload', 'localFingerprint',
  'memberFingerprint', 'expectedEpoch', 'signingKey', 'identity', 'relays', 'transports'
]

const nativeEndpoints = nativeCommandDefinitions.map(definition => endpoint(definition.channel, definition.method, definition.request, { ...definition, authorizationPolicy: definition.authorizationPolicyOverrides, controller: 'backend', style: 'spread', args: ['value'] }))

export const ipcEndpoints = Object.freeze([
  endpoint('system:rendererReady', 'ready', empty, { response: schema.boolean }),
  endpoint('system:updateInfo', 'updateInfo', empty),
  endpoint('system:updateStartupCheck', 'checkForStartupUpdate', empty, { authorizationPolicy: {
    allowedNetworkModes: ['tor', 'direct'], maximumCallsPerMinute: 3
  } }),
  endpoint('system:updateCheck', 'checkForUpdates', empty, { authorizationPolicy: {
    requiredRecentUserGesture: true, allowedNetworkModes: ['tor', 'direct'], maximumCallsPerMinute: 6
  } }),
  endpoint('system:updateInstall', 'installUpdate', empty, { authorizationPolicy: {
    requiredRecentUserGesture: true, allowedNetworkModes: ['tor', 'direct'], maximumCallsPerMinute: 3
  } }),
  endpoint('backend:sessionCreate', 'createNativeSession', strict({ label: shortText, expectedFingerprint: maybeFingerprint }), { style: 'spread', args: ['value'] }),
  endpoint('backend:sessionClose', 'closeNativeSession', required({ nativeSessionId: brands.NativeSessionId }), { style: 'fields', args: ['nativeSessionId'] }),
  endpoint('backend:sessionList', 'listNativeSessions', empty),
  endpoint('backend:restart', 'restartBackend', empty),
  endpoint('diagnostics:summary', 'diagnosticsSummary', empty),
  endpoint('diagnostics:export', 'exportDiagnostics', empty, { filesystem: 'brokered' }),
  endpoint('recovery:select', 'selectRecoveryKit', empty, { filesystem: 'brokered' }),
  endpoint('recovery:export', 'exportRecoveryKit', RecoveryExportRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('recovery:verify', 'verifyRecoveryKit', RecoveryOpenRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('recovery:import', 'importRecoveryKit', strict({ path: maybeFileHandle, password: text, recoveryCodes: json }), { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('recovery:saveCodes', 'saveRecoveryCodes', RecoverySaveCodesRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('dialog:selectFile', 'selectFile', empty, { response: schema.nullable(brands.FileHandle), filesystem: 'brokered' }),
  endpoint('dialog:selectImage', 'selectImage', empty, { response: schema.nullable(brands.FileHandle), filesystem: 'brokered' }),
  endpoint('dialog:selectFolder', 'selectFolder', strict({ initialPath: maybeDirectoryHandle }), { style: 'fields', args: ['initialPath'], response: schema.nullable(brands.DirectoryHandle), filesystem: 'brokered' }),
  endpoint('file:registerDropped', 'registerDroppedFile', strict({ path: schema.string({ maximum: 32768 }) }), { response: brands.FileHandle, filesystem: 'preload-only', expose: false }),
  endpoint('file:inspect', 'inspectFile', required({ path: brands.FileHandle }), { style: 'fields', args: ['path'], filesystem: 'brokered' }),
  endpoint('file:createChild', 'createFileChild', required({ directory: brands.DirectoryHandle, name: schema.string({ minimum: 1, maximum: 255 }) }), { style: 'fields', args: ['directory', 'name'], response: brands.FileHandle, filesystem: 'brokered' }),
  endpoint('file:exportCopy', 'exportFileCopy', required({ source: brands.FileHandle, destination: brands.DirectoryHandle, name: schema.string({ minimum: 1, maximum: 255 }) }), { style: 'fields', args: ['source', 'destination', 'name'], response: brands.FileHandle, filesystem: 'brokered' }),
  endpoint('transfer-queue:load', 'loadTransferQueue', empty, { filesystem: 'brokered' }),
  endpoint('transfer-queue:save', 'saveTransferQueue', TransferQueueSaveRequestSchema, { style: 'wrapped', args: ['value'], requestBytes: 8 * MiB, filesystem: 'brokered' }),
  endpoint('defender:status', 'defenderStatus', empty),
  endpoint('defender:scan', 'defenderScan', required({ path: brands.FileHandle }), { style: 'fields', args: ['path'], filesystem: 'brokered' }),
  endpoint('image:sanitize', 'sanitizeImage', required({ path: brands.FileHandle }), { style: 'fields', args: ['path'], filesystem: 'brokered' }),
  endpoint('image:loadSafe', 'loadSafeImage', required({ path: brands.FileHandle }), { style: 'fields', args: ['path'], responseBytes: 40 * MiB, filesystem: 'brokered' }),
  endpoint('voice:saveClip', 'saveVoiceClip', strict({ data: json, mime: shortText, durationMs: number }), { style: 'fields', args: ['data', 'mime', 'durationMs'], requestBytes: 96 * MiB, filesystem: 'brokered' }),
  endpoint('voice:loadClip', 'loadVoiceClip', required({ path: brands.FileHandle }), { style: 'fields', args: ['path'], responseBytes: 96 * MiB, filesystem: 'brokered' }),
  endpoint('media:getAccelerationInfo', 'getAccelerationInfo', empty),
  endpoint('media:getDesktopSources', 'getDesktopSources', empty, { responseBytes: 24 * MiB }),
  endpoint('ui-preferences:load', 'loadUiPreferences', empty, { filesystem: 'brokered' }),
  endpoint('ui-preferences:save', 'saveUiPreferences', PreferencesSaveRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB, filesystem: 'brokered' }),
  endpoint('network:setMode', 'setNetworkMode', required({ mode: schema.enum(['tor', 'paused', 'direct']) }), { style: 'fields', args: ['mode'] }),
  endpoint('network:quiesced', 'acknowledgeNetworkQuiescence', required({ token: schema.string({ maximum: 128 }) }), { style: 'fields', args: ['token'], response: schema.boolean }),
  endpoint('network:getMode', 'getNetworkMode', empty),
  endpoint('networkPrivacy:state', 'getNetworkPrivacyState', empty),
  endpoint('networkPrivacy:refresh', 'refreshNetworkPrivacy', empty),
  endpoint('networkPrivacy:runLeakTest', 'runNetworkLeakTest', empty),
  endpoint('networkPrivacy:configure', 'configureNetworkPrivacy', strict({ enabled: boolean, intervalSeconds: number }), { style: 'spread', args: ['value'] }),
  endpoint('networkPrivacy:reportRoute', 'reportNetworkRoute', jsonRecord(['channel', 'transport', 'peer', 'relay', 'latencyMs', 'success', 'failoverReason', 'throughTor']), { style: 'spread', args: ['value'] }),
  endpoint('compromise:status', 'getCompromiseModeStatus', empty),
  endpoint('compromise:configure', 'configureCompromiseMode', strict({ currentPassword: text, password: text, confirmPassword: text }), { style: 'spread', args: ['value'] }),
  endpoint('compromise:activate', 'activateCompromiseMode', empty),
  endpoint('compromise:unlock', 'unlockCompromiseMode', required({ password: text }), { style: 'spread', args: ['value'] }),
  endpoint('securityPolicy:normalize', 'normalizeConversationPolicy', ConversationPolicyNormalizeRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('securityPolicy:effectiveGroup', 'effectiveGroupPolicy', required({ group: GroupInputSchema, participantPolicies: schema.record(ConversationPolicySchema, { maximumProperties: 512 }) }), { style: 'spread', args: ['value'] }),
  endpoint('securityPolicy:evaluate', 'evaluateConversationPolicy', ConversationPolicyEvaluateRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('contacts:load', 'loadContacts', empty),
  endpoint('contacts:save', 'saveContact', ContactInputSchema, { style: 'spread', args: ['value'] }),
  endpoint('contacts:delete', 'deleteContact', required({ id: brands.ContactId }), { style: 'fields', args: ['id'] }),
  endpoint('contacts:clearSaved', 'clearSavedConnections', empty),
  endpoint('contacts:deleteAll', 'deleteAllContacts', empty),
  endpoint('identityTransparency:prepare', 'prepareIdentityTransparency', jsonRecord(['fingerprint', 'identityFingerprint', 'deviceCertificates', 'routes', 'routeVersion', 'onionKey', 'nostrMailboxKey', 'dhtCapability', 'revokedDevices', 'sequence', 'previousHash', 'record', 'checkpoint', 'witnesses', 'routeBindings', 'presentedRoutes', 'deviceLabel', 'checkpointIntervalMs', 'lookupEpoch', 'checkpointExpiresMs']), { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:ingest', 'ingestIdentityTransparency', transparencyIngestRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:state', 'getIdentityTransparencyState', empty),
  endpoint('identityTransparency:witness', 'witnessIdentityTransparencyCheckpoint', jsonRecord(['fingerprint', 'identityFingerprint', 'checkpoint', 'recordHash', 'witnessFingerprint', 'timestamp']), { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:attachWitnesses', 'attachIdentityTransparencyWitnesses', jsonRecord(['fingerprint', 'identityFingerprint', 'checkpoint', 'witnesses', 'bundle']), { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:publishWitness', 'publishIdentityTransparencyWitness', jsonRecord(['fingerprint', 'identityFingerprint', 'checkpoint', 'witness', 'witnesses', 'relays', 'transports', 'expiresSeconds']), { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:lookupWitness', 'lookupIdentityTransparencyWitness', jsonRecord(['fingerprint', 'identityFingerprint', 'epoch', 'checkpoint', 'relays', 'transports', 'since', 'limit']), { style: 'spread', args: ['value'] }),
  endpoint('identityTransparency:forget', 'forgetIdentityTransparency', required({ fingerprint: brands.Fingerprint }), { style: 'fields', args: ['fingerprint'] }),
  endpoint('groups:load', 'loadGroups', empty),
  endpoint('groups:save', 'saveGroup', GroupInputSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:delete', 'deleteGroup', required({ id: brands.GroupId }), { style: 'fields', args: ['id'] }),
  endpoint('groups:routeAcknowledge', 'acknowledgeGroupRoute', GroupRouteAcknowledgementRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('history:load', 'loadVolatileHistory', required({ fingerprint: brands.Fingerprint }), { style: 'fields', args: ['fingerprint'], filesystem: 'brokered' }),
  endpoint('history:replace', 'replaceVolatileHistory', strict({ fingerprint: maybeFingerprint, items: schema.array(json, { maximum: 500 }) }), { style: 'fields', args: ['fingerprint', 'items'], requestBytes: 8 * MiB, filesystem: 'brokered' }),
  endpoint('history:delete', 'deleteVolatileHistoryItem', strict({ fingerprint: maybeFingerprint, itemId: schema.brand('MessageId') }), { style: 'fields', args: ['fingerprint', 'itemId'], filesystem: 'brokered' }),
  endpoint('history:clear', 'clearVolatileHistory', strict({ fingerprint: maybeFingerprint, category: schema.enum(['all', 'messages', 'files']) }), { style: 'fields', args: ['fingerprint', 'category'], filesystem: 'brokered' }),
  endpoint('history:stats', 'volatileHistoryStats', empty),
  endpoint('deletions:queue', 'queueDeletion', jsonRecord(['id', 'fingerprint', 'peerFingerprint', 'kind', 'category', 'targetId', 'transferId', 'createdAt', 'expiresAt', 'payload'], { transferId: brands.TransferId }), { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('deletions:pending', 'pendingDeletions', required({ fingerprint: brands.Fingerprint }), { style: 'fields', args: ['fingerprint'], filesystem: 'brokered' }),
  endpoint('deletions:markSent', 'markDeletionsSent', strict({ fingerprint: maybeFingerprint, ids: schema.array(schema.string({ maximum: 192 }), { maximum: 500 }) }), { style: 'fields', args: ['fingerprint', 'ids'] }),
  endpoint('deletions:acknowledge', 'acknowledgeDeletions', strict({ fingerprint: maybeFingerprint, ids: schema.array(schema.string({ maximum: 192 }), { maximum: 500 }) }), { style: 'fields', args: ['fingerprint', 'ids'] }),
  endpoint('deletions:stats', 'deletionStats', empty),
  endpoint('rendezvous:testNostr', 'testNostrRelay', required({ url: schema.string({ maximum: 2048 }) }), { style: 'fields', args: ['url'] }),
  endpoint('rendezvous:testDht', 'testDht', required({ magnet: schema.string({ maximum: 4096 }) }), { style: 'fields', args: ['magnet'] }),
  endpoint('rendezvous:generateMagnet', 'generateMagnet', rendezvousRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('rendezvous:getIdentity', 'getRendezvousIdentity', rendezvousRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('rendezvous:publishNostr', 'publishNostrRendezvous', rendezvousRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('rendezvous:lookupNostr', 'lookupNostrRendezvous', rendezvousRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('rendezvous:publishDht', 'publishDhtRendezvous', rendezvousRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('rendezvous:lookupDht', 'lookupDhtRendezvous', rendezvousRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('offlineDelivery:createKey', 'createOfflineDeliveryKey', empty, { response: brands.VaultHandle }),
  endpoint('offlineDelivery:seal', 'sealOfflineDelivery', jsonRecord(offlineFields), { style: 'spread', args: ['value'], requestBytes: 8 * MiB }),
  endpoint('offlineDelivery:open', 'openOfflineDelivery', jsonRecord(offlineFields), { style: 'spread', args: ['value'], requestBytes: 8 * MiB }),
  endpoint('offlineDelivery:ack', 'acknowledgeOfflineDelivery', jsonRecord(offlineFields), { style: 'spread', args: ['value'] }),
  endpoint('offlineDelivery:acceptAck', 'acceptOfflineAcknowledgement', jsonRecord(offlineFields), { style: 'spread', args: ['value'] }),
  endpoint('offlineDelivery:revoke', 'revokeOfflineDelivery', jsonRecord(offlineFields), { style: 'spread', args: ['value'] }),
  endpoint('offlineDelivery:pending', 'pendingOfflineDeliveries', empty),
  endpoint('bondedTransfer:createKey', 'createBondedTransferKey', empty),
  endpoint('bondedTransfer:create', 'createBondedTransfer', BondedTransferCreateRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('bondedTransfer:nextPiece', 'nextBondedTransferPiece', BondedTransferNextRequestSchema, { style: 'spread', args: ['value'], responseBytes: 12 * MiB }),
  endpoint('bondedTransfer:pieceResult', 'reportBondedTransferPiece', BondedTransferPieceResultRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('bondedTransfer:beginReceive', 'beginBondedReceive', BondedTransferBeginRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('bondedTransfer:acceptPiece', 'acceptBondedPiece', BondedTransferAcceptRequestSchema, { style: 'spread', args: ['value'], requestBytes: 12 * MiB }),
  endpoint('bondedTransfer:finalize', 'finalizeBondedReceive', BondedTransferFinalizeRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('mailbox:createGroupIdentity', 'createGroupMailboxIdentity', MailboxCreateGroupIdentityRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('groups:deriveMediaMaterial', 'deriveGroupMediaMaterial', object({ mode: schema.enum(['relay-room', 'direct-transform', 'sender-epoch']), groupHandle: brands.VaultHandle, groupId: brands.GroupId, callId: schema.string({ minimum: 1, maximum: 192 }) }, { senderFingerprint: brands.Fingerprint, receiverFingerprint: brands.Fingerprint, kind: schema.enum(['audio', 'video', 'screen', 'control']) }), { style: 'spread', args: ['value'], response: object({ roomId: schema.string({ maximum: 64 }), accessToken: schema.string({ maximum: 128 }), keyBase64: schema.string({ maximum: 128 }), noncePrefixBase64: schema.string({ maximum: 32 }) }) }),
  endpoint('mailbox:publishDirect', 'publishDirectMailbox', MailboxPublishDirectRequestSchema, { style: 'spread', args: ['value'], requestBytes: 12 * MiB, filesystem: 'brokered' }),
  endpoint('mailbox:syncDirect', 'syncDirectMailbox', MailboxSyncDirectRequestSchema, { style: 'spread', args: ['value'], responseBytes: 24 * MiB, filesystem: 'brokered' }),
  endpoint('mailbox:publishGroup', 'publishGroupMailbox', MailboxPublishGroupRequestSchema, { style: 'spread', args: ['value'], requestBytes: 12 * MiB, filesystem: 'brokered' }),
  endpoint('mailbox:syncGroup', 'syncGroupMailbox', MailboxSyncGroupRequestSchema, { style: 'spread', args: ['value'], responseBytes: 24 * MiB, filesystem: 'brokered' }),
  endpoint('dataTransport:publishDirectFrame', 'publishDirectDataFrame', PublishDirectFrameRequestSchema, { style: 'spread', args: ['value'], requestBytes: 12 * MiB, filesystem: 'brokered' }),
  endpoint('dataTransport:syncDirectFrames', 'syncDirectDataFrames', SyncDirectFramesRequestSchema, { style: 'spread', args: ['value'], responseBytes: 24 * MiB, filesystem: 'brokered' }),
  endpoint('dataTransport:publishGroupFrame', 'publishGroupDataFrame', PublishGroupFrameRequestSchema, { style: 'spread', args: ['value'], requestBytes: 12 * MiB, filesystem: 'brokered' }),
  endpoint('dataTransport:syncGroupFrames', 'syncGroupDataFrames', SyncGroupFramesRequestSchema, { style: 'spread', args: ['value'], responseBytes: 24 * MiB, filesystem: 'brokered' }),
  endpoint('groups:governanceCreateProposal', 'createGroupGovernanceProposal', GovernanceCreateProposalRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:governanceCreateVote', 'createGroupGovernanceVote', GovernanceCreateVoteRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:governanceFinalize', 'finalizeGroupGovernance', GovernanceFinalizeRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:governanceApply', 'applyGroupGovernance', GovernanceApplyRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:governanceVerify', 'verifyGroupGovernance', GovernanceVerifyRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:multicastTopology', 'groupMulticastTopology', MulticastTopologyRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('mediaRelay:connect', 'connectMediaRelay', MediaRelayConnectRequestSchema, { style: 'spread', args: ['value'] }),
  endpoint('mediaRelay:send', 'sendMediaRelayFrame', MediaRelaySendRequestSchema, { style: 'fields', args: ['packet'], requestBytes: 12 * MiB }),
  endpoint('mediaRelay:setMaximumLayer', 'setMediaRelayMaximumLayer', MediaRelayLayerRequestSchema, { style: 'wrapped', args: ['value'] }),
  endpoint('mediaRelay:stats', 'mediaRelayStats', empty),
  endpoint('mediaRelay:disconnect', 'disconnectMediaRelay', empty),
  endpoint('groups:bootstrapCreateInvite', 'createGroupBootstrapInvite', BootstrapCreateInviteRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:bootstrapPublishJoin', 'publishGroupBootstrapJoin', BootstrapPublishJoinRequestSchema, { style: 'spread', args: ['value'], requestBytes: 4 * MiB }),
  endpoint('groups:bootstrapSyncRequests', 'syncGroupBootstrapRequests', BootstrapSyncRequestsRequestSchema, { style: 'spread', args: ['value'], responseBytes: 16 * MiB }),
  endpoint('groups:bootstrapPublishAdmission', 'publishGroupBootstrapAdmission', BootstrapPublishAdmissionRequestSchema, { style: 'spread', args: ['value'], requestBytes: 8 * MiB }),
  endpoint('groups:bootstrapSyncAdmissions', 'syncGroupBootstrapAdmissions', BootstrapSyncAdmissionsRequestSchema, { style: 'spread', args: ['value'], responseBytes: 16 * MiB }),
  endpoint('groups:bootstrapAbuseStats', 'getGroupBootstrapAbuseStats', required({ groupId: brands.GroupId }), { style: 'fields', args: ['groupId'] }),
  endpoint('privacy:deleteManagedFiles', 'deleteManagedFiles', required({ paths: schema.array(brands.FileHandle, { maximum: 1024 }) }), { style: 'fields', args: ['paths'], filesystem: 'brokered' }),
  endpoint('privacy:setContentProtection', 'setContentProtection', required({ enabled: boolean }), { style: 'fields', args: ['enabled'], response: schema.boolean }),
  endpoint('privacy:getContentProtectionStatus', 'getContentProtectionStatus', empty),
  endpoint('privacy:clear', 'clearPrivateData', empty, { response: schema.boolean }),
  endpoint('tor:test', 'testTor', required({ host: shortText, port: integer }), { style: 'fields', args: ['host', 'port'] }),
  endpoint('tor:controlTest', 'testTorControl', TorControlRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('tor:onionStatus', 'getManagedOnionStatus', TorOnionRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('tor:createOnion', 'createManagedOnion', TorOnionRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('tor:stopOnion', 'stopManagedOnion', TorOnionRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('tor:destroyOnion', 'destroyManagedOnion', TorOnionRequestSchema, { style: 'spread', args: ['value'], filesystem: 'brokered' }),
  endpoint('tor:runtimeStatus', 'getTorRuntimeStatus', strict({ refresh: boolean }), { style: 'boolean', args: ['refresh'] }),
  endpoint('tor:discover', 'discoverTor', empty),
  endpoint('tor:install', 'installTor', strict({ forceDownload: boolean }), { style: 'spread', args: ['value'] }),
  endpoint('tor:repair', 'repairTor', empty),
  endpoint('tor:startRuntime', 'startTorRuntime', empty),
  endpoint('tor:stopRuntime', 'stopTorRuntime', empty),
  endpoint('clipboard:write', 'copyText', required({ text: schema.string({ maximum: 1024 * 1024 }) }), { style: 'fields', args: ['text'] }),
  endpoint('clipboard:read', 'readText', empty, { response: longText }),
  endpoint('shell:openPath', 'openPath', required({ target: brands.FileHandle }), { style: 'fields', args: ['target'], filesystem: 'brokered', response: schema.boolean }),
  endpoint('shell:showItem', 'showItem', required({ target: brands.FileHandle }), { style: 'fields', args: ['target'], filesystem: 'brokered', response: schema.boolean }),
  endpoint('shell:openLocalUrl', 'openLocalUrl', required({ value: schema.string({ maximum: 4096 }) }), { style: 'fields', args: ['value'], response: schema.boolean }),
  endpoint('window:minimize', 'minimize', empty, { response: schema.boolean }),
  endpoint('window:maximize', 'maximize', empty, { response: schema.boolean }),
  endpoint('window:close', 'close', empty, { response: schema.boolean }),
  ...nativeEndpoints
])

function event(name, maximumBytes) {
  return Object.freeze({ name, channel: `event:${name}`, payload: eventSchemaForName(name), maximumBytes })
}

const eventSmall = 64 * KiB
const eventMedium = 2 * MiB
export const ipcEvents = Object.freeze([
  event('backendCrash', eventSmall),
  event('backendLog', eventSmall),
  event('backendRecovered', eventSmall),
  event('backendRecovering', eventSmall),
  event('backendRecoveryFailed', eventSmall),
  event('chatEvent', 4 * MiB),
  event('groupInviteLink', 64 * KiB),
  event('compromiseModeActivated', eventSmall),
  event('compromiseModeUnlocked', eventSmall),
  event('connectionCode', 2 * MiB),
  event('diagnostics', eventMedium),
  event('disconnected', eventSmall),
  event('fullDataProgress', eventSmall),
  event('gatewayError', eventSmall),
  event('gatewayListening', eventSmall),
  event('gatewayRouted', eventSmall),
  event('identityRestored', eventSmall),
  event('incomingFile', eventSmall),
  event('keyRotationProposal', eventSmall),
  event('keyRotationState', eventSmall),
  event('localLinkAudit', eventSmall),
  event('localLinkOffered', eventSmall),
  event('localLinkPresenceRequired', eventSmall),
  event('localLinkRemoved', eventSmall),
  event('localLinkState', eventSmall),
  event('log', eventSmall),
  event('managedOnionStatus', eventSmall),
  event('mediaKeyEpoch', eventSmall),
  event('mediaRelayPacket', eventMedium),
  event('mediaRelayStatus', eventSmall),
  event('mediaSignal', 512 * KiB),
  event('nativeSessionClosed', eventSmall),
  event('networkModeChanged', eventSmall),
  event('networkModeChanging', eventSmall),
  event('networkPrivacyUpdate', eventMedium),
  event('onionMediaChunk', 512 * KiB),
  event('panicWiped', eventSmall),
  event('peerDeviceIdentity', eventSmall),
  event('peerIdentity', eventSmall),
  event('peerSafetyVerification', eventSmall),
  event('protocolError', eventSmall),
  event('ready', eventMedium),
  event('recoveryRestored', eventSmall),
  event('safetyVerification', eventSmall),
  event('secureEstablished', eventSmall),
  event('secureVaultDestroyed', eventSmall),
  event('secureVaultLocked', eventSmall),
  event('secureVaultUnavailable', eventSmall),
  event('settingsChanged', eventSmall),
  event('status', eventSmall),
  event('torRuntimeStatus', eventSmall),
  event('transferFinished', eventSmall),
  event('transferProgress', eventSmall),
  event('transferState', eventSmall),
  event('windowState', eventSmall)
])

export const ipcEndpointByChannel = new Map(ipcEndpoints.map(item => [item.channel, item]))
export const ipcEventByChannel = new Map(ipcEvents.map(item => [item.channel, item]))
export const ipcEventByName = new Map(ipcEvents.map(item => [item.name, item]))

if (ipcEndpointByChannel.size !== ipcEndpoints.length) throw new Error('The IPC registry contains a duplicate channel')
if (ipcEventByChannel.size !== ipcEvents.length || ipcEventByName.size !== ipcEvents.length) throw new Error('The IPC registry contains a duplicate event')
if (new Set(ipcEndpoints.map(item => item.binding.method)).size !== ipcEndpoints.length) throw new Error('The IPC registry contains a duplicate renderer binding')
