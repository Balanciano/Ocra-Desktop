import { brands, object, schema } from './schemas.mjs'
import {
  ChatEventSchema,
  CollaborationEventInputSchema,
  CollaborationEventSchema,
  CommonSchemas,
  MediaCallIdSchema,
  MediaSignalSchema,
  LocalLinkIdSchema,
  NativeDiagnosticsSchema,
  OnionGatewayStatusSchema,
  NativeIdentitySchema,
  NativeSettingsSchema,
  NativeStateSchema,
  SecureVaultStatusSchema,
  TransferQueueItemSchema,
  VerificationSchema
} from './contracts.mjs'

const {
  base64,
  boolean,
  byteCount,
  dataValue,
  finiteNumber,
  hex,
  nonNegativeInteger,
  optionalContactId,
  optionalFingerprint,
  optionalGroupId,
  optionalVaultHandle,
  shortText,
  stringArray,
  text
} = CommonSchemas

const empty = object()
const nullableSession = { nativeSessionId: brands.NativeSessionId }
const okNull = object()
const trustedPeersResult = object({ trustedPeers: schema.array(NativeIdentitySchema, { maximum: 1024 }) })
const localLinkProfile = object({
  label: schema.string({ minimum: 1, maximum: 64 }),
  protocol: schema.enum(['tcp', 'udp']),
  targetAddress: schema.string({ minimum: 1, maximum: 512 }),
  targetPort: schema.integer({ minimum: 1, maximum: 65535 }),
  allowedAddresses: schema.array(schema.string({ minimum: 1, maximum: 512 }), { minimum: 1, maximum: 16 }),
  maxConnections: schema.integer({ minimum: 1, maximum: 128 }),
  bandwidthKbps: nonNegativeInteger,
  idleTimeoutSeconds: schema.integer({ minimum: 10, maximum: 86400 }),
  minutes: schema.integer({ minimum: 1, maximum: 10080 }),
  oneUse: boolean,
  requireUserPresence: boolean,
  sourceKind: schema.enum(['contact', 'group']),
  sourceFingerprint: brands.Fingerprint
}, {
  sourceGroupId: LocalLinkIdSchema,
  capabilityId: brands.CapabilityId,
  capabilityToken: schema.string({ minimum: 43, maximum: 43, pattern: /^[A-Za-z0-9_-]{43}$/ })
})

const localLinkMount = object({}, {
  localHost: schema.string({ maximum: 512 }),
  localPort: schema.integer({ minimum: 0, maximum: 65535 }),
  bandwidthLimitKbps: nonNegativeInteger,
  requireUserPresence: boolean
})

const mediaKeyResult = object({
  suite: schema.literal('GPQ-Media/2 ML-KEM-768+X25519/HKDF-SHA-256/AES-256-GCM'),
  epoch: schema.string({ maximum: 32, pattern: /^\d+$/ }),
  sendAudioKey: base64(256),
  receiveAudioKey: base64(256),
  sendVideoKey: base64(256),
  receiveVideoKey: base64(256),
  sendAudioNoncePrefix: base64(256),
  receiveAudioNoncePrefix: base64(256),
  sendVideoNoncePrefix: base64(256),
  receiveVideoNoncePrefix: base64(256)
})

const securityContext = object({
  action: schema.enum(['connect', 'call', 'file-send', 'file-receive', 'local-link']),
  transport: schema.enum(['tor-onion-tcp', 'direct-webrtc', 'onion-media-v1', 'nostr', 'dht']),
  identityVerified: boolean,
  protocolVersion: schema.integer({ minimum: 0, maximum: 999999 })
}, {
  contactId: optionalContactId,
  groupId: optionalGroupId,
  fileSize: byteCount
})

const sendFileResult = object({
  transferId: brands.TransferId,
  fileName: schema.string({ maximum: 720 }),
  size: byteCount,
  kind: schema.enum(['file', 'image', 'voice']),
  transferFormat: schema.literal('GPQSeed/2'),
  compression: schema.literal('zstd-adaptive')
})

const onionOfferResult = object({
  inviteCode: schema.string({ maximum: 65536 }),
  transport: schema.literal('tor-onion-tcp'),
  multiplexGateway: boolean,
  localListenPort: schema.integer({ minimum: 0, maximum: 65535 }),
  onionSessionId: schema.string({ minimum: 20, maximum: 20, pattern: /^[A-Z2-9]{20}$/ }),
  gateway: OnionGatewayStatusSchema
})

function native(command, request, response, options = {}) {
  const method = `native${command[0].toUpperCase()}${command.slice(1)}`
  return Object.freeze({
    command,
    channel: `native:${command}`,
    method,
    request: object(request.required || {}, { ...nullableSession, ...(request.optional || {}) }),
    response,
    authorizationPolicyOverrides: Object.freeze({ ...(options.authorizationPolicy || {}) }),
    requestBytes: options.requestBytes || 2 * 1024 * 1024,
    responseBytes: options.responseBytes || 8 * 1024 * 1024,
    filesystem: options.filesystem || 'none'
  })
}

export const nativeCommandDefinitions = Object.freeze([
  native('getState', {}, NativeStateSchema, {}),
  native('saveSettings', { optional: Object.fromEntries(Object.entries(NativeSettingsSchema.optional)) }, object({ settings: NativeSettingsSchema }), { filesystem: 'brokered' }),
  native('createOffer', {}, okNull),
  native('createOnionOffer', { optional: { onionAddress: schema.string({ maximum: 128 }), virtualPort: schema.integer({ minimum: 1, maximum: 65535 }), localPort: schema.integer({ minimum: 0, maximum: 65535 }), multiplexGateway: boolean } }, onionOfferResult),
  native('joinOnion', { required: { inviteCode: schema.string({ minimum: 6, maximum: 65536 }) }, optional: { securityContext } }, object({ transport: schema.literal('tor-onion-tcp') })),
  native('createAnswer', { required: { code: schema.string({ minimum: 1, maximum: 1024 * 1024 }) } }, okNull, { requestBytes: 2 * 1024 * 1024 }),
  native('applyAnswer', { required: { code: schema.string({ minimum: 1, maximum: 1024 * 1024 }) } }, okNull, { requestBytes: 2 * 1024 * 1024 }),
  native('disconnect', {}, okNull, {}),
  native('panicWipe', {}, object({ destroyedVaultHandles: nonNegativeInteger }), {}),
  native('verifySafety', { required: { verified: boolean } }, VerificationSchema),
  native('getMediaKeys', { required: { callId: MediaCallIdSchema } }, mediaKeyResult),
  native('sendChat', { required: { text: schema.string({ minimum: 1, maximum: 16000 }) }, optional: { expiresSeconds: schema.integer({ minimum: 0, maximum: 604800 }), replyTo: schema.union([schema.literal(''), brands.MessageId]) } }, ChatEventSchema),
  native('editMessage', { required: { messageId: brands.MessageId, text: schema.string({ minimum: 1, maximum: 16000 }) } }, ChatEventSchema),
  native('reactMessage', { required: { messageId: brands.MessageId, emoji: schema.string({ minimum: 1, maximum: 64 }), add: boolean } }, ChatEventSchema),
  native('typing', { required: { typing: boolean } }, okNull),
  native('markRead', { required: { messageId: brands.MessageId } }, okNull),
  native('sendCollaborationEvent', { required: { event: CollaborationEventInputSchema } }, CollaborationEventSchema, { requestBytes: 4 * 1024 * 1024, responseBytes: 4 * 1024 * 1024 }),
  native('sendFile', { required: { path: brands.FileHandle, kind: schema.enum(['file', 'image', 'voice']), sha256: hex(64) }, optional: { mime: schema.string({ maximum: 128 }), width: nonNegativeInteger, height: nonNegativeInteger, transferId: brands.TransferId, detectedType: schema.string({ maximum: 128 }), extension: schema.string({ maximum: 32 }), extensionMismatch: boolean, risk: schema.string({ maximum: 128 }), securityContext } }, sendFileResult, { requestBytes: 4 * 1024 * 1024, filesystem: 'brokered' }),
  native('acceptIncoming', { required: { transferId: brands.TransferId }, optional: { path: brands.FileHandle, outputHandle: brands.FileHandle, securityContext } }, okNull, { filesystem: 'brokered' }),
  native('rejectIncoming', { required: { transferId: brands.TransferId } }, okNull),
  native('setTransferPaused', { required: { transferId: brands.TransferId, paused: boolean } }, okNull),
  native('sendMediaSignal', { required: { signal: MediaSignalSchema } }, okNull, { requestBytes: 512 * 1024 }),
  native('sendOnionMediaChunk', { required: { callId: MediaCallIdSchema, streamId: MediaCallIdSchema, kind: schema.enum(['audio', 'video', 'screen', 'control']), mime: schema.union([schema.literal('application/gpq-group-media-control'), schema.string({ minimum: 1, maximum: 96, pattern: /^(?:audio|video)\/(?:webm|ogg)(?:;codecs=[A-Za-z0-9._,+-]+)?$/ })]), sequence: schema.union([schema.integer({ minimum: 0, maximum: 100000000 }), schema.string({ maximum: 9, pattern: /^\d+$/ })]), start: boolean, final: boolean, dataBase64: base64(400 * 1024) } }, okNull, { requestBytes: 512 * 1024 }),
  native('setCallActive', { required: { active: boolean }, optional: { callId: MediaCallIdSchema, securityContext } }, okNull),
  native('shareLocalPort', { required: { profile: localLinkProfile }, optional: { securityContext } }, object({ shareId: LocalLinkIdSchema }), { filesystem: 'brokered' }),
  native('acceptLocalLink', { required: { shareId: LocalLinkIdSchema }, optional: { mountOptions: localLinkMount } }, okNull),
  native('rejectLocalLink', { required: { shareId: LocalLinkIdSchema } }, okNull),
  native('revokeLocalLink', { required: { shareId: LocalLinkIdSchema } }, okNull),
  native('approveLocalLinkConnection', { required: { shareId: LocalLinkIdSchema, streamId: LocalLinkIdSchema } }, okNull),
  native('denyLocalLinkConnection', { required: { shareId: LocalLinkIdSchema, streamId: LocalLinkIdSchema } }, okNull),
  native('trustCurrentPeer', { optional: { label: schema.string({ maximum: 128 }) } }, trustedPeersResult),
  native('removeTrustedPeer', { required: { fingerprint: brands.Fingerprint } }, trustedPeersResult),
  native('regenerateDeviceIdentity', {}, object({ identity: NativeIdentitySchema })),
  native('proposeKeyRotation', { required: { hours: schema.integer({ minimum: 1, maximum: 24 }) } }, object({ proposalId: schema.string({ minimum: 1, maximum: 192 }) })),
  native('voteKeyRotation', { required: { proposalId: schema.string({ minimum: 1, maximum: 192 }), accept: boolean } }, okNull),
  native('connectionTest', {}, object({ testId: schema.string({ minimum: 1, maximum: 192 }), diagnostics: NativeDiagnosticsSchema })),
  native('getDiagnostics', {}, object({ diagnostics: NativeDiagnosticsSchema }), {}),
  native('shutdown', {}, okNull, {})
])

export const nativeCommandByCommand = new Map(nativeCommandDefinitions.map(item => [item.command, item]))
export const nativeCommandByChannel = new Map(nativeCommandDefinitions.map(item => [item.channel, item]))

if (nativeCommandByCommand.size !== nativeCommandDefinitions.length) throw new Error('Duplicate native command contract')
if (nativeCommandByChannel.size !== nativeCommandDefinitions.length) throw new Error('Duplicate native command channel')

const vaultPurpose = schema.string({ minimum: 1, maximum: 64, pattern: /^[a-z0-9][a-z0-9-]{0,63}$/ })
const vaultLabel = schema.string({ maximum: 128 })
const vaultLifetime = {
  expiresAt: nonNegativeInteger,
  maxUses: nonNegativeInteger,
  label: vaultLabel
}
const base64Url = maximum => schema.string({ maximum, pattern: /^(?:|[A-Za-z0-9_-]+)$/ })
const base64UrlNonEmpty = maximum => schema.string({ minimum: 1, maximum, pattern: /^[A-Za-z0-9_-]+$/ })
const antiRollbackName = schema.string({ minimum: 1, maximum: 64, pattern: /^[a-z0-9][a-z0-9-]{0,63}$/ })
const decimalSequence = schema.string({ minimum: 1, maximum: 20, pattern: /^(?:0|[1-9][0-9]{0,19})$/ })
const optionalCommitHash = schema.union([schema.literal(''), hex(64)])
const vaultCiphertext = object({
  version: schema.literal(1),
  suite: schema.literal('AES-256-GCM'),
  nonce: base64UrlNonEmpty(32),
  ciphertext: base64Url(48 * 1024 * 1024),
  tag: base64UrlNonEmpty(32)
})
const wrappedVaultCiphertext = object({
  version: schema.literal(1),
  suite: schema.literal('AES-256-GCM-HKDF-SHA256'),
  nonce: base64UrlNonEmpty(32),
  ciphertext: base64UrlNonEmpty(131072),
  tag: base64UrlNonEmpty(32)
})
const identityTransparencySignature = object({
  algorithm: schema.string({ minimum: 1, maximum: 128 }),
  fingerprint: brands.Fingerprint,
  publicKey: base64UrlNonEmpty(32768),
  signature: base64UrlNonEmpty(32768)
})
const groupCryptoMetadata = object({
  domain: schema.enum(['mailbox', 'message', 'governance', 'bootstrap', 'media', 'file', 'control']),
  groupId: brands.GroupId,
  scope: schema.string({ minimum: 1, maximum: 512 }),
  keyVersion: schema.integer({ minimum: 1, maximum: 1000000000 })
}, {
  eventId: schema.string({ maximum: 192 }),
  senderFingerprint: brands.Fingerprint,
  createdAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger,
  contentType: schema.string({ maximum: 128 })
})
const recoveryCryptoMetadata = object({
  recoveryId: brands.RecoveryId,
  format: schema.literal('GPQ-Recovery/2'),
  createdAt: nonNegativeInteger
}, {
  expiresAt: nonNegativeInteger,
  deviceFingerprint: brands.Fingerprint,
  recordType: schema.enum(['application-state', 'device-identity', 'vault-capabilities', 'vault-handle']),
  recordId: schema.string({ minimum: 1, maximum: 64, pattern: /^[0-9a-f]{64}$/ })
})
const recoveryVaultPurpose = schema.enum(['group-content', 'group-routing', 'mailbox-capability', 'nostr-private', 'dht-private', 'offline-delivery', 'onion-credential', 'kem-private', 'transfer-key', 'transparency-blinding', 'derived', 'generic'])
const onionLoopbackHost = schema.enum(['127.0.0.1', '::1', 'localhost'])
const groupKeyRotationMember = object({
  fingerprint: brands.Fingerprint,
  publicKey: hex(64),
  aad: base64UrlNonEmpty(2048)
})
const nativeGroupKeyPackage = object({
  version: schema.literal(2),
  suite: schema.literal('secp256k1-ecdh-aes-256-gcm-native-v2'),
  ephemeralPublicKey: hex(66),
  nonce: base64UrlNonEmpty(32),
  ciphertext: base64UrlNonEmpty(8192),
  tag: base64UrlNonEmpty(32)
})
const nativeGroupKeyPackages = schema.record(nativeGroupKeyPackage, { maximumProperties: 256, keyPattern: /^[0-9A-F:]{95}$/ })

function internal(command, request, response) {
  if (!request || request.kind !== 'object') throw new TypeError(`Internal native request ${command} must use an exact object schema`)
  if (!response || response.kind !== 'object') throw new TypeError(`Internal native response ${command} must use an exact object schema`)
  return Object.freeze({ command, request, response, internal: true })
}

export const internalNativeCommandDefinitions = Object.freeze([
  internal('secureVaultDestroyAll', empty, object({ destroyed: nonNegativeInteger })),
  internal('secureVaultLock', empty, object({ destroyedHandles: nonNegativeInteger, locked: schema.literal(true) })),
  internal('secureVaultStatus', empty, object({ vault: SecureVaultStatusSchema })),
  internal('secureVaultContains', object({ handle: brands.VaultHandle }), object({ exists: boolean })),
  internal('secureVaultFind', object({ purpose: vaultPurpose }, { label: vaultLabel }), object({ handle: optionalVaultHandle, found: boolean })),
  internal('secureVaultGenerate', object({ purpose: vaultPurpose, bytes: schema.integer({ minimum: 16, maximum: 65536 }), persistent: boolean }, vaultLifetime), object({ handle: brands.VaultHandle })),
  internal('secureVaultMigrateLegacy', object({ purpose: vaultPurpose, secret: base64UrlNonEmpty(131072), persistent: boolean }, vaultLifetime), object({ handle: brands.VaultHandle, migrated: schema.literal(true) })),
  internal('secureVaultDerive', object({ handle: brands.VaultHandle, purpose: vaultPurpose, context: base64Url(32768), bytes: schema.integer({ minimum: 16, maximum: 65536 }), persistent: boolean }, vaultLifetime), object({ handle: brands.VaultHandle })),
  internal('secureVaultSeal', object({ handle: brands.VaultHandle, plaintext: base64Url(48 * 1024 * 1024), aad: base64Url(96 * 1024) }), vaultCiphertext),
  internal('secureVaultWrap', object({ handle: brands.VaultHandle, wrappingKey: base64UrlNonEmpty(64), aad: base64Url(96 * 1024) }), wrappedVaultCiphertext),
  internal('secureVaultImportWrapped', object({ purpose: vaultPurpose, wrappingKey: base64UrlNonEmpty(64), nonce: base64UrlNonEmpty(32), ciphertext: base64UrlNonEmpty(131072), tag: base64UrlNonEmpty(32), aad: base64Url(96 * 1024), persistent: boolean }, vaultLifetime), object({ handle: brands.VaultHandle, imported: schema.literal(true) })),
  internal('secureVaultOpen', object({ handle: brands.VaultHandle, nonce: base64UrlNonEmpty(32), ciphertext: base64Url(48 * 1024 * 1024), tag: base64UrlNonEmpty(32), aad: base64Url(96 * 1024) }), object({ plaintext: base64Url(48 * 1024 * 1024) })),
  internal('secureVaultHmac', object({ handle: brands.VaultHandle, message: base64Url(48 * 1024 * 1024) }), object({ digest: base64UrlNonEmpty(64) })),
  internal('secureVaultDigest', object({ handle: brands.VaultHandle, domain: base64Url(8192) }), object({ digest: base64UrlNonEmpty(64) })),
  internal('secureVaultDestroy', object({ handle: brands.VaultHandle }), empty),
  internal('secureVaultPurgeExpired', empty, object({ purged: nonNegativeInteger })),
  internal('secureVaultAntiRollbackGet', object({ name: antiRollbackName }), object({ name: antiRollbackName, sequence: decimalSequence, commitHash: optionalCommitHash })),
  internal('secureVaultAntiRollbackAdvance', object({ name: antiRollbackName, expectedSequence: decimalSequence, expectedCommitHash: optionalCommitHash, nextSequence: decimalSequence, nextCommitHash: hex(64) }), object({ advanced: schema.literal(true) })),
  internal('secureVaultNostrPublicKey', object({ handle: brands.VaultHandle }), object({ publicKey: hex(64) })),
  internal('secureVaultNostrSign', object({ handle: brands.VaultHandle, eventDigest: base64UrlNonEmpty(64) }), object({ publicKey: hex(64), signature: hex(128) })),
  internal('secureVaultDeriveNostrSigner', object({ parentHandle: brands.VaultHandle, context: base64UrlNonEmpty(8192), persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ handle: brands.VaultHandle, publicKey: hex(64), contextDigest: hex(64) })),
  internal('secureVaultNip44Encrypt', object({ handle: brands.VaultHandle, recipientPublicKey: hex(64), plaintext: base64UrlNonEmpty(6 * 1024 * 1024) }), object({ publicKey: hex(64), payload: schema.string({ minimum: 132, maximum: 8 * 1024 * 1024, pattern: /^[A-Za-z0-9+/]+={0,2}$/ }) })),
  internal('secureVaultNip44Decrypt', object({ handle: brands.VaultHandle, senderPublicKey: hex(64), payload: schema.string({ minimum: 132, maximum: 8 * 1024 * 1024, pattern: /^[A-Za-z0-9+/]+={0,2}$/ }) }), object({ plaintext: base64UrlNonEmpty(6 * 1024 * 1024) })),
  internal('secureVaultDhtPublicKey', object({ handle: brands.VaultHandle, salt: base64Url(128) }), object({ publicKey: base64UrlNonEmpty(64), target: hex(40) })),
  internal('secureVaultDhtSign', object({ handle: brands.VaultHandle, mutableRecord: base64UrlNonEmpty(2048), sequence: decimalSequence, salt: base64Url(128) }), object({ publicKey: base64UrlNonEmpty(64), signature: base64UrlNonEmpty(128), target: hex(40) })),
  internal('secureVaultDeriveGroupTransport', object({ contentParentHandle: brands.VaultHandle, routingParentHandle: brands.VaultHandle, context: base64UrlNonEmpty(8192), persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ contentHandle: brands.VaultHandle, routingHandle: brands.VaultHandle, contextDigest: hex(64) })),
  internal('secureVaultSealGroupPayload', object({ handle: brands.VaultHandle, plaintext: base64Url(4 * 1024 * 1024), metadata: groupCryptoMetadata }), vaultCiphertext),
  internal('secureVaultOpenGroupPayload', object({ handle: brands.VaultHandle, nonce: base64UrlNonEmpty(32), ciphertext: base64Url(4 * 1024 * 1024), tag: base64UrlNonEmpty(32), metadata: groupCryptoMetadata }), object({ plaintext: base64Url(4 * 1024 * 1024) })),
  internal('secureVaultSealHandleForGroup', object({ groupHandle: brands.VaultHandle, secretHandle: brands.VaultHandle, metadata: groupCryptoMetadata }), vaultCiphertext),
  internal('secureVaultOpenHandleFromGroup', object({ groupHandle: brands.VaultHandle, purpose: schema.literal('kem-private'), nonce: base64UrlNonEmpty(32), ciphertext: base64UrlNonEmpty(65536), tag: base64UrlNonEmpty(32), metadata: groupCryptoMetadata, persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ handle: brands.VaultHandle })),
  internal('secureVaultWrapHandleForRecovery', object({ recoveryHandle: brands.VaultHandle, secretHandle: brands.VaultHandle, metadata: recoveryCryptoMetadata }), object({ purpose: recoveryVaultPurpose, wrapped: vaultCiphertext })),
  internal('secureVaultOpenHandleFromRecovery', object({ recoveryHandle: brands.VaultHandle, purpose: recoveryVaultPurpose, wrapped: vaultCiphertext, metadata: recoveryCryptoMetadata, persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ handle: brands.VaultHandle })),
  internal('secureVaultWrapRecoveryRecord', object({ handle: brands.VaultHandle, record: base64UrlNonEmpty(12 * 1024 * 1024), metadata: recoveryCryptoMetadata }), vaultCiphertext),
  internal('secureVaultOpenRecoveryRecord', object({ handle: brands.VaultHandle, nonce: base64UrlNonEmpty(32), ciphertext: base64UrlNonEmpty(12 * 1024 * 1024), tag: base64UrlNonEmpty(32), metadata: recoveryCryptoMetadata }), object({ record: base64UrlNonEmpty(12 * 1024 * 1024) })),
  internal('secureVaultRotateGroupKey', object({ oldHandle: brands.VaultHandle, routingHandle: brands.VaultHandle, memberSet: schema.array(groupKeyRotationMember, { minimum: 1, maximum: 256 }), governanceEpoch: decimalSequence, persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ newHandle: brands.VaultHandle, governanceEpoch: decimalSequence, memberSetHash: hex(64), keyDigest: hex(64), keyPackages: nativeGroupKeyPackages })),
  internal('secureVaultOpenGroupKeyPackage', object({ recipientHandle: brands.VaultHandle, package: nativeGroupKeyPackage, aad: base64UrlNonEmpty(2048), expectedKeyVersion: decimalSequence, persistent: boolean }, { expiresAt: nonNegativeInteger, maxUses: nonNegativeInteger, label: vaultLabel }), object({ contentHandle: brands.VaultHandle, routingHandle: brands.VaultHandle, keyVersion: decimalSequence, memberSetHash: hex(64), keyDigest: hex(64) })),
  internal('secureVaultCreateOnionService', object({ controlHost: onionLoopbackHost, controlPort: schema.integer({ minimum: 1, maximum: 65535 }), cookiePath: schema.string({ maximum: 4096 }), password: schema.string({ maximum: 1024 }), virtualPort: schema.integer({ minimum: 1, maximum: 65535 }), localHost: onionLoopbackHost, localPort: schema.integer({ minimum: 1, maximum: 65535 }), timeoutMs: schema.integer({ minimum: 1000, maximum: 30000 }) }, { handle: brands.VaultHandle }), object({ handle: brands.VaultHandle, serviceId: schema.string({ pattern: /^[a-z2-7]{56}$/ }), onionAddress: schema.string({ pattern: /^[a-z2-7]{56}\.onion$/ }), virtualPort: schema.integer({ minimum: 1, maximum: 65535 }), localPort: schema.integer({ minimum: 1, maximum: 65535 }), localHost: onionLoopbackHost })),
  internal('deriveRecoveryKey', object({ password: schema.string({ minimum: 12, maximum: 1024 }), salt: base64UrlNonEmpty(64), memoryKiB: schema.integer({ minimum: 65536, maximum: 524288 }), iterations: schema.integer({ minimum: 2, maximum: 10 }), parallelism: schema.integer({ minimum: 1, maximum: 8 }) }), object({ suite: schema.literal('Argon2id-v19'), handle: brands.VaultHandle, expiresAt: nonNegativeInteger })),
  internal('exportRecoveryIdentityWrapped', object({ recoveryHandle: brands.VaultHandle, metadata: recoveryCryptoMetadata }), object({ identity: NativeIdentitySchema, wrapped: vaultCiphertext })),
  internal('validateRecoveryIdentityWrapped', object({ recoveryHandle: brands.VaultHandle, wrapped: vaultCiphertext, metadata: recoveryCryptoMetadata }), object({ identity: NativeIdentitySchema, valid: schema.literal(true) })),
  internal('restoreRecoveryIdentityWrapped', object({ recoveryHandle: brands.VaultHandle, wrapped: vaultCiphertext, metadata: recoveryCryptoMetadata }), object({ identity: NativeIdentitySchema, trustedPeers: schema.array(NativeIdentitySchema, { maximum: 256 }) })),
  internal('pqKemGenerateKeyPair', empty, object({ suite: schema.literal('ML-KEM-768'), publicKey: base64UrlNonEmpty(32768), privateKey: brands.VaultHandle, privateKeyHandle: brands.VaultHandle })),
  internal('pqKemEncapsulate', object({ publicKey: base64UrlNonEmpty(32768) }), object({ suite: schema.literal('ML-KEM-768'), ciphertext: base64UrlNonEmpty(32768), sharedSecret: base64UrlNonEmpty(256) })),
  internal('pqKemDecapsulate', object({ ciphertext: base64UrlNonEmpty(32768), privateKey: brands.VaultHandle }), object({ suite: schema.literal('ML-KEM-768'), sharedSecret: base64UrlNonEmpty(256) })),
  internal('signIdentityTransparency', object({ message: base64UrlNonEmpty(1024 * 1024) }), identityTransparencySignature),
  internal('verifyIdentityTransparency', object({ message: base64UrlNonEmpty(1024 * 1024), publicKey: base64UrlNonEmpty(32768), signature: base64UrlNonEmpty(32768) }), object({ valid: schema.literal(true) }))
])

export const nativeBackendCommandDefinitions = Object.freeze([
  ...internalNativeCommandDefinitions,
  ...nativeCommandDefinitions
])

if (new Set(nativeBackendCommandDefinitions.map(item => item.command)).size !== nativeBackendCommandDefinitions.length) throw new Error('Duplicate native backend command contract')
