import { brands, object, optionalObject, schema } from './schemas.mjs'
import {
  BootstrapAbusePolicySchema,
  CommonSchemas,
  ContactEndpointsSchema,
  ConversationPolicyInputSchema,
  GovernanceActionSchema,
  GovernanceCommitSchema,
  GovernancePayloadSchema,
  GovernanceProposalSchema,
  GovernanceVoteSchema,
  GroupInputSchema,
  GroupMemberSchema,
  MailboxEventInputSchema,
  PreferencesSchema,
  RecoveryCodeSchema,
  TorControlOptionsSchema,
  TransferManifestSchema,
  TransferPiecePacketSchema,
  TransferCheckpointSchema,
  TransferRouteSchema
} from './contracts.mjs'

const { boolean, byteCount, dataValue, finiteNumber, isoDate, nonNegativeInteger, optionalFingerprint, timestampValue } = CommonSchemas
const text = schema.string({ maximum: 4096 })
const shortText = schema.string({ maximum: 512 })
const tinyText = schema.string({ maximum: 128 })
const groupSecret = brands.VaultHandle
const relayList = schema.array(schema.string({ minimum: 1, maximum: 4096 }), { maximum: 8 })
const transportList = schema.array(schema.enum(['nostr', 'dht']), { minimum: 1, maximum: 2 })
const memberList = schema.array(GroupMemberSchema, { maximum: 32 })
const base64Payload = schema.string({ maximum: 16 * 1024 * 1024, pattern: /^(?:|[A-Za-z0-9+/_=-]+)$/ })
const channelId = schema.string({ minimum: 1, maximum: 192, pattern: /^[A-Za-z0-9:_-]+$/ })
const DhtOptionsSchema = optionalObject({
  bootstrapNodes: schema.array(schema.string({ maximum: 512 }), { maximum: 32 }),
  timeoutMs: schema.integer({ minimum: 100, maximum: 120000 }),
  maximumQueries: schema.integer({ minimum: 1, maximum: 96 }),
  concurrency: schema.integer({ minimum: 1, maximum: 12 }),
  minimumSequence: nonNegativeInteger,
  replicationNodes: schema.integer({ minimum: 1, maximum: 8 })
})
const FrameMetadataSchema = optionalObject({
  name: schema.string({ maximum: 720 }),
  mime: schema.string({ maximum: 128 }),
  size: byteCount,
  sha256: schema.string({ maximum: 64, pattern: /^(?:|[0-9a-fA-F]{64})$/ }),
  objectId: brands.OfflineBundleId,
  senderFingerprint: optionalFingerprint,
  groupId: CommonSchemas.optionalGroupId,
  transferId: brands.TransferId,
  gpqMulticast: dataValue
})
const GroupMailboxCore = {
  groupId: brands.GroupId,
  groupSecret,
  localFingerprint: brands.Fingerprint
}
const FrameCore = {
  channelId,
  sequence: nonNegativeInteger,
  payloadBase64: base64Payload
}

export const RecoveryExportRequestSchema = object({
  password: schema.string({ maximum: 4096 }),
  confirmPassword: schema.string({ maximum: 4096 })
}, { includeRecoveryCodes: boolean })
export const RecoveryOpenRequestSchema = object({ path: brands.FileHandle }, {
  password: schema.string({ maximum: 4096 }),
  recoveryCodes: schema.array(RecoveryCodeSchema, { maximum: 64 })
})
export const RecoverySaveCodesRequestSchema = object({
  recoveryId: schema.string({ minimum: 8, maximum: 128 }),
  createdAt: isoDate,
  codes: schema.array(RecoveryCodeSchema, { minimum: 1, maximum: 64 })
})
export const TransferQueueSaveRequestSchema = object({ value: schema.array(TransferCheckpointSchema, { maximum: 4096 }) })
export const PreferencesSaveRequestSchema = PreferencesSchema
export const ConversationPolicyNormalizeRequestSchema = ConversationPolicyInputSchema
export const ConversationPolicyEvaluateRequestSchema = object({
  action: schema.enum(['message', 'file', 'call', 'capture', 'connect', 'file-send', 'file-receive', 'bonded-transfer', 'local-link', 'offline-delivery'])
}, {
  // Empty identifiers are the renderer's explicit "no persisted contact/group yet" sentinel
  // during a freshly verified session. Keep the branded form for non-empty values.
  contactId: schema.union([schema.literal(''), brands.ContactId]),
  groupId: schema.union([schema.literal(''), brands.GroupId]),
  securityPolicy: ConversationPolicyInputSchema,
  // strictestConversationPolicy accepts lists, and the renderer sends the currently
  // observed peer policies as an array. The old record schema rejected real sessions.
  participantPolicies: schema.array(ConversationPolicyInputSchema, { maximum: 512 }),
  transport: schema.enum(['tor', 'onion', 'tor-onion-tcp', 'onion-media-v1', 'tor-onion-mesh-v1', 'nostr', 'dht', 'direct', 'direct-webrtc', 'relay', 'media-relay', 'webrtc', 'lan', 'stun']),
  identityVerified: boolean,
  protocolVersion: schema.integer({ minimum: 0, maximum: 999999 }),
  fileSize: byteCount
})
export const GroupRouteAcknowledgementRequestSchema = object({
  groupId: brands.GroupId,
  fingerprint: brands.Fingerprint,
  routeVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }),
  bundleId: brands.OfflineBundleId
}, { acknowledgedAt: timestampValue })

export const BondedTransferCreateRequestSchema = object({
  sourceHandle: brands.FileHandle,
  encryptionKey: schema.string({ minimum: 43, maximum: 128 }),
  routes: schema.array(TransferRouteSchema, { minimum: 1, maximum: 32 })
}, {
  name: schema.string({ maximum: 720 }),
  mime: schema.string({ maximum: 128 }),
  pieceBytes: schema.integer({ minimum: 16384, maximum: 16 * 1024 * 1024 }),
  maximumInflight: schema.integer({ minimum: 1, maximum: 1024 }),
  expiresAt: timestampValue,
  metadata: FrameMetadataSchema
})
export const BondedTransferNextRequestSchema = object({ transferId: brands.TransferId })
export const BondedTransferPieceResultRequestSchema = object({
  transferId: brands.TransferId,
  index: nonNegativeInteger,
  routeId: brands.RouteId,
  ok: boolean
}, {
  metrics: optionalObject({ latencyMs: finiteNumber, bytes: byteCount, throughputKbps: finiteNumber }),
  error: schema.string({ maximum: 1024 })
})
export const BondedTransferBeginRequestSchema = object({
  manifest: TransferManifestSchema,
  outputHandle: brands.FileHandle,
  encryptionKey: schema.string({ minimum: 43, maximum: 128 })
})
export const BondedTransferAcceptRequestSchema = object({ transferId: brands.TransferId, packet: TransferPiecePacketSchema })
export const BondedTransferFinalizeRequestSchema = object({ transferId: brands.TransferId })

export const MailboxCreateGroupIdentityRequestSchema = object({ groupId: brands.GroupId, localFingerprint: brands.Fingerprint }, {
  groupSecret,
  groupRoutingSecret: groupSecret
})
export const MailboxPublishDirectRequestSchema = object({
  localFingerprint: brands.Fingerprint,
  targetFingerprint: brands.Fingerprint,
  event: MailboxEventInputSchema
}, { relays: relayList, transports: transportList })
export const MailboxSyncDirectRequestSchema = object({
  localFingerprint: brands.Fingerprint,
  remoteFingerprint: brands.Fingerprint,
  endpoints: ContactEndpointsSchema
}, { since: timestampValue })
export const MailboxPublishGroupRequestSchema = object({
  ...GroupMailboxCore,
  event: MailboxEventInputSchema
}, { groupRoutingSecret: groupSecret, relays: relayList, transports: transportList })
export const MailboxSyncGroupRequestSchema = object({
  ...GroupMailboxCore,
  members: memberList
}, {
  groupRoutingSecret: groupSecret,
  relays: relayList,
  since: timestampValue,
  fanout: schema.integer({ minimum: 2, maximum: 6 })
})
export const PublishDirectFrameRequestSchema = object({
  localFingerprint: brands.Fingerprint,
  targetFingerprint: brands.Fingerprint,
  ...FrameCore
}, {
  relays: relayList,
  transports: transportList,
  metadata: FrameMetadataSchema,
  final: boolean,
  expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }),
  dhtOptions: DhtOptionsSchema
})
export const SyncDirectFramesRequestSchema = object({
  localFingerprint: brands.Fingerprint,
  remoteFingerprint: brands.Fingerprint,
  endpoints: ContactEndpointsSchema,
  channelId
}, {
  afterSequence: schema.integer({ minimum: -1, maximum: Number.MAX_SAFE_INTEGER }),
  since: timestampValue,
  dhtOptions: DhtOptionsSchema
})
export const PublishGroupFrameRequestSchema = object({
  ...GroupMailboxCore,
  members: memberList,
  ...FrameCore
}, {
  groupRoutingSecret: groupSecret,
  relays: relayList,
  transports: transportList,
  metadata: FrameMetadataSchema,
  final: boolean,
  expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }),
  dhtOptions: DhtOptionsSchema,
  fanout: schema.integer({ minimum: 2, maximum: 6 })
})
export const SyncGroupFramesRequestSchema = object({
  ...GroupMailboxCore,
  senderFingerprint: brands.Fingerprint,
  members: memberList,
  channelId
}, {
  groupRoutingSecret: groupSecret,
  relays: relayList,
  afterSequence: schema.integer({ minimum: -1, maximum: Number.MAX_SAFE_INTEGER }),
  since: timestampValue,
  dhtOptions: DhtOptionsSchema,
  fanout: schema.integer({ minimum: 2, maximum: 6 }),
  reseed: boolean
})

export const GovernanceCreateProposalRequestSchema = object({
  group: GroupInputSchema,
  action: GovernanceActionSchema,
  payload: GovernancePayloadSchema,
  localFingerprint: brands.Fingerprint
}, { lifetimeMs: schema.integer({ minimum: 60000, maximum: 604800000 }) })
export const GovernanceCreateVoteRequestSchema = object({
  group: GroupInputSchema,
  proposal: GovernanceProposalSchema,
  approve: boolean,
  localFingerprint: brands.Fingerprint
})
export const GovernanceFinalizeRequestSchema = object({
  group: GroupInputSchema,
  proposal: GovernanceProposalSchema,
  votes: schema.array(GovernanceVoteSchema, { minimum: 1, maximum: 64 }),
  localFingerprint: brands.Fingerprint
})
export const GovernanceApplyRequestSchema = object({
  group: GroupInputSchema,
  commit: GovernanceCommitSchema,
  localFingerprint: brands.Fingerprint
})
export const GovernanceVerifyRequestSchema = object({ group: GroupInputSchema }, {
  proposal: GovernanceProposalSchema,
  vote: GovernanceVoteSchema,
  commit: GovernanceCommitSchema
})
export const MulticastTopologyRequestSchema = object({
  group: GroupInputSchema,
  senderFingerprint: brands.Fingerprint
}, {
  seed: schema.string({ maximum: 192 }),
  fanout: schema.integer({ minimum: 2, maximum: 6 })
})

export const MediaRelayConnectRequestSchema = object({
  roomId: schema.string({ minimum: 64, maximum: 64, pattern: /^[0-9a-f]{64}$/ }),
  accessToken: schema.string({ minimum: 43, maximum: 43, pattern: /^[A-Za-z0-9_-]{43}$/ }),
  clientId: schema.string({ minimum: 32, maximum: 32, pattern: /^[0-9a-f]{32}$/ }),
  relays: schema.array(schema.string({ minimum: 1, maximum: 4096 }), { minimum: 1, maximum: 4 })
}, {
  maximumLayer: schema.integer({ minimum: 0, maximum: 2 }),
  privacy: object({
    mode: schema.literal('fixed-batch'),
    relayMode: schema.enum(['one-relay', 'split-trust']),
    recordBytes: schema.enum([65536, 262144, 1048576]),
    intervalMs: schema.enum([50, 100, 250, 500]),
    lifecycleEpochMs: schema.enum([1000, 2000, 4000]),
    batchSlots: schema.integer({ minimum: 2, maximum: 16 }),
    identifierRotationEpochs: schema.integer({ minimum: 1, maximum: 16 }),
    activationEpoch: nonNegativeInteger
  })
})
export const MediaRelaySendRequestSchema = object({ packet: schema.bytes({ minimum: 52, maximum: 1024 * 1024 }) })
export const MediaRelayLayerRequestSchema = object({ value: schema.integer({ minimum: 0, maximum: 2 }) })

export const BootstrapCreateInviteRequestSchema = object({
  group: GroupInputSchema,
  localFingerprint: brands.Fingerprint
}, {
  relays: relayList,
  expiresSeconds: schema.integer({ minimum: 60, maximum: 604800 }),
  abusePolicy: BootstrapAbusePolicySchema
})
export const BootstrapPublishJoinRequestSchema = object({
  inviteCode: schema.string({ minimum: 1, maximum: 65536 }),
  localFingerprint: brands.Fingerprint,
  username: schema.string({ minimum: 1, maximum: 20 }),
  endpoints: ContactEndpointsSchema
})
export const BootstrapSyncRequestsRequestSchema = object({
  group: GroupInputSchema,
  localFingerprint: brands.Fingerprint
}, { relays: relayList, since: timestampValue })
export const BootstrapPublishAdmissionRequestSchema = object({
  group: GroupInputSchema,
  localFingerprint: brands.Fingerprint,
  inviteCode: schema.string({ minimum: 1, maximum: 65536 }),
  commit: GovernanceCommitSchema
}, { expiresSeconds: schema.integer({ minimum: 60, maximum: 604800 }) })
export const BootstrapSyncAdmissionsRequestSchema = object({
  group: GroupInputSchema,
  inviteCode: schema.string({ minimum: 1, maximum: 65536 }),
  requestId: brands.InviteId
}, { since: timestampValue })

export const TorControlRequestSchema = TorControlOptionsSchema
export const TorOnionRequestSchema = object({}, {
  host: schema.string({ maximum: 512 }),
  port: schema.integer({ minimum: 1, maximum: 65535 }),
  cookiePath: brands.FileHandle,
  password: schema.string({ maximum: 4096 }),
  timeoutMs: schema.integer({ minimum: 100, maximum: 120000 }),
  virtualPort: schema.integer({ minimum: 1, maximum: 65535 }),
  localPort: schema.integer({ minimum: 1, maximum: 65535 }),
  rotate: boolean
})
