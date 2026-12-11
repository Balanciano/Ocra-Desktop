import { brands, object, optionalObject, schema } from './schemas.mjs'

const text = schema.string({ maximum: 4096 })
const shortText = schema.string({ maximum: 512 })
const tinyText = schema.string({ maximum: 128 })
const longText = schema.string({ maximum: 1024 * 1024 })
const nonEmptyText = schema.string({ minimum: 1, maximum: 4096 })
const integer = schema.integer({ minimum: Number.MIN_SAFE_INTEGER, maximum: Number.MAX_SAFE_INTEGER })
const nonNegativeInteger = schema.integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER })
const positiveInteger = schema.integer({ minimum: 1, maximum: Number.MAX_SAFE_INTEGER })
const finiteNumber = schema.number({})
const isoDate = schema.string({ maximum: 40, pattern: /^(?:|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z)$/ })
const base64 = maximum => schema.string({ maximum, pattern: /^(?:|[A-Za-z0-9+/_=-]+)$/ })
const hex = maximum => schema.string({ maximum, pattern: /^(?:|[0-9a-fA-F]+)$/ })
const uuid = schema.string({ maximum: 36, pattern: /^(?:|[0-9a-fA-F-]{36})$/ })
const url = schema.string({ maximum: 4096, pattern: /^(?:|(?:wss?|https?|magnet):.+)$/i })
const boolean = schema.boolean
const nullValue = schema.null

let dataValue
const dataScalar = schema.union([nullValue, boolean, finiteNumber, text, schema.bigint({}), schema.bytes({ maximum: 96 * 1024 * 1024 })])
dataValue = schema.lazy(() => schema.union([
  dataScalar,
  schema.array(dataValue, { maximum: 4096 }),
  schema.record(dataValue, { maximumProperties: 1024, keyPattern: /^[^\0]{1,256}$/ })
]))

const stringArray = (maximum = 256, itemMaximum = 4096) => schema.array(schema.string({ maximum: itemMaximum }), { maximum })
const fingerprintArray = maximum => schema.array(brands.Fingerprint, { maximum })
const optionalFingerprint = schema.union([schema.literal(''), brands.Fingerprint])
const optionalGroupId = schema.union([schema.literal(''), brands.GroupId])
const optionalContactId = schema.union([schema.literal(''), brands.ContactId])
const optionalCapabilityId = schema.union([schema.literal(''), brands.CapabilityId])
const optionalFileHandle = schema.union([schema.literal(''), brands.FileHandle])
const optionalDirectoryHandle = schema.union([schema.literal(''), brands.DirectoryHandle])
const optionalVaultHandle = schema.union([schema.literal(''), brands.VaultHandle])
const optionalTransferId = schema.union([schema.literal(''), brands.TransferId])
const timestampValue = schema.union([nonNegativeInteger, schema.string({ maximum: 32, pattern: /^\d{1,20}$/ }), isoDate])
const byteCount = schema.union([nonNegativeInteger, schema.string({ maximum: 32, pattern: /^\d{1,20}$/ })])

export const CommonSchemas = Object.freeze({
  text,
  shortText,
  tinyText,
  longText,
  nonEmptyText,
  integer,
  nonNegativeInteger,
  positiveInteger,
  finiteNumber,
  isoDate,
  base64,
  hex,
  uuid,
  url,
  boolean,
  dataValue,
  dataScalar,
  stringArray,
  fingerprintArray,
  optionalFingerprint,
  optionalGroupId,
  optionalContactId,
  optionalCapabilityId,
  optionalFileHandle,
  optionalDirectoryHandle,
  optionalVaultHandle,
  optionalTransferId,
  timestampValue,
  byteCount
})

export const ConversationPolicySchema = object({
  version: schema.literal(1),
  transportPolicy: schema.enum(['tor-only', 'onion-mailbox', 'direct-allowed']),
  filesAllowed: boolean,
  maximumFileBytes: byteCount,
  callsAllowed: boolean,
  capturePolicy: schema.enum(['none', 'discouraged', 'required']),
  autoDeleteAfterSession: boolean,
  requireVerifiedIdentity: boolean,
  minimumProtocolVersion: schema.integer({ minimum: 0, maximum: 999999 })
})

export const ConversationPolicyInputSchema = object({}, {
  version: schema.literal(1),
  transportPolicy: schema.enum(['tor-only', 'onion-mailbox', 'direct-allowed']),
  filesAllowed: boolean,
  maximumFileBytes: byteCount,
  callsAllowed: boolean,
  capturePolicy: schema.enum(['none', 'discouraged', 'required']),
  autoDeleteAfterSession: boolean,
  requireVerifiedIdentity: boolean,
  minimumProtocolVersion: schema.integer({ minimum: 0, maximum: 999999 })
})

export const RouteHealthEntrySchema = object({
  successes: nonNegativeInteger,
  failures: nonNegativeInteger,
  lastSuccessAt: isoDate,
  lastFailureAt: isoDate,
  lastError: schema.string({ maximum: 240 })
})

export const RouteHealthSchema = object({
  onion: RouteHealthEntrySchema,
  nostr: RouteHealthEntrySchema,
  dht: RouteHealthEntrySchema,
  stun: RouteHealthEntrySchema
})

export const ContactEndpointsSchema = object({
  onion: schema.string({ maximum: 128 }),
  nostrRelays: stringArray(8, 2048),
  nostrPubkey: hex(64),
  rendezvousSecret: schema.string({ maximum: 64 }),
  nostrTopic: hex(64),
  magnetDht: schema.string({ maximum: 4096 }),
  googleStun: boolean
})

// Renderer/contact-import inputs are intentionally sparse. The persistence
// boundary sanitizes them into the complete ContactEndpointsSchema before the
// record is stored or returned.
export const ContactEndpointsInputSchema = object({}, ContactEndpointsSchema.required)

export const ContactSchema = object({
  id: brands.ContactId,
  fingerprint: optionalFingerprint,
  username: schema.string({ maximum: 64 }),
  nickname: schema.string({ maximum: 64 }),
  dateAdded: isoDate,
  lastSeen: isoDate,
  localUsernameSharedAt: isoDate,
  peerUsernameReceivedAt: isoDate,
  routeVersion: schema.integer({ minimum: 0, maximum: 1_000_000_000 }),
  routeUpdatedAt: isoDate,
  routeHealth: RouteHealthSchema,
  groupConsentIds: schema.array(brands.GroupId, { maximum: 32 }),
  permanent: boolean,
  mutualConsent: boolean,
  endpoints: ContactEndpointsSchema,
  notes: schema.string({ maximum: 512 }),
  securityPolicy: ConversationPolicySchema,
  peerSecurityPolicy: ConversationPolicySchema,
  peerProtocolVersion: schema.integer({ minimum: 0, maximum: 999999 }),
  peerPolicyReceivedAt: isoDate
})

export const ContactInputSchema = object({}, {
  id: brands.ContactId,
  fingerprint: optionalFingerprint,
  username: schema.string({ maximum: 64 }),
  nickname: schema.string({ maximum: 64 }),
  dateAdded: isoDate,
  lastSeen: isoDate,
  localUsernameSharedAt: isoDate,
  peerUsernameReceivedAt: isoDate,
  routeVersion: schema.integer({ minimum: 0, maximum: 1_000_000_000 }),
  routeUpdatedAt: isoDate,
  routeHealth: RouteHealthSchema,
  groupConsentIds: schema.array(brands.GroupId, { maximum: 32 }),
  permanent: boolean,
  mutualConsent: boolean,
  endpoints: ContactEndpointsInputSchema,
  notes: schema.string({ maximum: 512 }),
  securityPolicy: ConversationPolicySchema,
  peerSecurityPolicy: ConversationPolicySchema,
  peerProtocolVersion: schema.integer({ minimum: 0, maximum: 999999 }),
  peerPolicyReceivedAt: isoDate
})

export const GroupMemberSchema = object({
  username: schema.string({ maximum: 20 }),
  fingerprint: optionalFingerprint,
  approved: boolean,
  endpoints: ContactEndpointsSchema,
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 }),
  addedAt: isoDate,
  securityPolicy: ConversationPolicySchema
})

export const GovernanceActionSchema = schema.enum([
  'add_member', 'remove_member', 'rotate_keys', 'update_route', 'update_media_relays',
  'update_security_policy', 'update_member_security_policy', 'rename_group', 'delete_group'
])

const LegacyGovernanceKeyPackageSchema = object({
  version: schema.literal(1),
  ephemeralPublicKey: hex(66),
  nonce: base64(128),
  ciphertext: base64(256 * 1024),
  tag: base64(128)
})

const NativeGovernanceKeyPackageSchema = object({
  version: schema.literal(2),
  suite: schema.literal('secp256k1-ecdh-aes-256-gcm-native-v2'),
  ephemeralPublicKey: hex(66),
  nonce: base64(128),
  ciphertext: base64(256 * 1024),
  tag: base64(128)
})

export const GovernanceKeyPackageSchema = schema.union([LegacyGovernanceKeyPackageSchema, NativeGovernanceKeyPackageSchema])

export const GovernancePayloadSchema = object({}, {
  member: GroupMemberSchema,
  bootstrap: object({
    requestId: brands.InviteId,
    capabilityId: brands.CapabilityId,
    replyPubkey: hex(64),
    replyKemPublicKey: base64(4096)
  }),
  fingerprint: optionalFingerprint,
  endpoints: ContactEndpointsSchema,
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 }),
  relays: stringArray(4, 2048),
  securityPolicy: ConversationPolicySchema,
  name: schema.string({ maximum: 64 }),
  reason: schema.string({ maximum: 280 }),
  keyVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }),
  keyDigest: hex(64),
  memberSetHash: hex(64),
  keyPackages: schema.record(GovernanceKeyPackageSchema, { maximumProperties: 32, keyPattern: /^[0-9A-F:]{95}$/ })
})

export const GovernanceProposalSchema = object({
  version: schema.literal(1),
  proposalId: brands.InviteId,
  groupId: brands.GroupId,
  epoch: nonNegativeInteger,
  baseStateHash: hex(64),
  action: GovernanceActionSchema,
  payload: GovernancePayloadSchema,
  proposerFingerprint: brands.Fingerprint,
  proposerPubkey: hex(64),
  createdAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger
}, {
  signature: base64(32768),
  status: schema.enum(['pending', 'approved', 'rejected', 'expired', 'committed'])
})

export const GovernanceVoteSchema = object({
  version: schema.literal(1),
  voteId: brands.InviteId,
  groupId: brands.GroupId,
  proposalId: brands.InviteId,
  epoch: nonNegativeInteger,
  voterFingerprint: brands.Fingerprint,
  voterPubkey: hex(64),
  approve: boolean,
  createdAt: nonNegativeInteger
}, {
  signature: base64(32768)
})

export const GovernanceCommitSchema = object({
  version: schema.literal(1),
  commitId: brands.InviteId,
  groupId: brands.GroupId,
  epoch: nonNegativeInteger,
  previousStateHash: hex(64),
  resultingStateHash: hex(64),
  proposal: GovernanceProposalSchema,
  votes: schema.array(GovernanceVoteSchema, { maximum: 64 }),
  threshold: schema.integer({ minimum: 1, maximum: 512 }),
  committerFingerprint: brands.Fingerprint,
  committerPubkey: hex(64),
  committedAt: nonNegativeInteger
}, {
  previousState: dataValue,
  signature: base64(32768)
})

export const BootstrapAbusePolicySchema = object({}, {
  version: schema.literal(1),
  publiclyPosted: boolean,
  proofOfWorkDifficulty: schema.integer({ minimum: 0, maximum: 22 }),
  cookieWindowSeconds: schema.integer({ minimum: 60, maximum: 604800 }),
  singleUse: schema.literal(true),
  maximumPendingJoins: schema.integer({ minimum: 1, maximum: 128 }),
  maximumRequestsPerMinute: schema.integer({ minimum: 1, maximum: 10000 }),
  maximumPendingRequests: schema.integer({ minimum: 1, maximum: 10000 }),
  proofOfWorkBits: schema.integer({ minimum: 0, maximum: 32 }),
  replayWindowSeconds: schema.integer({ minimum: 60, maximum: 604800 }),
  backoffSeconds: schema.integer({ minimum: 0, maximum: 86400 })
})

export const BootstrapAbuseStatsSchema = object({}, {
  version: schema.literal(1),
  since: nonNegativeInteger,
  updatedAt: nonNegativeInteger,
  counters: object({}, Object.fromEntries(['accepted', 'blockedTotal', 'malformed', 'replay', 'rateLimited', 'backoff', 'pendingLimit', 'capabilityConsumed', 'cookieRejected', 'proofOfWorkRejected', 'decapsulationRejected', 'expired', 'rotations'].map(key => [key, nonNegativeInteger]))),
  currentPending: schema.integer({ minimum: 0, maximum: 128 }),
  replayCacheEntries: schema.integer({ minimum: 0, maximum: 8192 }),
  activeBackoffs: schema.integer({ minimum: 0, maximum: 4096 }),
  suspiciousScore: schema.integer({ minimum: 0, maximum: 100000 }),
  rotationRecommended: boolean,
  lastRotationAt: nonNegativeInteger,
  accepted: nonNegativeInteger,
  rejected: nonNegativeInteger,
  replayed: nonNegativeInteger,
  rateLimited: nonNegativeInteger,
  invalidProofOfWork: nonNegativeInteger,
  expired: nonNegativeInteger,
  oversized: nonNegativeInteger,
  lastRejectedAt: timestampValue
})

export const GroupSchema = object({
  id: brands.GroupId,
  name: schema.string({ maximum: 64 }),
  createdAt: isoDate,
  ownerFingerprint: optionalFingerprint,
  permanent: boolean,
  mailboxSecret: optionalVaultHandle,
  mailboxRoutingSecret: optionalVaultHandle,
  mailboxTopic: schema.string({ maximum: 128 }),
  mailboxKeyVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }),
  rotationPendingFingerprints: fingerprintArray(32),
  removalPendingFingerprints: fingerprintArray(32),
  mailboxRotationId: uuid,
  rotationLastPublishedAt: isoDate,
  lastKeyRotationAt: isoDate,
  mailboxRouteVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }),
  mailboxRouteBundleId: uuid,
  routePendingFingerprints: fingerprintArray(32),
  routeLastPublishedAt: isoDate,
  governanceVersion: schema.literal(1),
  governanceMode: schema.literal('quorum'),
  governancePolicy: schema.literal('two-thirds'),
  governanceEpoch: schema.integer({ minimum: 0, maximum: 1_000_000 }),
  governanceStateHash: hex(64),
  governanceProposals: schema.array(GovernanceProposalSchema, { maximum: 64 }),
  governanceVotes: schema.array(GovernanceVoteSchema, { maximum: 256 }),
  governanceCommits: schema.array(GovernanceCommitSchema, { maximum: 64 }),
  bootstrapEnabled: boolean,
  bootstrapSecret: schema.string({ maximum: 4096 }),
  bootstrapKemPublicKey: base64(4096),
  bootstrapKemPrivateKey: optionalVaultHandle,
  bootstrapReplyKemPublicKey: base64(4096),
  bootstrapReplyKemPrivateKey: optionalVaultHandle,
  bootstrapCapability: schema.string({ maximum: 128 }),
  bootstrapCapabilityId: optionalCapabilityId,
  bootstrapAbusePolicy: BootstrapAbusePolicySchema,
  bootstrapAbuseStats: BootstrapAbuseStatsSchema,
  bootstrapConsumedCapabilityId: optionalCapabilityId,
  bootstrapConsumedRequestId: uuid,
  bootstrapPendingRequestIds: schema.array(brands.InviteId, { maximum: 128 }),
  bootstrapRelays: stringArray(8, 4096),
  bootstrapInviteCreatedAt: nonNegativeInteger,
  bootstrapInviteExpiresAt: nonNegativeInteger,
  bootstrapProcessedRequestIds: schema.array(brands.InviteId, { maximum: 256 }),
  bootstrapPending: boolean,
  bootstrapInviteCode: schema.string({ maximum: 65536 }),
  bootstrapPendingRequestId: uuid,
  bootstrapRequestedAt: nonNegativeInteger,
  multicastFanout: schema.integer({ minimum: 2, maximum: 6 }),
  mediaRelays: stringArray(4, 4096),
  securityPolicy: ConversationPolicySchema,
  multicastNostrPubkey: hex(64),
  multicastMagnetDht: schema.string({ maximum: 4096 }),
  members: schema.array(GroupMemberSchema, { maximum: 512 })
})

export const GroupInputSchema = object({}, Object.fromEntries(Object.entries(GroupSchema.required)))

export const TransferRouteSchema = object({
  id: brands.RouteId,
  transport: schema.enum(['onion', 'nostr', 'dht', 'webrtc', 'direct', 'relay']),
  priority: schema.integer({ minimum: 0, maximum: 1000 })
}, {
  relay: schema.string({ maximum: 4096 }),
  available: boolean,
  latencyMs: finiteNumber,
  maximumInflight: schema.integer({ minimum: 1, maximum: 1024 }),
  metadata: dataValue
})

export const TransferManifestSchema = object({
  transferId: brands.TransferId,
  name: schema.string({ maximum: 720 }),
  mime: schema.string({ maximum: 128 }),
  size: byteCount,
  sha256: hex(64),
  pieceBytes: schema.integer({ minimum: 16384, maximum: 16 * 1024 * 1024 }),
  pieceCount: nonNegativeInteger
}, {
  createdAt: timestampValue,
  expiresAt: timestampValue,
  kind: schema.enum(['file', 'image', 'voice']),
  sourcePath: brands.FileHandle,
  metadata: dataValue
})

export const TransferAssignmentSchema = object({
  index: nonNegativeInteger,
  routeId: brands.RouteId
}, {
  attempt: nonNegativeInteger,
  assignedAt: nonNegativeInteger
})

export const TransferPiecePacketSchema = object({
  transferId: brands.TransferId,
  index: nonNegativeInteger,
  nonce: base64(128),
  ciphertext: schema.union([base64(16 * 1024 * 1024), schema.bytes({ maximum: 12 * 1024 * 1024 })]),
  tag: base64(128),
  sha256: hex(64)
}, {
  routeId: brands.RouteId,
  final: boolean,
  size: nonNegativeInteger
})

export const TransferProgressSchema = object({
  completedPieces: nonNegativeInteger,
  totalPieces: nonNegativeInteger,
  inflightPieces: nonNegativeInteger,
  failedPieces: nonNegativeInteger
}, {
  bytesCompleted: byteCount,
  bytesTotal: byteCount,
  percent: finiteNumber,
  routes: schema.array(TransferRouteSchema, { maximum: 32 })
})

export const TransferQueueItemSchema = object({
  transferId: brands.TransferId,
  direction: schema.enum(['incoming', 'outgoing']),
  name: schema.string({ maximum: 720 }),
  size: byteCount,
  status: schema.enum(['offered', 'queued', 'active', 'paused', 'completed', 'failed', 'rejected', 'cancelled'])
}, {
  kind: schema.enum(['file', 'image', 'voice']),
  mime: schema.string({ maximum: 128 }),
  path: brands.FileHandle,
  sourceHandle: brands.FileHandle,
  outputHandle: brands.FileHandle,
  sha256: hex(64),
  completed: byteCount,
  wireBytes: byteCount,
  error: schema.string({ maximum: 1024 }),
  createdAt: timestampValue,
  updatedAt: timestampValue,
  metadata: dataValue
})

const mailboxEventBase = kind => ({
  version: schema.literal(1),
  id: brands.MessageId,
  kind: schema.literal(kind),
  sentAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger,
  senderFingerprint: optionalFingerprint,
  groupId: optionalGroupId
})

const mailboxImportedFields = {
  authorPubkey: hex(64),
  path: brands.FileHandle,
  downloadError: schema.string({ maximum: 500 })
}

const MailboxRouteMemberSchema = object({
  fingerprint: brands.Fingerprint,
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 })
})

const GroupCallPrivacyProfileV1Schema = object({
  version: schema.literal(1),
  recordBytes: schema.enum([65536, 262144, 1048576]),
  intervalMs: schema.enum([50, 100, 250, 500]),
  lifecycleEpochMs: schema.enum([1000, 2000, 4000]),
  senderEpochProtocol: schema.literal('GPQ-GroupSenderEpoch/1')
})

const GroupCallPrivacyProfileV2Schema = object({
  version: schema.literal(2),
  recordBytes: schema.enum([65536, 262144, 1048576]),
  intervalMs: schema.enum([50, 100, 250, 500]),
  lifecycleEpochMs: schema.enum([1000, 2000, 4000]),
  senderEpochProtocol: schema.literal('GPQ-RelaySenderEpoch/2'),
  relayMode: schema.enum(['one-relay', 'split-trust']),
  batchSlots: schema.integer({ minimum: 2, maximum: 16 }),
  identifierRotationEpochs: schema.integer({ minimum: 1, maximum: 16 })
})

export const GroupCallPrivacyProfileSchema = schema.union([GroupCallPrivacyProfileV1Schema, GroupCallPrivacyProfileV2Schema])

const groupCallPrivacyFields = {
  privacyProfile: GroupCallPrivacyProfileSchema,
  privacyEpoch: nonNegativeInteger
}

export const MailboxEventSchema = schema.discriminatedUnion('kind', {
  message: object({ ...mailboxEventBase('message'), text: schema.string({ minimum: 1, maximum: 16000 }), replyTo: schema.union([schema.literal(''), brands.MessageId]) }, mailboxImportedFields),
  file: object({ ...mailboxEventBase('file'), name: schema.string({ minimum: 1, maximum: 180 }), mime: schema.string({ maximum: 128 }), size: byteCount, sha256: hex(64), objectId: brands.OfflineBundleId, dataTransports: object({ nostr: boolean, dht: boolean, protocol: schema.literal('GPQ-FullData/1') }, { legacy: boolean }) }, { data: base64(512 * 1024), ...mailboxImportedFields }),
  delete: object({ ...mailboxEventBase('delete'), targetId: brands.MessageId, deleteKind: schema.enum(['message', 'file']) }, mailboxImportedFields),
  receipt: object({ ...mailboxEventBase('receipt'), targetId: brands.MessageId, status: schema.enum(['delivered', 'read']) }, mailboxImportedFields),
  group_key: object({ ...mailboxEventBase('group_key'), groupSecret: schema.string({ minimum: 43, maximum: 43 }), keyVersion: schema.integer({ minimum: 2, maximum: 1_000_000 }), removedFingerprint: optionalFingerprint, memberFingerprints: fingerprintArray(32) }, mailboxImportedFields),
  group_key_ack: object({ ...mailboxEventBase('group_key_ack'), keyVersion: schema.integer({ minimum: 2, maximum: 1_000_000 }) }, mailboxImportedFields),
  group_removed: object({ ...mailboxEventBase('group_removed'), keyVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }) }, mailboxImportedFields),
  group_routes: object({ ...mailboxEventBase('group_routes'), keyVersion: positiveInteger, routeVersion: positiveInteger, bundleId: brands.OfflineBundleId, members: schema.array(MailboxRouteMemberSchema, { minimum: 1, maximum: 32 }) }, mailboxImportedFields),
  group_routes_ack: object({ ...mailboxEventBase('group_routes_ack'), keyVersion: positiveInteger, routeVersion: positiveInteger, bundleId: brands.OfflineBundleId }, mailboxImportedFields),
  group_call_invite: object({ ...mailboxEventBase('group_call_invite'), callId: brands.InviteId, mode: schema.enum(['voice', 'video']), keyVersion: positiveInteger, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']), mediaSuite: schema.string({ maximum: 64 }), mediaTypes: stringArray(16, 128) }, { relaySetHash: base64(128), ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_call_presence: object({ ...mailboxEventBase('group_call_presence'), callId: brands.InviteId, mode: schema.enum(['voice', 'video']), keyVersion: positiveInteger, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']), mediaSuite: schema.string({ maximum: 64 }), mediaTypes: stringArray(16, 128) }, { relaySetHash: base64(128), ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_media_sender_key: object({ ...mailboxEventBase('group_media_sender_key'), callId: brands.InviteId, keyVersion: positiveInteger, transport: schema.literal('gpq-media-relay-v1'), senderKeyId: positiveInteger, senderKey: base64(128), initial: boolean }, mailboxImportedFields),
  group_call_signal: object({ ...mailboxEventBase('group_call_signal'), callId: brands.InviteId, targetFingerprint: brands.Fingerprint, signalType: schema.enum(['offer', 'answer', 'onion-route']), transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1']), mediaSuite: schema.string({ maximum: 64 }) }, { sdp: schema.string({ maximum: 128 * 1024 }), onionInvite: schema.string({ maximum: 65536 }), mediaTypes: stringArray(16, 128), ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_call_leave: object({ ...mailboxEventBase('group_call_leave'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_call_end: object({ ...mailboxEventBase('group_call_end'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_call_state: object({ ...mailboxEventBase('group_call_state'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']), muted: boolean, camera: boolean, screen: boolean }, { ...groupCallPrivacyFields, ...mailboxImportedFields }),
  group_bootstrap_announce: object({ ...mailboxEventBase('group_bootstrap_announce'), bootstrapPubkey: hex(64), bootstrapKemPublicKey: base64(4096), bootstrapCapability: schema.string({ minimum: 43, maximum: 43 }), bootstrapCapabilityId: brands.CapabilityId, bootstrapAbusePolicy: BootstrapAbusePolicySchema, bootstrapRelays: stringArray(8, 4096), inviteCreatedAt: nonNegativeInteger, inviteExpiresAt: nonNegativeInteger }, { bootstrapKemPrivateKey: brands.VaultHandle, bootstrapKemPrivateKeyWrapped: dataValue, ...mailboxImportedFields }),
  group_governance_proposal: object({ ...mailboxEventBase('group_governance_proposal'), governance: GovernanceProposalSchema }, mailboxImportedFields),
  group_governance_vote: object({ ...mailboxEventBase('group_governance_vote'), governance: GovernanceVoteSchema }, mailboxImportedFields),
  group_governance_commit: object({ ...mailboxEventBase('group_governance_commit'), governance: GovernanceCommitSchema }, mailboxImportedFields)
})

export const MailboxEventInputSchema = schema.discriminatedUnion('kind', {
  message: object({ kind: schema.literal('message'), text: schema.string({ minimum: 1, maximum: 16000 }) }, { replyTo: brands.MessageId, expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }) }),
  file: object({ kind: schema.literal('file'), filePath: brands.FileHandle }, { name: schema.string({ maximum: 180 }), mime: schema.string({ maximum: 128 }), expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  delete: object({ kind: schema.literal('delete'), targetId: brands.MessageId }, { deleteKind: schema.enum(['message', 'file']), expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  receipt: object({ kind: schema.literal('receipt'), targetId: brands.MessageId }, { status: schema.enum(['delivered', 'read']), expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_key: object({ kind: schema.literal('group_key'), groupSecret: schema.string({ minimum: 43, maximum: 43 }), keyVersion: schema.integer({ minimum: 2, maximum: 1_000_000 }), memberFingerprints: fingerprintArray(32) }, { removedFingerprint: optionalFingerprint, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_key_ack: object({ kind: schema.literal('group_key_ack'), keyVersion: schema.integer({ minimum: 2, maximum: 1_000_000 }) }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_removed: object({ kind: schema.literal('group_removed'), keyVersion: positiveInteger }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_routes: object({ kind: schema.literal('group_routes'), keyVersion: positiveInteger, routeVersion: positiveInteger, bundleId: brands.OfflineBundleId, members: schema.array(MailboxRouteMemberSchema, { minimum: 1, maximum: 32 }) }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_routes_ack: object({ kind: schema.literal('group_routes_ack'), keyVersion: positiveInteger, routeVersion: positiveInteger, bundleId: brands.OfflineBundleId }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_invite: object({ kind: schema.literal('group_call_invite'), callId: brands.InviteId, mode: schema.enum(['voice', 'video']), keyVersion: positiveInteger, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { mediaSuite: schema.string({ maximum: 64 }), mediaTypes: stringArray(16, 128), relaySetHash: base64(128), ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_presence: object({ kind: schema.literal('group_call_presence'), callId: brands.InviteId, mode: schema.enum(['voice', 'video']), keyVersion: positiveInteger, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { mediaSuite: schema.string({ maximum: 64 }), mediaTypes: stringArray(16, 128), relaySetHash: base64(128), ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_media_sender_key: object({ kind: schema.literal('group_media_sender_key'), callId: brands.InviteId, keyVersion: positiveInteger, transport: schema.literal('gpq-media-relay-v1'), senderKeyId: positiveInteger, senderKey: base64(128) }, { initial: boolean, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_signal: object({ kind: schema.literal('group_call_signal'), callId: brands.InviteId, targetFingerprint: brands.Fingerprint, signalType: schema.enum(['offer', 'answer', 'onion-route']), transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1']) }, { sdp: schema.string({ maximum: 128 * 1024 }), onionInvite: schema.string({ maximum: 65536 }), mediaTypes: stringArray(16, 128), ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_leave: object({ kind: schema.literal('group_call_leave'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_end: object({ kind: schema.literal('group_call_end'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']) }, { ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_call_state: object({ kind: schema.literal('group_call_state'), callId: brands.InviteId, transport: schema.enum(['direct-webrtc-mesh-v1', 'tor-onion-mesh-v1', 'nostr-dht-stream-v1', 'gpq-media-relay-v1']), muted: boolean, camera: boolean, screen: boolean }, { relay: schema.string({ maximum: 4096 }), sendLayer: schema.integer({ minimum: 0, maximum: 2 }), ...groupCallPrivacyFields, expiresSeconds: schema.integer({ minimum: 60, maximum: 86400 }) }),
  group_bootstrap_announce: object({ kind: schema.literal('group_bootstrap_announce'), bootstrapPubkey: hex(64), bootstrapKemPublicKey: base64(4096), bootstrapKemPrivateKey: brands.VaultHandle, bootstrapCapability: schema.string({ minimum: 43, maximum: 43 }), bootstrapCapabilityId: brands.CapabilityId, bootstrapAbusePolicy: BootstrapAbusePolicySchema, bootstrapRelays: stringArray(8, 4096), inviteCreatedAt: nonNegativeInteger, inviteExpiresAt: nonNegativeInteger }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }) }),
  group_governance_proposal: object({ kind: schema.literal('group_governance_proposal'), governance: GovernanceProposalSchema }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }) }),
  group_governance_vote: object({ kind: schema.literal('group_governance_vote'), governance: GovernanceVoteSchema }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }) }),
  group_governance_commit: object({ kind: schema.literal('group_governance_commit'), governance: GovernanceCommitSchema }, { expiresSeconds: schema.integer({ minimum: 60, maximum: 2_592_000 }) })
})

export const MailboxIdentitySchema = object({
  groupSecret: brands.VaultHandle,
  groupRoutingSecret: brands.VaultHandle,
  topic: hex(64),
  nostrPubkey: hex(64),
  magnetDht: schema.string({ maximum: 4096 })
})

const MailboxTransportPublishSchema = object({}, {
  eventId: schema.string({ maximum: 192 }),
  topic: schema.string({ maximum: 128 }),
  accepted: schema.array(schema.string({ maximum: 4096 }), { maximum: 16 }),
  failed: nonNegativeInteger,
  magnet: schema.string({ maximum: 4096 }),
  sequence: nonNegativeInteger,
  expiresAt: timestampValue,
  chunks: nonNegativeInteger,
  published: nonNegativeInteger
})

const MailboxPublicIdentitySchema = object({}, {
  nostrPubkey: hex(64),
  rendezvousSecret: schema.string({ maximum: 4096 }),
  magnetDht: schema.string({ maximum: 4096 }),
  multicastNostrPubkey: hex(64),
  multicastMagnetDht: schema.string({ maximum: 4096 })
})

const MailboxEventPublishResultSchema = object({
  event: MailboxEventSchema,
  nostr: schema.nullable(MailboxTransportPublishSchema),
  dht: schema.nullable(MailboxTransportPublishSchema),
  fullData: object({ nostr: schema.nullable(MailboxTransportPublishSchema), dht: schema.nullable(MailboxTransportPublishSchema) }),
  publicIdentity: MailboxPublicIdentitySchema,
  errors: stringArray(32, 1024)
})

const DataFramePublishResultSchema = object({
  nostr: schema.nullable(MailboxTransportPublishSchema),
  dht: schema.nullable(MailboxTransportPublishSchema),
  errors: stringArray(32, 1024)
}, { multicast: dataValue })

export const MailboxPublishResultSchema = schema.union([MailboxEventPublishResultSchema, DataFramePublishResultSchema])

const DataFrameSchema = object({
  channelId: schema.string({ maximum: 256 }),
  sequence: nonNegativeInteger,
  payloadBase64: base64(2 * 1024 * 1024),
  final: boolean
}, {
  metadata: dataValue,
  createdAt: timestampValue,
  expiresAt: timestampValue,
  transport: schema.enum(['nostr', 'dht'])
})

const MailboxEventSyncResultSchema = object({
  events: schema.array(MailboxEventSchema, { maximum: 512 }),
  errors: stringArray(64, 1024)
}, {
  transportsResponded: nonNegativeInteger,
  membersChecked: nonNegativeInteger,
  multicast: dataValue
})

const DataFrameSyncResultSchema = object({
  frames: schema.array(DataFrameSchema, { maximum: 4096 }),
  errors: stringArray(64, 1024)
}, {
  forwardedFrames: nonNegativeInteger,
  multicast: dataValue
})

export const MailboxSyncResultSchema = schema.union([MailboxEventSyncResultSchema, DataFrameSyncResultSchema])

export const OfflineBundleSchema = object({
  version: schema.integer({ minimum: 1, maximum: 2 }),
  bundleId: brands.OfflineBundleId,
  recipientFingerprint: brands.Fingerprint,
  senderFingerprint: brands.Fingerprint,
  createdAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger,
  nonce: base64(128),
  ciphertext: base64(8 * 1024 * 1024),
  tag: base64(128),
  replayId: schema.string({ maximum: 128 })
}, {
  groupId: optionalGroupId,
  routes: schema.array(TransferRouteSchema, { maximum: 32 }),
  metadata: dataValue
})

export const OfflineAcknowledgementSchema = object({
  version: schema.literal(1),
  bundleId: brands.OfflineBundleId,
  kind: schema.enum(['ack', 'revoke']),
  createdAt: nonNegativeInteger,
  nonce: base64(128),
  tag: base64(128)
}, {
  reason: schema.string({ maximum: 512 }),
  senderFingerprint: optionalFingerprint
})

export const MediaCallIdSchema = schema.string({ minimum: 36, maximum: 36, pattern: /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/i })
export const LocalLinkIdSchema = schema.string({ minimum: 36, maximum: 36, pattern: /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/ })
const onionMediaType = schema.string({ minimum: 1, maximum: 96, pattern: /^(?:audio|video)\/(?:webm|ogg)(?:;codecs=[A-Za-z0-9._,+-]+)?$/ })

export const MediaSignalSchema = schema.discriminatedUnion('type', {
  'call-invite': object({ type: schema.literal('call-invite'), callId: MediaCallIdSchema, mode: schema.enum(['voice', 'video']), transport: schema.enum(['direct-webrtc', 'onion-media-v1']), mediaSuite: schema.enum(['GPQ-Media/2', 'GPQ-AEAD/3']) }, { onionMediaTypes: schema.array(onionMediaType, { minimum: 1, maximum: 16 }) }),
  'call-accept': object({ type: schema.literal('call-accept'), callId: MediaCallIdSchema, mode: schema.enum(['voice', 'video']), transport: schema.enum(['direct-webrtc', 'onion-media-v1']), mediaSuite: schema.enum(['GPQ-Media/2', 'GPQ-AEAD/3']) }, { onionMediaTypes: schema.array(onionMediaType, { minimum: 1, maximum: 16 }) }),
  'call-reject': object({ type: schema.literal('call-reject'), callId: MediaCallIdSchema, transport: schema.enum(['direct-webrtc', 'onion-media-v1']) }, { reason: schema.string({ maximum: 256 }) }),
  'call-end': object({ type: schema.literal('call-end'), callId: MediaCallIdSchema, transport: schema.enum(['direct-webrtc', 'onion-media-v1']) }, { reason: schema.string({ maximum: 512 }) }),
  'rtc-description': object({ type: schema.literal('rtc-description'), callId: MediaCallIdSchema, transport: schema.literal('direct-webrtc'), description: object({ type: schema.enum(['offer', 'answer']), sdp: schema.string({ minimum: 1, maximum: 49152 }) }) }),
  'rtc-candidate': object({ type: schema.literal('rtc-candidate'), callId: MediaCallIdSchema, transport: schema.literal('direct-webrtc'), candidate: object({ candidate: schema.string({ minimum: 1, maximum: 8192 }) }, { sdpMid: schema.nullable(schema.string({ maximum: 256 })), sdpMLineIndex: schema.nullable(schema.integer({ minimum: 0, maximum: 128 })), usernameFragment: schema.nullable(schema.string({ maximum: 512 })) }) }),
  'media-state': object({ type: schema.literal('media-state'), callId: MediaCallIdSchema, transport: schema.enum(['direct-webrtc', 'onion-media-v1']), camera: boolean }, { muted: boolean, screen: boolean }),
  'quality-state': object({ type: schema.literal('quality-state'), callId: MediaCallIdSchema, transport: schema.literal('direct-webrtc'), packetLoss: schema.number({ minimum: 0, maximum: 100 }), rtt: schema.number({ minimum: 0, maximum: 120000 }), adaptive: boolean }),
  'screen-state': object({ type: schema.literal('screen-state'), callId: MediaCallIdSchema, transport: schema.enum(['direct-webrtc', 'onion-media-v1']), sharing: boolean }, { paused: boolean, quality: schema.enum(['data-saver', 'auto', 'balanced', 'high']), frameRate: schema.integer({ minimum: 1, maximum: 120 }) })
})

export const MediaPacketSchema = object({
  version: schema.integer({ minimum: 1, maximum: 2 }),
  callId: schema.string({ maximum: 128 }),
  kind: schema.enum(['audio', 'video', 'screen', 'control']),
  layer: schema.integer({ minimum: 0, maximum: 2 }),
  streamId: schema.string({ maximum: 256 }),
  sequence: nonNegativeInteger,
  timestamp: nonNegativeInteger,
  payload: schema.union([schema.bytes({ maximum: 12 * 1024 * 1024 }), base64(16 * 1024 * 1024)])
}, {
  mime: schema.string({ maximum: 128 }),
  start: boolean,
  final: boolean,
  durationMs: schema.integer({ minimum: 0, maximum: 60000 }),
  senderId: schema.string({ maximum: 128 }),
  relayId: brands.RelayId,
  redundantSequence: schema.integer({ minimum: -1, maximum: 0xffffffff }),
  metadata: dataValue
})

export const MediaRelayStatusSchema = object({
  protocol: schema.literal('GPQ-MediaRelay/2'),
  state: schema.enum(['idle', 'connecting', 'connected']),
  primary: schema.string({ maximum: 4096 }),
  configured: stringArray(4, 4096),
  connected: stringArray(4, 4096),
  bytesSent: byteCount,
  bytesReceived: byteCount,
  packetsSent: nonNegativeInteger,
  packetsReceived: nonNegativeInteger,
  droppedPackets: nonNegativeInteger,
  failovers: nonNegativeInteger,
  lastError: schema.string({ maximum: 512 }),
  connectedAt: nonNegativeInteger,
  receiver: schema.string({ maximum: 4096 }),
  privacyMode: schema.enum(['off', 'fixed-batch']),
  relayMode: schema.enum(['off', 'one-relay', 'split-trust']),
  recordBytes: nonNegativeInteger,
  intervalMs: nonNegativeInteger,
  batchSlots: nonNegativeInteger,
  failoverAt: nonNegativeInteger
})

export const TorControlOptionsSchema = object({}, {
  host: schema.string({ maximum: 512 }),
  port: schema.integer({ minimum: 1, maximum: 65535 }),
  cookiePath: optionalFileHandle,
  password: schema.string({ maximum: 4096 }),
  timeoutMs: schema.integer({ minimum: 100, maximum: 120000 }),
  virtualPort: schema.integer({ minimum: 1, maximum: 65535 }),
  localPort: schema.integer({ minimum: 1, maximum: 65535 })
})

export const TorRuntimeStatusSchema = object({}, {
  state: schema.enum(['idle', 'missing', 'discovering', 'installed', 'located', 'not-installed', 'installing', 'repairing', 'downloading', 'verifying', 'extracting', 'configuring', 'starting', 'ready', 'running', 'stopping', 'stopped', 'crashed', 'failed']),
  installed: boolean,
  running: boolean,
  managed: boolean,
  progress: finiteNumber,
  binaryPath: optionalFileHandle,
  dataDirectory: optionalDirectoryHandle,
  socksHost: schema.string({ maximum: 512 }),
  socksPort: schema.integer({ minimum: 1, maximum: 65535 }),
  controlHost: schema.string({ maximum: 512 }),
  controlPort: schema.integer({ minimum: 1, maximum: 65535 }),
  cookiePath: optionalFileHandle,
  torrcPath: optionalFileHandle,
  version: schema.string({ maximum: 128 }),
  pid: nonNegativeInteger,
  detail: schema.string({ maximum: 4096 }),
  error: schema.string({ maximum: 4096 }),
  updatedAt: timestampValue,
  preferences: dataValue,
  discovered: schema.array(object({
    path: optionalFileHandle,
    version: schema.string({ maximum: 128 }),
    source: schema.string({ maximum: 256 }),
    managed: boolean,
    usable: boolean
  }, { error: schema.string({ maximum: 1024 }) }), { maximum: 24 }),
  sourceUrl: schema.string({ maximum: 4096 }),
  downloadRoute: schema.enum(['tor', 'bootstrap-direct']),
  repaired: boolean,
  downloaded: boolean,
  signatureFingerprint: schema.string({ maximum: 128 }),
  socksLatencyMs: nonNegativeInteger
})

export const OnionStatusSchema = object({}, {
  configured: boolean,
  active: boolean,
  onionAddress: schema.string({ maximum: 128 }),
  serviceId: schema.string({ maximum: 128 }),
  virtualPort: schema.integer({ minimum: 1, maximum: 65535 }),
  localPort: schema.integer({ minimum: 1, maximum: 65535 }),
  keyType: schema.string({ maximum: 64 }),
  error: schema.string({ maximum: 1024 }),
  runtime: TorRuntimeStatusSchema,
  restored: boolean,
  createdAt: timestampValue
})

export const RecoveryCodeSchema = schema.string({ minimum: 8, maximum: 128, pattern: /^[A-Za-z0-9-]+$/ })
export const RecoveryMetadataSchema = object({
  recoveryId: schema.string({ minimum: 8, maximum: 128 }),
  createdAt: isoDate
}, {
  version: schema.integer({ minimum: 1, maximum: 2 }),
  fingerprint: optionalFingerprint,
  contacts: nonNegativeInteger,
  groups: nonNegativeInteger,
  includesRecoveryCodes: boolean
})

export const RecoveryResultSchema = object({
  ok: boolean
}, {
  file: brands.FileHandle,
  path: brands.FileHandle,
  metadata: RecoveryMetadataSchema,
  recoveryId: schema.string({ maximum: 128 }),
  recoveryCodes: schema.array(RecoveryCodeSchema, { maximum: 64 }),
  verified: boolean,
  imported: boolean,
  contacts: nonNegativeInteger,
  groups: nonNegativeInteger,
  fingerprint: optionalFingerprint,
  networkMode: schema.enum(['paused', 'tor', 'direct'])
})

export const PreferencesSchema = object({}, {
  audioinput: schema.string({ maximum: 512 }), videoinput: schema.string({ maximum: 512 }), audiooutput: schema.string({ maximum: 512 }),
  outputVolume: finiteNumber, microphoneVolume: finiteNumber, pushToTalk: boolean, pushToTalkKey: schema.string({ maximum: 64 }),
  voiceActivation: boolean, voiceActivationThreshold: finiteNumber, voiceActivationHangoverMs: nonNegativeInteger,
  callQuality: schema.string({ maximum: 64 }), groupMediaTransport: schema.string({ maximum: 64 }), mediaRelayUrls: stringArray(16, 4096),
  screenQuality: schema.string({ maximum: 64 }), screenFrameRate: nonNegativeInteger, screenCursor: schema.string({ maximum: 64 }),
  shareSystemAudio: boolean, preferHardwareMedia: boolean, videoCodec: schema.string({ maximum: 64 }), screenContentMode: schema.string({ maximum: 64 }),
  onboardingComplete: boolean, username: schema.string({ maximum: 64 }), screenCaptureProtection: boolean,
  onionAddress: schema.string({ maximum: 128 }), nostrRelays: stringArray(16, 4096), magnetDht: schema.string({ maximum: 4096 }),
  trafficCamouflage: schema.string({ maximum: 64 }), highPrivacyRecordBytes: nonNegativeInteger, highPrivacyIntervalMs: nonNegativeInteger, highPrivacyGroupCalls: boolean, highPrivacyGroupEpochMs: nonNegativeInteger, highPrivacyGroupStopPaddingEpochs: nonNegativeInteger, highPrivacyGroupRelayMode: schema.string({ maximum: 32 }), highPrivacyGroupBatchSlots: nonNegativeInteger, highPrivacyGroupIdentifierEpochs: nonNegativeInteger,
  highPrivacyMaxDeliveryDelayMs: nonNegativeInteger, highPrivacyFilePaddingRecords: nonNegativeInteger,
  highPrivacyStartPaddingRecords: nonNegativeInteger, highPrivacyStopPaddingRecords: nonNegativeInteger,
  networkPrivacyContinuousTest: boolean, networkPrivacyTestIntervalSeconds: nonNegativeInteger,
  networkMode: schema.enum(['tor', 'paused', 'direct']), torOnly: boolean, directNetworkConsent: boolean,
  torSocksHost: schema.string({ maximum: 512 }), torSocksPort: schema.integer({ minimum: 1, maximum: 65535 }),
  torControlHost: schema.string({ maximum: 512 }), torControlPort: schema.integer({ minimum: 1, maximum: 65535 }), torControlCookiePath: optionalFileHandle,
  torBinaryPath: optionalFileHandle, torRuntimeManaged: boolean, torRuntimeAutoStart: boolean,
  onionVirtualPort: schema.integer({ minimum: 1, maximum: 65535 }), onionLocalPort: schema.integer({ minimum: 1, maximum: 65535 }), onionAutoStart: boolean,
  uploadLimitKbps: nonNegativeInteger, downloadLimitKbps: nonNegativeInteger, concurrentTransfers: schema.integer({ minimum: 1, maximum: 64 }),
  defenderMode: schema.string({ maximum: 64 }), theme: schema.string({ maximum: 64 }), density: schema.string({ maximum: 64 }), fontScale: finiteNumber,
  reducedMotion: boolean, highContrast: boolean, colorBlindMode: boolean, underlineLinks: boolean,
  readReceipts: boolean, typingIndicators: boolean, emojiSkinTone: schema.string({ maximum: 32 }), recentEmoji: stringArray(128, 64),
  serviceProfiles: schema.array(dataValue, { maximum: 256 }), receiveDirectory: optionalDirectoryHandle, receiveDirectoryLabel: schema.string({ maximum: 512 })
})

export const NativeSessionSummarySchema = object({
  nativeSessionId: brands.NativeSessionId,
  label: schema.string({ maximum: 80 }),
  expectedFingerprint: optionalFingerprint,
  ready: boolean,
  closed: boolean
})

export const NativeSettingsSchema = object({}, {
  displayName: schema.string({ maximum: 64 }),
  receiveDirectory: optionalDirectoryHandle,
  shareDisplayName: boolean,
  uploadLimitKbps: byteCount,
  downloadLimitKbps: byteCount,
  concurrentTransfers: schema.integer({ minimum: 1, maximum: 64 }),
  keyRotationHours: schema.integer({ minimum: 1, maximum: 24 }),
  torOnly: boolean,
  torSocksHost: schema.string({ maximum: 512 }),
  torSocksPort: schema.integer({ minimum: 1, maximum: 65535 }),
  trafficCamouflage: schema.string({ maximum: 64 }),
  highPrivacyRecordBytes: nonNegativeInteger,
  highPrivacyIntervalMs: nonNegativeInteger,
  highPrivacyGroupCalls: boolean,
  highPrivacyGroupEpochMs: nonNegativeInteger,
  highPrivacyGroupStopPaddingEpochs: nonNegativeInteger,
  highPrivacyGroupRelayMode: schema.string({ maximum: 32 }),
  highPrivacyGroupBatchSlots: nonNegativeInteger,
  highPrivacyGroupIdentifierEpochs: nonNegativeInteger,
  highPrivacyMaxDeliveryDelayMs: nonNegativeInteger,
  highPrivacyFilePaddingRecords: nonNegativeInteger,
  highPrivacyStartPaddingRecords: nonNegativeInteger,
  highPrivacyStopPaddingRecords: nonNegativeInteger,
  serviceProfiles: schema.array(dataValue, { maximum: 256 }),
  receiveDirectoryLabel: schema.string({ maximum: 512 })
})

export const NativeIdentitySchema = object({}, {
  available: boolean,
  algorithm: schema.string({ maximum: 128 }),
  fingerprint: optionalFingerprint,
  publicKey: base64(32768),
  peerFingerprint: optionalFingerprint,
  peerSignatureValid: boolean,
  peerTrusted: boolean,
  label: schema.string({ maximum: 128 }),
  firstSeen: schema.string({ maximum: 64 }),
  lastSeen: schema.string({ maximum: 64 }),
  createdAt: isoDate
})

export const VerificationSchema = object({
  localVerified: boolean,
  peerVerified: boolean,
  readyToContinue: boolean
}, {
  safetyCode: schema.string({ maximum: 256 }),
  sessionBinding: schema.string({ maximum: 512 })
})

export const SecureVaultStatusSchema = object({
  version: schema.literal(2),
  initialized: boolean,
  processHardened: boolean,
  allMemoryLocked: boolean,
  entries: nonNegativeInteger,
  persistentEntries: nonNegativeInteger,
  antiRollbackValues: nonNegativeInteger,
  purposes: schema.record(nonNegativeInteger, { maximumProperties: 128, keyPattern: /^[a-z0-9][a-z0-9-]{0,63}$/ })
}, {
  brokerProcess: boolean,
  authenticatedIpc: boolean,
  requestLimitPerMinute: nonNegativeInteger,
  stateProtectionLimitPerMinute: nonNegativeInteger,
  ratchetCheckpointLimitPerMinute: nonNegativeInteger,
  maximumFrameBytes: nonNegativeInteger,
  sandbox: dataValue
})

export const KeyRotationStateSchema = object({
  hours: schema.integer({ minimum: 1, maximum: 24 }),
  nextRotationAt: schema.string({ maximum: 32, pattern: /^\d+$/ }),
  proposalActive: boolean,
  awaitingConfirmation: boolean
}, {
  proposalId: schema.string({ maximum: 192 }),
  proposalHours: schema.integer({ minimum: 1, maximum: 24 }),
  proposalOutgoing: boolean,
  status: schema.string({ maximum: 512 })
})

export const NativeDiagnosticsSchema = object({
  secure: boolean,
  role: schema.enum(['host', 'joiner', 'none']),
  transport: schema.enum(['tor-onion-tcp', 'direct-webrtc']),
  dataChannelOpen: boolean,
  bufferedAmount: schema.string({ maximum: 32, pattern: /^\d+$/ }),
  remoteDescriptionApplied: boolean,
  rttMs: schema.string({ maximum: 32, pattern: /^-?\d+$/ }),
  callActive: boolean,
  onionMedia: schema.enum(['available', 'unavailable']),
  onionMultiplex: boolean,
  onionMediaStreams: nonNegativeInteger,
  peerIdentityValid: boolean,
  peerTrusted: boolean,
  metadataPrivacy: object({
    enabled: boolean,
    profile: schema.string({ maximum: 64 }),
    recordBytes: nonNegativeInteger,
    intervalMs: nonNegativeInteger,
    constantRateMbpsPerDirection: finiteNumber,
    maximumDeliveryDelayMs: nonNegativeInteger,
    queuedRecords: nonNegativeInteger,
    queuedBytes: schema.string({ maximum: 32, pattern: /^\d+$/ }),
    typingAndReceiptsBatched: boolean,
    fileCompletionPadding: boolean,
    voiceSilencePadding: boolean
  }),
  keyRotation: KeyRotationStateSchema,
  crypto: dataValue
}, {
  asynchronousRatchet: dataValue,
  handshakeError: schema.string({ maximum: 512 }),
  gatheringComplete: boolean,
  localDescriptionAvailable: boolean,
  localCandidateCount: nonNegativeInteger
})

export const NativeStateSchema = object({
  settings: NativeSettingsSchema,
  secureVault: SecureVaultStatusSchema,
  status: schema.string({ maximum: 512 }),
  secure: boolean,
  safetyCode: schema.string({ maximum: 256 }),
  sessionBinding: schema.string({ maximum: 512 }),
  peerName: schema.string({ maximum: 128 }),
  identity: NativeIdentitySchema,
  trustedPeers: schema.array(NativeIdentitySchema, { maximum: 1024 }),
  keyRotation: KeyRotationStateSchema,
  diagnostics: NativeDiagnosticsSchema,
  localVerified: boolean,
  peerVerified: boolean,
  readyToContinue: boolean
})

const collaborationEndpoints = ContactEndpointsInputSchema
const collaborationGroupMember = object({
  fingerprint: optionalFingerprint,
  approved: boolean
}, {
  username: schema.string({ maximum: 20 }),
  endpoints: collaborationEndpoints,
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 }),
  addedAt: isoDate,
  securityPolicy: ConversationPolicySchema
})
const collaborationDeletionOperation = schema.discriminatedUnion('kind', Object.fromEntries(
  ['delete_message', 'delete_file', 'delete_all_messages', 'delete_all_files', 'delete_all'].map(kind => [kind, object({
    id: brands.InviteId,
    kind: schema.literal(kind),
    createdAt: isoDate,
    ...(kind === 'delete_message' || kind === 'delete_file' ? { targetId: brands.MessageId } : {}),
    ...(kind === 'delete_file' ? { transferId: brands.TransferId } : {})
  })])
))
const collaborationHistoryItem = schema.discriminatedUnion('kind', {
  message: object({
    kind: schema.literal('message'),
    id: brands.MessageId,
    direction: schema.enum(['incoming', 'outgoing']),
    text: schema.string({ maximum: 16000 }),
    sentAt: timestampValue
  }, {
    replyTo: schema.union([schema.literal(''), brands.MessageId]),
    editedAt: timestampValue,
    reactions: dataValue,
    expiresAt: timestampValue
  }),
  fileOffer: object({
    kind: schema.literal('fileOffer'),
    id: schema.string({ maximum: 256 }),
    transferId: brands.TransferId,
    direction: schema.enum(['incoming', 'outgoing']),
    name: schema.string({ maximum: 720 }),
    size: byteCount,
    sentAt: timestampValue
  }, {
    historyOnly: boolean,
    mime: schema.string({ maximum: 128 }),
    sha256: hex(64)
  })
})
const collaborationGroupOptional = {
  groupName: schema.string({ maximum: 64 }),
  ownerFingerprint: optionalFingerprint,
  inviterFingerprint: optionalFingerprint,
  inviterMailboxNostrPubkey: hex(64),
  inviterMailboxMagnetDht: schema.string({ maximum: 4096 }),
  accepted: boolean,
  endpoints: collaborationEndpoints,
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 }),
  mailboxTopic: hex(64),
  mailboxKeyVersion: schema.integer({ minimum: 1, maximum: 1_000_000 }),
  bootstrapEnabled: boolean,
  bootstrapKemPublicKey: base64(4096),
  bootstrapCapability: schema.string({ maximum: 128 }),
  bootstrapCapabilityId: optionalCapabilityId,
  bootstrapAbusePolicy: BootstrapAbusePolicySchema,
  bootstrapRelays: stringArray(8, 4096),
  bootstrapInviteCreatedAt: nonNegativeInteger,
  bootstrapInviteExpiresAt: nonNegativeInteger,
  governanceEpoch: schema.integer({ minimum: 0, maximum: 1_000_000 }),
  governanceStateHash: hex(64),
  governanceCommits: schema.array(GovernanceCommitSchema, { maximum: 8 }),
  admissionCommit: schema.union([object(), GovernanceCommitSchema]),
  governanceProposal: GovernanceProposalSchema,
  governanceVote: GovernanceVoteSchema,
  members: schema.array(collaborationGroupMember, { maximum: 32 })
}
const collaborationGroupIntroOptional = {
  ...collaborationGroupOptional,
  bootstrapKemPrivateKey: optionalVaultHandle
}
let transparencyDataValue
const transparencyDataScalar = schema.union([
  nullValue,
  boolean,
  finiteNumber,
  schema.string({ maximum: 65536 }),
  schema.bigint({}),
  schema.bytes({ maximum: 8 * 1024 * 1024 })
])
transparencyDataValue = schema.lazy(() => schema.union([
  transparencyDataScalar,
  schema.array(transparencyDataValue, { maximum: 4096 }),
  schema.record(transparencyDataValue, { maximumProperties: 4096, keyPattern: /^[^\0]{1,256}$/ })
]))
export const TransparencyDataValueSchema = transparencyDataValue

export const TransparencyBundleSchema = object({
  protocol: schema.string({ minimum: 1, maximum: 128 }),
  historyTail: schema.array(transparencyDataValue, { maximum: 16 }),
  presentedRoutes: collaborationEndpoints,
  claims: schema.array(object({
    identityFingerprint: brands.Fingerprint,
    sequence: nonNegativeInteger,
    recordHash: hex(64)
  }), { maximum: 64 }),
  witnessBundle: schema.nullable(transparencyDataValue)
})

const collaborationDefinitions = Object.freeze({
  contact_card: { required: { username: schema.string({ minimum: 1, maximum: 20, pattern: /^[A-Za-z0-9._]+$/ }) }, optional: {} },
  contact_consent: { required: { action: schema.enum(['request', 'accept', 'reject']), contactId: brands.ContactId, endpoints: collaborationEndpoints }, optional: {} },
  contact_route_proposal: { required: { proposalId: brands.InviteId, routeVersion: schema.integer({ minimum: 0, maximum: 1_000_000_000 }), endpoints: collaborationEndpoints }, optional: {} },
  contact_route_vote: { required: { proposalId: brands.InviteId, accepted: boolean, routeVersion: schema.integer({ minimum: 0, maximum: 1_000_000_000 }), endpoints: collaborationEndpoints }, optional: {} },
  identity_transparency: { required: TransparencyBundleSchema.required, optional: {} },
  history_snapshot: { required: { snapshotVersion: schema.literal(2), messages: schema.array(collaborationHistoryItem, { maximum: 500 }) }, optional: {} },
  security_policy_hello: { required: { protocolVersion: schema.integer({ minimum: 0, maximum: 999999 }), securityPolicy: ConversationPolicySchema }, optional: {} },
  group_invite: { required: { groupId: brands.GroupId }, optional: collaborationGroupOptional },
  group_vote: { required: { groupId: brands.GroupId }, optional: collaborationGroupOptional },
  group_intro: { required: { groupId: brands.GroupId, mailboxSecret: brands.VaultHandle, mailboxRoutingSecret: brands.VaultHandle }, optional: collaborationGroupIntroOptional },
  group_transport: { required: { groupId: brands.GroupId }, optional: collaborationGroupOptional },
  group_delete: { required: { groupId: brands.GroupId }, optional: collaborationGroupOptional },
  delete_message: { required: { targetId: brands.MessageId }, optional: {} },
  delete_file: { required: { targetId: brands.MessageId, transferId: brands.TransferId }, optional: {} },
  delete_all_messages: { required: {}, optional: {} },
  delete_all_files: { required: {}, optional: {} },
  delete_all: { required: {}, optional: {} },
  deletion_batch: { required: { operations: schema.array(collaborationDeletionOperation, { minimum: 1, maximum: 256 }) }, optional: {} },
  deletion_ack: { required: { ids: schema.array(brands.InviteId, { minimum: 1, maximum: 256 }) }, optional: {} }
})

function collaborationVariants(delivered) {
  return Object.fromEntries(Object.entries(collaborationDefinitions).map(([kind, definition]) => [kind, object(
    { kind: schema.literal(kind), ...definition.required, ...(delivered ? { direction: schema.enum(['incoming', 'outgoing']) } : {}) },
    { ...definition.optional, ...(delivered ? { sentAt: timestampValue } : {}) }
  )]))
}

export const CollaborationEventInputSchema = schema.discriminatedUnion('kind', collaborationVariants(false))
export const CollaborationEventSchema = schema.discriminatedUnion('kind', collaborationVariants(true))

export const ChatEventSchema = schema.discriminatedUnion('kind', {
  message: object({ kind: schema.literal('message'), id: brands.MessageId, text: schema.string({ maximum: 16000 }), sentAt: timestampValue, direction: schema.enum(['incoming', 'outgoing']) }, { replyTo: brands.MessageId, editedAt: timestampValue, reactions: dataValue, expiresAt: timestampValue }),
  edit: object({ kind: schema.literal('edit'), targetId: brands.MessageId, text: schema.string({ maximum: 16000 }), editedAt: timestampValue, direction: schema.enum(['incoming', 'outgoing']) }, {}),
  reaction: object({ kind: schema.literal('reaction'), targetId: brands.MessageId, emoji: schema.string({ maximum: 64 }), add: boolean, direction: schema.enum(['incoming', 'outgoing']) }, {}),
  typing: object({ kind: schema.literal('typing'), typing: boolean, direction: schema.enum(['incoming', 'outgoing']) }, {}),
  read: object({ kind: schema.literal('read'), messageId: brands.MessageId, direction: schema.enum(['incoming', 'outgoing']) }, {}),
  receipt: object({ kind: schema.literal('receipt'), targetId: brands.MessageId, status: schema.enum(['delivered', 'read']), direction: schema.enum(['incoming', 'outgoing']) }, {}),
  deletion: object({ kind: schema.literal('deletion'), targetId: brands.MessageId, direction: schema.enum(['incoming', 'outgoing']) }, { category: schema.enum(['messages', 'files', 'all']) }),
  ...CollaborationEventSchema.variants
})



export const TransferCheckpointSchema = object({
  id: schema.string({ maximum: 36, pattern: /^[0-9a-fA-F-]{36}$/ }),
  path: schema.union([brands.FileHandle, schema.literal('')]),
  fileName: schema.string({ maximum: 720 }),
  size: byteCount,
  modifiedAt: schema.string({ maximum: 32, pattern: /^\d+$/ }),
  sha256: hex(64),
  mime: schema.string({ maximum: 128 }),
  detectedType: schema.string({ maximum: 128 }),
  extension: schema.string({ maximum: 32 }),
  extensionMismatch: boolean,
  risk: schema.enum(['low', 'medium', 'high', 'unknown']),
  activeContent: boolean,
  kind: schema.enum(['file', 'voice']),
  status: schema.enum(['queued', 'hashing', 'offering', 'offered', 'waiting', 'active', 'transferring', 'paused', 'complete', 'failed', 'declined', 'peer-mismatch']),
  completed: byteCount,
  peerFingerprint: optionalFingerprint,
  createdAt: isoDate,
  error: schema.string({ maximum: 300 }),
  groupId: optionalGroupId,
  groupName: schema.string({ maximum: 64 }),
  fanoutId: schema.union([schema.literal(''), brands.TransferId]),
  fanoutRecipientCount: nonNegativeInteger,
  sending: boolean
})

export const RecoverySelectionSchema = object({
  path: brands.FileHandle,
  metadata: RecoveryMetadataSchema
})

export const RecoveryExportSchema = object({
  path: brands.FileHandle,
  recoveryId: schema.string({ minimum: 8, maximum: 128 }),
  createdAt: isoDate,
  metadata: RecoveryMetadataSchema,
  recoveryCodes: schema.array(RecoveryCodeSchema, { maximum: 64 }),
  verified: schema.literal(true)
})

export const RecoveryVerificationSchema = object({
  ok: schema.literal(true),
  metadata: RecoveryMetadataSchema,
  fingerprint: optionalFingerprint,
  contacts: nonNegativeInteger,
  groups: nonNegativeInteger,
  hasOnionIdentity: boolean,
  hasRendezvousIdentity: boolean
})

export const RecoveryImportSchema = object({
  ok: schema.literal(true),
  metadata: RecoveryMetadataSchema,
  fingerprint: optionalFingerprint,
  contacts: nonNegativeInteger,
  groups: nonNegativeInteger,
  networkMode: schema.literal('paused'),
  reloadRequired: schema.literal(true)
})

export const FileInspectionSchema = object({
  path: brands.FileHandle,
  fileName: schema.string({ maximum: 720 }),
  size: byteCount,
  modifiedAt: schema.string({ maximum: 32, pattern: /^\d+$/ }),
  sha256: hex(64),
  extension: schema.string({ maximum: 32 }),
  mime: schema.string({ maximum: 128 }),
  detectedType: schema.string({ maximum: 128 }),
  extensionMismatch: boolean,
  risk: schema.enum(['low', 'medium', 'high', 'unknown']),
  activeContent: boolean,
  warning: schema.string({ maximum: 1024 })
})

export const DefenderStatusSchema = object({
  available: boolean,
  reason: schema.string({ maximum: 1024 })
}, {
  checkedAt: nonNegativeInteger
})

export const DefenderScanResultSchema = object({
  scanned: schema.literal(true),
  clean: boolean,
  threat: boolean
})

export const SafeImageSchema = object({
  dataUrl: schema.string({ maximum: 48 * 1024 * 1024, pattern: /^data:image\/(?:png|jpeg|webp);base64,/ }),
  mime: schema.enum(['image/png', 'image/jpeg', 'image/webp']),
  width: positiveInteger,
  height: positiveInteger,
  size: positiveInteger
})

export const SanitizedImageSchema = object({
  path: brands.FileHandle,
  fileName: schema.string({ maximum: 720 }),
  mime: schema.enum(['image/png', 'image/jpeg', 'image/webp']),
  width: positiveInteger,
  height: positiveInteger,
  size: positiveInteger
})

export const VoiceClipSavedSchema = object({
  path: brands.FileHandle,
  fileName: schema.string({ maximum: 720 }),
  mime: schema.enum(['audio/webm', 'audio/ogg']),
  size: positiveInteger,
  durationMs: schema.integer({ minimum: 250, maximum: 600000 })
})

export const VoiceClipLoadedSchema = object({
  dataUrl: schema.string({ maximum: 96 * 1024 * 1024, pattern: /^data:audio\/(?:webm|ogg);base64,/ }),
  mime: schema.enum(['audio/webm', 'audio/ogg']),
  size: positiveInteger
})

export const GpuDeviceSchema = object({
  active: boolean,
  vendorId: nonNegativeInteger,
  deviceId: nonNegativeInteger,
  vendor: schema.string({ maximum: 96 }),
  device: schema.string({ maximum: 128 })
})

export const MediaAccelerationSchema = object({
  zeroCopyRequested: boolean,
  gpuRasterizationRequested: boolean,
  gpuCompositing: schema.string({ maximum: 128 }),
  videoDecode: schema.string({ maximum: 128 }),
  videoEncode: schema.string({ maximum: 128 }),
  hardwareVideoDecodeAvailable: boolean,
  hardwareVideoEncodeAvailable: boolean,
  gpuCompositingAvailable: boolean,
  devices: schema.array(GpuDeviceSchema, { maximum: 4 })
})

export const DesktopSourceSchema = object({
  id: schema.string({ maximum: 1024 }),
  name: schema.string({ maximum: 1024 }),
  thumbnail: schema.string({ maximum: 2 * 1024 * 1024, pattern: /^data:image\/png;base64,/ }),
  icon: schema.string({ maximum: 2 * 1024 * 1024, pattern: /^(?:|data:image\/png;base64,)/ })
})

export const NetworkModeSchema = object({
  networkMode: schema.enum(['paused', 'tor', 'direct']),
  torOnly: boolean,
  directNetworkConsent: boolean
})

export const NetworkProbeSchema = object({
  status: schema.enum(['reachable', 'unreachable', 'blocked', 'disabled', 'not-run']),
  route: schema.enum(['direct', 'tor', 'paused', 'unknown']),
  latencyMs: nonNegativeInteger,
  detail: schema.string({ maximum: 400 })
}, {
  answerCount: nonNegativeInteger,
  host: schema.string({ maximum: 253 }),
  port: schema.integer({ minimum: 1, maximum: 65535 })
})

export const NetworkRouteStateSchema = object({
  channel: schema.enum(['chat', 'media']),
  transport: schema.enum(['paused', 'onion', 'nostr', 'dht', 'webrtc', 'lan', 'media-relay', 'unknown']),
  peer: schema.string({ maximum: 96 }),
  relay: schema.string({ maximum: 4096 }),
  throughTor: boolean,
  latencyMs: nonNegativeInteger,
  verifiedAt: nonNegativeInteger,
  lastSuccessfulAt: nonNegativeInteger,
  success: boolean,
  failoverReason: schema.string({ maximum: 240 })
})

export const NetworkLeakTestSchema = object({
  running: boolean,
  status: schema.enum(['never', 'running', 'passed', 'warning', 'failed', 'partial']),
  policyCompliant: boolean,
  lastRunAt: nonNegativeInteger,
  nextRunAt: nonNegativeInteger,
  tcp: schema.nullable(NetworkProbeSchema),
  dns: schema.nullable(NetworkProbeSchema),
  udp: schema.nullable(NetworkProbeSchema),
  summary: schema.string({ maximum: 1024 })
})

export const NetworkPrivacyStateSchema = object({
  version: schema.literal(1),
  updatedAt: nonNegativeInteger,
  networkMode: schema.enum(['paused', 'tor', 'direct']),
  activeTransport: schema.enum(['paused', 'onion', 'nostr', 'dht', 'webrtc', 'lan', 'media-relay', 'unknown']),
  trafficThroughTor: boolean,
  udpEnabled: boolean,
  coverTrafficProfile: schema.string({ maximum: 64 }),
  directExposureWarning: boolean,
  onionService: object({
    configured: boolean,
    active: boolean,
    onionAddress: schema.string({ maximum: 128 }),
    lastCheckedAt: nonNegativeInteger,
    detail: schema.string({ maximum: 400 })
  }),
  relayReachability: schema.array(object({
    kind: schema.enum(['nostr', 'media']),
    relay: schema.string({ maximum: 4096 }),
    reachable: boolean,
    latencyMs: nonNegativeInteger,
    lastCheckedAt: nonNegativeInteger,
    lastSuccessfulAt: nonNegativeInteger,
    throughTor: boolean,
    detail: schema.string({ maximum: 400 })
  }), { maximum: 12 }),
  dht: object({
    enabled: boolean,
    available: boolean,
    latencyMs: nonNegativeInteger,
    lastCheckedAt: nonNegativeInteger,
    detail: schema.string({ maximum: 400 })
  }),
  chatRoute: NetworkRouteStateSchema,
  mediaRoute: NetworkRouteStateSchema,
  leakTest: NetworkLeakTestSchema,
  continuousLeakTest: boolean,
  intervalMs: schema.integer({ minimum: 60000, maximum: 3600000 }),
  routeHistory: schema.array(NetworkRouteStateSchema, { maximum: 64 })
})

export const NetworkPrivacyDiagnosticRouteSchema = object({
  channel: schema.enum(['chat', 'media']),
  transport: schema.enum(['paused', 'onion', 'nostr', 'dht', 'webrtc', 'lan', 'media-relay', 'unknown']),
  throughTor: boolean,
  latencyMs: nonNegativeInteger,
  verifiedAt: nonNegativeInteger,
  lastSuccessfulAt: nonNegativeInteger,
  success: boolean,
  failoverRecorded: boolean
})

export const NetworkPrivacyDiagnosticsSchema = object({
  version: schema.literal(1),
  updatedAt: nonNegativeInteger,
  networkMode: schema.enum(['paused', 'tor', 'direct']),
  activeTransport: schema.enum(['paused', 'onion', 'nostr', 'dht', 'webrtc', 'lan', 'media-relay', 'unknown']),
  trafficThroughTor: boolean,
  udpEnabled: boolean,
  coverTrafficProfile: schema.string({ maximum: 64 }),
  directExposureWarning: boolean,
  onionService: object({
    configured: boolean,
    active: boolean,
    lastCheckedAt: nonNegativeInteger
  }),
  relayReachability: schema.array(object({
    kind: schema.enum(['nostr', 'media']),
    reachable: boolean,
    latencyMs: nonNegativeInteger,
    lastCheckedAt: nonNegativeInteger,
    lastSuccessfulAt: nonNegativeInteger,
    throughTor: boolean
  }), { maximum: 12 }),
  dht: object({
    enabled: boolean,
    available: boolean,
    latencyMs: nonNegativeInteger,
    lastCheckedAt: nonNegativeInteger,
    detail: schema.string({ maximum: 400 })
  }),
  chatRoute: NetworkPrivacyDiagnosticRouteSchema,
  mediaRoute: NetworkPrivacyDiagnosticRouteSchema,
  leakTest: NetworkLeakTestSchema,
  continuousLeakTest: boolean,
  intervalMs: schema.integer({ minimum: 60000, maximum: 3600000 }),
  routeHistory: schema.array(NetworkPrivacyDiagnosticRouteSchema, { maximum: 16 })
})

export const CompromiseModeStatusSchema = object({
  configured: boolean,
  locked: boolean,
  activatedAt: nonNegativeInteger,
  unlockedAt: nonNegativeInteger,
  failedAttempts: nonNegativeInteger,
  backoffUntil: nonNegativeInteger
})

export const PolicyEvaluationSchema = object({
  ok: boolean,
  policy: ConversationPolicySchema,
  violations: stringArray(32, 512),
  currentProtocolVersion: schema.integer({ minimum: 0, maximum: 999999 })
})

export const CountResultSchema = object({ deleted: nonNegativeInteger })
export const RouteAcknowledgementSchema = object({
  groupId: brands.GroupId,
  senderFingerprint: brands.Fingerprint,
  bundleId: brands.OfflineBundleId,
  routeVersion: positiveInteger,
  keyVersion: positiveInteger,
  acknowledgedAt: isoDate
})

export const VolatileHistoryMessageSchema = object({
  kind: schema.literal('message'),
  id: brands.MessageId,
  direction: schema.enum(['incoming', 'outgoing']),
  text: schema.string({ maximum: 16000 }),
  sentAt: isoDate,
  replyTo: schema.union([schema.literal(''), brands.MessageId])
}, { editedAt: isoDate })

export const VolatileHistoryFileSchema = object({
  kind: schema.literal('fileOffer'),
  id: schema.string({ maximum: 64, pattern: /^file-[0-9a-fA-F-]{36}$/ }),
  transferId: brands.TransferId,
  direction: schema.enum(['incoming', 'outgoing']),
  name: schema.string({ maximum: 1024 }),
  size: byteCount,
  sentAt: isoDate,
  historyOnly: schema.literal(true)
})

export const VolatileHistoryItemSchema = schema.discriminatedUnion('kind', {
  message: VolatileHistoryMessageSchema,
  fileOffer: VolatileHistoryFileSchema
})

export const VolatileHistoryMutationSchema = object({ items: nonNegativeInteger, bytes: nonNegativeInteger })
export const VolatileHistoryStatsSchema = object({
  conversations: nonNegativeInteger,
  items: nonNegativeInteger,
  bytes: nonNegativeInteger,
  storage: schema.literal('AES-256-GCM encrypted process memory only')
})

export const DeletionRecordSchema = object({
  id: brands.InviteId,
  peerFingerprint: brands.Fingerprint,
  kind: schema.enum(['delete_message', 'delete_file', 'delete_all_messages', 'delete_all_files', 'delete_all']),
  targetId: schema.union([schema.literal(''), brands.MessageId]),
  transferId: schema.union([schema.literal(''), brands.TransferId]),
  createdAt: isoDate,
  attempts: nonNegativeInteger,
  lastSentAt: isoDate
})

export const DeletionMutationSchema = object({ updated: nonNegativeInteger })
export const DeletionStatsSchema = object({
  pending: nonNegativeInteger,
  peers: nonNegativeInteger,
  storage: schema.string({ maximum: 128 })
})

export const ConnectivityTestSchema = object({
  ok: boolean,
  latencyMs: nonNegativeInteger,
  detail: schema.string({ maximum: 1024 })
}, {
  relay: schema.string({ maximum: 4096 }),
  host: schema.string({ maximum: 512 }),
  port: schema.integer({ minimum: 1, maximum: 65535 }),
  version: schema.string({ maximum: 128 }),
  processId: nonNegativeInteger,
  configFile: schema.string({ maximum: 4096 }),
  resolveOk: schema.nullable(boolean),
  resolveReplyCode: schema.nullable(schema.integer({ minimum: 0, maximum: 255 })),
  bootstrapPhase: schema.string({ maximum: 4096 }),
  bootstrapProgress: schema.nullable(schema.integer({ minimum: 0, maximum: 100 })),
  networkLiveness: schema.string({ maximum: 128 })
})

export const RendezvousIdentitySchema = object({
  nostrPubkey: hex(64),
  magnetDht: schema.string({ maximum: 4096 }),
  nostrTopic: hex(64),
  rendezvousSecret: schema.string({ minimum: 43, maximum: 44, pattern: /^[A-Za-z0-9_-]+$/ })
}, {
  createdAt: timestampValue,
  targeted: boolean
})

export const RendezvousPublishSchema = object({ ok: boolean }, {
  eventId: schema.string({ maximum: 192 }),
  relay: schema.string({ maximum: 4096 }),
  topic: schema.string({ maximum: 128 }),
  pubkey: hex(64),
  magnet: schema.string({ maximum: 4096 }),
  sequence: nonNegativeInteger,
  expiresAt: timestampValue,
  accepted: schema.array(schema.union([schema.string({ maximum: 4096 }), object({ relay: schema.string({ maximum: 4096 }), accepted: boolean, detail: shortText })]), { maximum: 16 }),
  failed: nonNegativeInteger,
  published: nonNegativeInteger,
  target: hex(64),
  chunks: nonNegativeInteger,
  nodes: nonNegativeInteger,
  minimumReplicas: nonNegativeInteger,
  acknowledgements: schema.array(nonNegativeInteger, { maximum: 256 })
})

export const RendezvousLookupSchema = object({}, {
  found: boolean,
  payload: dataValue,
  records: schema.array(dataValue, { maximum: 256 }),
  relay: schema.string({ maximum: 4096 }),
  topic: schema.string({ maximum: 128 }),
  magnet: schema.string({ maximum: 4096 }),
  sequence: nonNegativeInteger,
  transport: schema.enum(['nostr', 'dht', 'tor-onion-tcp']),
  version: schema.literal(2),
  inviteCode: schema.string({ maximum: 65536, pattern: /^GPQO[12]:[A-Za-z0-9_-]+$/ }),
  createdAt: timestampValue,
  expiresAt: timestampValue,
  authorFingerprint: schema.union([schema.literal(''), brands.Fingerprint]),
  targetFingerprint: schema.union([schema.literal(''), brands.Fingerprint]),
  eventId: hex(64),
  createdAtUnix: nonNegativeInteger,
  dhtTarget: hex(64),
  chunks: nonNegativeInteger
})

export const OfflinePendingSchema = object({
  items: schema.array(OfflineBundleSchema, { maximum: 4096 }),
  stats: object({ pending: nonNegativeInteger, acknowledged: nonNegativeInteger, revoked: nonNegativeInteger, expired: nonNegativeInteger })
})

export const BondedTransferKeySchema = schema.string({ minimum: 43, maximum: 44, pattern: /^[A-Za-z0-9_-]+$/ })
export const BondedTransferCreatedSchema = object({
  transferId: brands.TransferId,
  name: schema.string({ maximum: 720 }),
  mime: schema.string({ maximum: 128 }),
  size: byteCount,
  sha256: hex(64),
  pieceBytes: positiveInteger,
  pieceCount: nonNegativeInteger,
  progress: TransferProgressSchema
}, {
  createdAt: timestampValue,
  expiresAt: timestampValue,
  kind: schema.enum(['file', 'image', 'voice']),
  metadata: dataValue
})

export const BondedNextPieceSchema = object({
  assignment: schema.nullable(TransferAssignmentSchema),
  progress: TransferProgressSchema
}, { packet: TransferPiecePacketSchema })

export const BondedBeginSchema = object({ ok: schema.literal(true), transferId: brands.TransferId })
export const BondedAcceptSchema = object({
  accepted: boolean,
  index: nonNegativeInteger
}, {
  duplicate: boolean,
  completedPieces: nonNegativeInteger,
  totalPieces: nonNegativeInteger
})
export const BondedFinalizeSchema = object({ ok: schema.literal(true), path: brands.FileHandle })

export const GovernanceVerificationSchema = object({
  valid: boolean
}, {
  errors: stringArray(64, 1024),
  warnings: stringArray(64, 1024),
  proposal: GovernanceProposalSchema,
  vote: GovernanceVoteSchema,
  commit: GovernanceCommitSchema
})

export const MulticastTopologySchema = object({
  root: optionalFingerprint,
  fanout: schema.integer({ minimum: 2, maximum: 6 }),
  members: schema.array(brands.Fingerprint, { maximum: 512 }),
  edges: schema.array(object({ from: brands.Fingerprint, to: brands.Fingerprint }), { maximum: 4096 })
}, {
  levels: schema.array(schema.array(brands.Fingerprint, { maximum: 512 }), { maximum: 32 })
})

export const MediaRelaySendResultSchema = schema.union([
  object({ ok: schema.literal(true), relay: schema.string({ maximum: 4096 }), size: positiveInteger }),
  object({ ok: schema.literal(false), dropped: schema.literal(true), relay: schema.string({ maximum: 4096 }), size: positiveInteger })
])

export const BootstrapInviteSchema = object({
  version: schema.literal(4),
  suite: schema.string({ maximum: 128 }),
  kem: schema.literal('ML-KEM-768'),
  groupId: brands.GroupId,
  groupName: schema.string({ maximum: 64 }),
  bootstrapPubkey: hex(64),
  bootstrapKemPublicKey: base64(8192),
  capability: schema.string({ maximum: 128 }),
  capabilityId: brands.CapabilityId,
  abusePolicy: BootstrapAbusePolicySchema,
  relays: stringArray(8, 4096),
  createdAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger
})
const bootstrapInviteResultFields = {
  inviteCode: schema.string({ maximum: 65536 }),
  invite: BootstrapInviteSchema,
  group: GroupSchema
}
export const BootstrapInviteResultSchema = object(bootstrapInviteResultFields)
const bootstrapMailboxFields = {
  mailboxNostrPubkey: hex(64),
  mailboxMagnetDht: schema.string({ maximum: 4096 })
}
const bootstrapJoinRequestFields = {
  version: schema.literal(4),
  type: schema.literal('gpq-group-join-request-v4'),
  requestId: brands.InviteId,
  groupId: brands.GroupId,
  createdAt: nonNegativeInteger,
  expiresAt: nonNegativeInteger,
  replyPubkey: hex(64),
  replyKemPublicKey: base64(8192),
  applicant: object({
    ...bootstrapMailboxFields,
    fingerprint: brands.Fingerprint,
    username: schema.string({ maximum: 20 }),
    endpoints: object({
      onion: schema.string({ maximum: 255 }),
      nostrRelays: stringArray(8, 4096),
      nostrPubkey: hex(64),
      rendezvousSecret: schema.string({ maximum: 128 }),
      magnetDht: bootstrapMailboxFields.mailboxMagnetDht,
      googleStun: schema.string({ maximum: 512 })
    })
  })
}
const bootstrapProtection = {
  capabilityId: brands.CapabilityId,
  proofOfWorkDifficulty: schema.integer({ minimum: 0, maximum: 22 })
}
const bootstrapPublishFields = {
  eventId: hex(64),
  accepted: stringArray(16, 4096),
  failed: nonNegativeInteger
}
export const BootstrapPublishJoinResultSchema = object({
  ...bootstrapPublishFields,
  request: object(bootstrapJoinRequestFields),
  protection: object(bootstrapProtection),
  invite: BootstrapInviteSchema,
  replyPubkey: hex(64),
  replyKemPublicKey: base64(8192),
  replyKemPrivateKey: brands.VaultHandle,
  temporaryMailbox: object({
    nostrPubkey: bootstrapMailboxFields.mailboxNostrPubkey,
    magnetDht: bootstrapMailboxFields.mailboxMagnetDht
  })
})
export const BootstrapSyncRequestsResultSchema = object({
  requests: schema.array(object({
    ...bootstrapJoinRequestFields,
    ...bootstrapProtection,
    eventId: hex(64),
    relay: schema.string({ maximum: 4096 })
  }), { maximum: 256 }),
  respondingRelays: nonNegativeInteger,
  bootstrapPubkey: hex(64),
  consumedCapabilityId: optionalCapabilityId,
  consumedRequestId: uuid,
  abuseStats: BootstrapAbuseStatsSchema,
  group: GroupSchema,
  rotation: schema.nullable(BootstrapInviteResultSchema)
})
const bootstrapAdmissionFields = {
  version: schema.literal(4),
  type: schema.literal('gpq-group-admission-v4'),
  groupId: brands.GroupId,
  requestId: brands.InviteId,
  expiresAt: nonNegativeInteger,
  inviteCode: schema.string({ maximum: 65536, pattern: /^GPQO2:/ }),
  responderFingerprint: brands.Fingerprint,
  responderPubkey: hex(64),
  commit: GovernanceCommitSchema
}
export const BootstrapPublishAdmissionResultSchema = object({
  ...bootstrapPublishFields,
  payload: object(bootstrapAdmissionFields)
})
export const BootstrapSyncAdmissionsResultSchema = object({
  notices: schema.array(object({
    ...bootstrapAdmissionFields,
    eventId: hex(64),
    relay: schema.string({ maximum: 4096 })
  }), { maximum: 256 }),
  respondingRelays: nonNegativeInteger,
  invite: BootstrapInviteSchema,
  abuseStats: schema.nullable(BootstrapAbuseStatsSchema)
})

export const OnionGatewayStatusSchema = object({
  listening: boolean,
  host: schema.literal('127.1.0.1'),
  port: nonNegativeInteger,
  routes: nonNegativeInteger,
  connections: nonNegativeInteger,
  maximumRoutes: positiveInteger
})

export const DiagnosticEventSchema = object({
  timestamp: isoDate,
  kind: schema.string({ maximum: 80 }),
  details: dataValue
})

export const FilesystemCapabilityAuditSchema = object({
  timestamp: isoDate,
  capabilityId: schema.string({ maximum: 64 }),
  operation: schema.string({ maximum: 64 }),
  endpoint: schema.string({ maximum: 128 }),
  rendererId: nonNegativeInteger,
  kind: schema.enum(['file', 'directory', '']),
  right: schema.enum(['read', 'write', 'delete', 'scan', 'open', 'reveal', 'export', '']),
  remainingUses: nonNegativeInteger,
  outcome: schema.enum(['allowed', 'denied'])
})

export const DiagnosticsSummarySchema = object({
  backendReady: boolean,
  restartAttempts: nonNegativeInteger,
  networkMode: schema.enum(['paused', 'tor', 'direct']),
  nativeSessions: schema.array(NativeSessionSummarySchema, { maximum: 128 }),
  onionGateway: OnionGatewayStatusSchema,
  mediaRelay: MediaRelayStatusSchema,
  networkPrivacy: schema.nullable(NetworkPrivacyDiagnosticsSchema),
  filesystemCapabilities: schema.array(FilesystemCapabilityAuditSchema, { maximum: 200 }),
  events: schema.array(DiagnosticEventSchema, { maximum: 200 })
})

export const TorInstallResultSchema = object({}, {
  state: schema.string({ maximum: 64 }),
  installed: boolean,
  running: boolean,
  managed: boolean,
  progress: finiteNumber,
  detail: schema.string({ maximum: 4096 }),
  error: schema.string({ maximum: 4096 }),
  binaryPath: optionalFileHandle,
  dataDirectory: optionalDirectoryHandle,
  version: schema.string({ maximum: 128 }),
  pid: nonNegativeInteger,
  socksHost: schema.string({ maximum: 512 }),
  socksPort: schema.integer({ minimum: 1, maximum: 65535 }),
  controlHost: schema.string({ maximum: 512 }),
  controlPort: schema.integer({ minimum: 1, maximum: 65535 }),
  cookiePath: optionalFileHandle,
  torrcPath: optionalFileHandle,
  discovered: schema.array(object({
    path: optionalFileHandle,
    version: schema.string({ maximum: 128 }),
    source: schema.string({ maximum: 256 }),
    managed: boolean,
    usable: boolean
  }, { error: schema.string({ maximum: 1024 }) }), { maximum: 24 }),
  repaired: boolean,
  downloaded: boolean,
  sourceUrl: schema.string({ maximum: 4096 }),
  downloadRoute: schema.enum(['tor', 'bootstrap-direct']),
  signatureFingerprint: schema.string({ maximum: 128 }),
  socksLatencyMs: nonNegativeInteger,
  updatedAt: isoDate,
  preferences: PreferencesSchema
})

export const PrivacyDeleteResultSchema = object({ deleted: nonNegativeInteger }, {
  failed: nonNegativeInteger,
  paths: schema.array(brands.FileHandle, { maximum: 1024 })
})

export const ContentProtectionStatusSchema = object({ enabled: boolean })

export const OperationResultSchema = schema.union([
  nullValue,
  boolean,
  text,
  finiteNumber,
  schema.array(dataValue, { maximum: 4096 }),
  optionalObject({ ok: boolean, status: text, detail: text, error: text, value: dataValue, items: schema.array(dataValue, { maximum: 4096 }), stats: dataValue }, { maximumProperties: 16 })
])
