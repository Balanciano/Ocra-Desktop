import { brands, object, optionalObject, schema } from './schemas.mjs'
import {
  BondedAcceptSchema,
  BondedBeginSchema,
  BondedFinalizeSchema,
  BondedNextPieceSchema,
  BondedTransferCreatedSchema,
  BondedTransferKeySchema,
  BootstrapAbuseStatsSchema,
  BootstrapInviteResultSchema,
  BootstrapPublishAdmissionResultSchema,
  BootstrapPublishJoinResultSchema,
  BootstrapSyncAdmissionsResultSchema,
  BootstrapSyncRequestsResultSchema,
  CommonSchemas,
  CompromiseModeStatusSchema,
  ConnectivityTestSchema,
  ContactSchema,
  ContentProtectionStatusSchema,
  ConversationPolicySchema,
  CountResultSchema,
  DefenderScanResultSchema,
  DefenderStatusSchema,
  DesktopSourceSchema,
  DiagnosticsSummarySchema,
  FileInspectionSchema,
  GovernanceCommitSchema,
  GovernanceProposalSchema,
  GovernanceVoteSchema,
  GroupSchema,
  MailboxIdentitySchema,
  MailboxPublishResultSchema,
  MailboxSyncResultSchema,
  MediaAccelerationSchema,
  MediaRelaySendResultSchema,
  MediaRelayStatusSchema,
  MulticastTopologySchema,
  NativeSessionSummarySchema,
  NetworkModeSchema,
  NetworkPrivacyStateSchema,
  NetworkRouteStateSchema,
  OfflineAcknowledgementSchema,
  OfflineBundleSchema,
  OfflinePendingSchema,
  OnionStatusSchema,
  PolicyEvaluationSchema,
  PreferencesSchema,
  PrivacyDeleteResultSchema,
  RecoveryExportSchema,
  RecoveryImportSchema,
  RecoveryMetadataSchema,
  RecoverySelectionSchema,
  RecoveryVerificationSchema,
  RendezvousIdentitySchema,
  RendezvousLookupSchema,
  RendezvousPublishSchema,
  RouteAcknowledgementSchema,
  SafeImageSchema,
  SanitizedImageSchema,
  TorInstallResultSchema,
  TorRuntimeStatusSchema,
  TransferCheckpointSchema,
  TransferProgressSchema,
  VolatileHistoryItemSchema,
  VolatileHistoryMutationSchema,
  VolatileHistoryStatsSchema,
  DeletionRecordSchema,
  DeletionStatsSchema,
  VoiceClipLoadedSchema,
  VoiceClipSavedSchema,
  TransparencyBundleSchema,
  TransparencyDataValueSchema
} from './contracts.mjs'

const dataValue = CommonSchemas.dataValue
const boolean = schema.boolean
const nonNegativeInteger = CommonSchemas.nonNegativeInteger
const text = CommonSchemas.text
const stringArray = CommonSchemas.stringArray
const nullablePrivacy = schema.nullable(NetworkPrivacyStateSchema)
const fileHandleOrNull = schema.nullable(brands.FileHandle)
const directoryHandleOrNull = schema.nullable(brands.DirectoryHandle)
const recoverySelectionOrNull = schema.nullable(RecoverySelectionSchema)
const recoveryExportOrNull = schema.nullable(RecoveryExportSchema)
const mediaRelayStatusOrNull = schema.nullable(MediaRelayStatusSchema)
const torStatusOrNull = schema.nullable(TorRuntimeStatusSchema)
const groupOrNull = schema.nullable(GroupSchema)
const nullResponse = schema.null

const transparencyHash = schema.string({ maximum: 64, pattern: /^(?:|[0-9a-fA-F]{64})$/ })
const TransparencyLookupTagSchema = object({
  epoch: schema.string({ minimum: 1, maximum: 32 }),
  tag: transparencyHash
})
const TransparencyWitnessSchema = object({
  protocol: schema.string({ minimum: 1, maximum: 128 }),
  checkpointHash: transparencyHash,
  checkpointSequence: schema.integer({ minimum: 1, maximum: 1_000_000_000 }),
  subjectFingerprint: brands.Fingerprint,
  witnessFingerprint: brands.Fingerprint,
  witnessPublicKey: schema.string({ minimum: 1, maximum: 16384 }),
  algorithm: schema.string({ maximum: 64 }),
  observedAt: CommonSchemas.isoDate,
  signature: schema.string({ minimum: 1, maximum: 16384 }),
  attestationHash: transparencyHash
})
const TransparencyCheckpointSchema = object({
  protocol: schema.string({ minimum: 1, maximum: 128 }),
  identityFingerprint: brands.Fingerprint,
  identityPublicKey: schema.string({ minimum: 1, maximum: 16384 }),
  sequence: schema.integer({ minimum: 1, maximum: 1_000_000_000 }),
  previousCheckpointHash: transparencyHash,
  identityRecordSequence: schema.integer({ minimum: 1, maximum: 1_000_000_000 }),
  identityRecordHash: transparencyHash,
  historyRoot: transparencyHash,
  routeCommitment: transparencyHash,
  deviceCommitment: transparencyHash,
  issuedAt: CommonSchemas.isoDate,
  expiresAt: CommonSchemas.isoDate,
  lookup: TransparencyLookupTagSchema,
  signature: schema.string({ minimum: 1, maximum: 16384 }),
  checkpointHash: transparencyHash,
  witnesses: schema.array(TransparencyWitnessSchema, { maximum: 64 })
})

const TransparencySummariesSchema = schema.record(TransparencyDataValueSchema, { maximumProperties: 4096 })
const TransparencyPrepareSchema = object({
  bundle: TransparencyBundleSchema,
  summaries: TransparencySummariesSchema,
  appended: boolean,
  checkpointAppended: boolean,
  checkpoint: schema.nullable(TransparencyCheckpointSchema),
  witnessAssessment: schema.nullable(TransparencyDataValueSchema)
})
const TransparencyIngestSchema = object({
  peer: TransparencyDataValueSchema,
  changedFingerprints: schema.array(brands.Fingerprint, { maximum: 4096 }),
  rejected: schema.union([boolean, schema.array(TransparencyDataValueSchema, { maximum: 4096 })]),
  summaries: TransparencySummariesSchema
})
const TransparencyAttachSchema = object({
  checkpoint: TransparencyCheckpointSchema,
  assessment: TransparencyDataValueSchema,
  summaries: TransparencySummariesSchema
})
const TransparencyPublishSchema = object({
  lookup: TransparencyDataValueSchema,
  nostr: schema.nullable(TransparencyDataValueSchema),
  dht: schema.nullable(TransparencyDataValueSchema),
  errors: stringArray(32, 1024)
})
const TransparencyLookupSchema = object({
  transport: schema.enum(['nostr', 'dht']),
  ingested: TransparencyIngestSchema,
  errors: stringArray(32, 1024)
})

const GroupGovernanceProposalResultSchema = object({
  group: GroupSchema,
  proposal: GovernanceProposalSchema,
  vote: GovernanceVoteSchema,
  threshold: schema.integer({ minimum: 1, maximum: 512 })
})
const GroupGovernanceVoteResultSchema = object({ vote: GovernanceVoteSchema })
const GroupGovernanceCommitResultSchema = object({ commit: GovernanceCommitSchema })
const GroupGovernanceApplyResultSchema = object({
  deleted: boolean,
  removed: boolean,
  group: groupOrNull,
  commit: GovernanceCommitSchema
})
const GroupGovernanceVerificationSchema = object({
  proposal: schema.nullable(boolean),
  vote: schema.nullable(boolean),
  commit: schema.nullable(boolean)
})

const RouteTestSchema = object({
  ok: boolean,
  latencyMs: nonNegativeInteger,
  detail: schema.string({ maximum: 1024 })
}, {
  relay: schema.string({ maximum: 4096 }),
  transport: schema.string({ maximum: 128 }),
  host: schema.string({ maximum: 512 }),
  port: schema.integer({ minimum: 1, maximum: 65535 })
})

const DhtRouteTestSchema = object({
  ok: boolean,
  target: schema.string({ pattern: /^[0-9a-f]{40}$/ }),
  latencyMs: nonNegativeInteger,
  respondingNodes: nonNegativeInteger,
  writableNodes: nonNegativeInteger,
  detail: schema.string({ maximum: 1024 })
})

const GroupMediaMaterialResponseSchema = object({
  roomId: schema.string({ maximum: 64 }),
  accessToken: schema.string({ maximum: 128 }),
  keyBase64: schema.string({ maximum: 128 }),
  noncePrefixBase64: schema.string({ maximum: 32 })
})
const OfflineAcceptAckSchema = object({ ok: schema.literal(true) })
const DeletionCountSchema = nonNegativeInteger
const TransferKeyResponseSchema = BondedTransferKeySchema
const TransferPieceResultSchema = TransferProgressSchema
const TransferQueueSchema = schema.array(TransferCheckpointSchema, { maximum: 4096 })
const HistoryListSchema = schema.array(VolatileHistoryItemSchema, { maximum: 500 })
const DeletionListSchema = schema.array(DeletionRecordSchema, { maximum: 5000 })
const DesktopSourcesSchema = schema.array(DesktopSourceSchema, { maximum: 40 })
const ContactListSchema = schema.array(ContactSchema, { maximum: 4096 })
const GroupListSchema = schema.array(GroupSchema, { maximum: 1024 })
const NativeSessionListSchema = schema.array(NativeSessionSummarySchema, { maximum: 128 })
const RecoveryCodesFileSchema = fileHandleOrNull
const DiagnosticsExportSchema = fileHandleOrNull
const MagnetSchema = schema.string({ maximum: 4096, pattern: /^magnet:\?/ })
const OfflineKeySchema = brands.VaultHandle
const MailboxPublishSchema = MailboxPublishResultSchema
const MailboxSyncSchema = MailboxSyncResultSchema
const TorControlTestSchema = ConnectivityTestSchema
const TorSocksTestSchema = ConnectivityTestSchema
const PrivacyDeleteSchema = PrivacyDeleteResultSchema

export const endpointResponseSchemas = new Map([
  ['system:rendererReady', boolean],
  ['system:updateInfo', object({ version: schema.string({ maximum: 32 }), supported: boolean })],
  ['system:updateStartupCheck', schema.nullable(schema.string({ maximum: 32 }))],
  ['system:updateCheck', schema.nullable(schema.string({ maximum: 32 }))],
  ['system:updateInstall', schema.nullable(schema.string({ maximum: 32 }))],
  ['backend:sessionCreate', NativeSessionSummarySchema],
  ['backend:sessionClose', boolean],
  ['backend:sessionList', NativeSessionListSchema],
  ['backend:restart', boolean],
  ['diagnostics:summary', DiagnosticsSummarySchema],
  ['diagnostics:export', DiagnosticsExportSchema],
  ['recovery:select', recoverySelectionOrNull],
  ['recovery:export', recoveryExportOrNull],
  ['recovery:verify', RecoveryVerificationSchema],
  ['recovery:import', RecoveryImportSchema],
  ['recovery:saveCodes', RecoveryCodesFileSchema],
  ['dialog:selectFile', fileHandleOrNull],
  ['dialog:selectImage', fileHandleOrNull],
  ['dialog:selectFolder', directoryHandleOrNull],
  ['file:registerDropped', brands.FileHandle],
  ['file:inspect', FileInspectionSchema],
  ['file:createChild', brands.FileHandle],
  ['file:exportCopy', brands.FileHandle],
  ['transfer-queue:load', TransferQueueSchema],
  ['transfer-queue:save', TransferQueueSchema],
  ['defender:status', DefenderStatusSchema],
  ['defender:scan', DefenderScanResultSchema],
  ['image:sanitize', SanitizedImageSchema],
  ['image:loadSafe', SafeImageSchema],
  ['voice:saveClip', VoiceClipSavedSchema],
  ['voice:loadClip', VoiceClipLoadedSchema],
  ['media:getAccelerationInfo', MediaAccelerationSchema],
  ['media:getDesktopSources', DesktopSourcesSchema],
  ['ui-preferences:load', PreferencesSchema],
  ['ui-preferences:save', PreferencesSchema],
  ['network:setMode', PreferencesSchema],
  ['network:quiesced', boolean],
  ['network:getMode', NetworkModeSchema],
  ['networkPrivacy:state', nullablePrivacy],
  ['networkPrivacy:refresh', NetworkPrivacyStateSchema],
  ['networkPrivacy:runLeakTest', NetworkPrivacyStateSchema],
  ['networkPrivacy:configure', NetworkPrivacyStateSchema],
  ['networkPrivacy:reportRoute', NetworkRouteStateSchema],
  ['compromise:status', CompromiseModeStatusSchema],
  ['compromise:configure', CompromiseModeStatusSchema],
  ['compromise:activate', CompromiseModeStatusSchema],
  ['compromise:unlock', CompromiseModeStatusSchema],
  ['securityPolicy:normalize', ConversationPolicySchema],
  ['securityPolicy:effectiveGroup', ConversationPolicySchema],
  ['securityPolicy:evaluate', PolicyEvaluationSchema],
  ['contacts:load', ContactListSchema],
  ['contacts:save', ContactSchema],
  ['contacts:delete', CountResultSchema],
  ['contacts:clearSaved', object({ deleted: nonNegativeInteger, trustedRemoved: nonNegativeInteger })],
  ['contacts:deleteAll', CountResultSchema],
  ['identityTransparency:prepare', TransparencyPrepareSchema],
  ['identityTransparency:ingest', TransparencyIngestSchema],
  ['identityTransparency:state', TransparencySummariesSchema],
  ['identityTransparency:witness', TransparencyWitnessSchema],
  ['identityTransparency:attachWitnesses', TransparencyAttachSchema],
  ['identityTransparency:publishWitness', TransparencyPublishSchema],
  ['identityTransparency:lookupWitness', TransparencyLookupSchema],
  ['identityTransparency:forget', TransparencySummariesSchema],
  ['groups:load', GroupListSchema],
  ['groups:deriveMediaMaterial', GroupMediaMaterialResponseSchema],
  ['groups:save', GroupSchema],
  ['groups:delete', CountResultSchema],
  ['groups:routeAcknowledge', RouteAcknowledgementSchema],
  ['history:load', HistoryListSchema],
  ['history:replace', VolatileHistoryMutationSchema],
  ['history:delete', VolatileHistoryMutationSchema],
  ['history:clear', VolatileHistoryMutationSchema],
  ['history:stats', VolatileHistoryStatsSchema],
  ['deletions:queue', DeletionRecordSchema],
  ['deletions:pending', DeletionListSchema],
  ['deletions:markSent', DeletionCountSchema],
  ['deletions:acknowledge', DeletionCountSchema],
  ['deletions:stats', DeletionStatsSchema],
  ['rendezvous:testNostr', RouteTestSchema],
  ['rendezvous:testDht', DhtRouteTestSchema],
  ['rendezvous:generateMagnet', MagnetSchema],
  ['rendezvous:getIdentity', RendezvousIdentitySchema],
  ['rendezvous:publishNostr', RendezvousPublishSchema],
  ['rendezvous:lookupNostr', RendezvousLookupSchema],
  ['rendezvous:publishDht', RendezvousPublishSchema],
  ['rendezvous:lookupDht', RendezvousLookupSchema],
  ['offlineDelivery:createKey', OfflineKeySchema],
  ['offlineDelivery:seal', OfflineBundleSchema],
  ['offlineDelivery:open', OfflineBundleSchema],
  ['offlineDelivery:ack', OfflineAcknowledgementSchema],
  ['offlineDelivery:acceptAck', OfflineAcceptAckSchema],
  ['offlineDelivery:revoke', OfflineBundleSchema],
  ['offlineDelivery:pending', OfflinePendingSchema],
  ['bondedTransfer:createKey', TransferKeyResponseSchema],
  ['bondedTransfer:create', BondedTransferCreatedSchema],
  ['bondedTransfer:nextPiece', BondedNextPieceSchema],
  ['bondedTransfer:pieceResult', TransferPieceResultSchema],
  ['bondedTransfer:beginReceive', BondedBeginSchema],
  ['bondedTransfer:acceptPiece', BondedAcceptSchema],
  ['bondedTransfer:finalize', BondedFinalizeSchema],
  ['mailbox:createGroupIdentity', MailboxIdentitySchema],
  ['mailbox:publishDirect', MailboxPublishSchema],
  ['mailbox:syncDirect', MailboxSyncSchema],
  ['mailbox:publishGroup', MailboxPublishSchema],
  ['mailbox:syncGroup', MailboxSyncSchema],
  ['dataTransport:publishDirectFrame', MailboxPublishSchema],
  ['dataTransport:syncDirectFrames', MailboxSyncSchema],
  ['dataTransport:publishGroupFrame', MailboxPublishSchema],
  ['dataTransport:syncGroupFrames', MailboxSyncSchema],
  ['groups:governanceCreateProposal', GroupGovernanceProposalResultSchema],
  ['groups:governanceCreateVote', GroupGovernanceVoteResultSchema],
  ['groups:governanceFinalize', GroupGovernanceCommitResultSchema],
  ['groups:governanceApply', GroupGovernanceApplyResultSchema],
  ['groups:governanceVerify', GroupGovernanceVerificationSchema],
  ['groups:multicastTopology', MulticastTopologySchema],
  ['mediaRelay:connect', MediaRelayStatusSchema],
  ['mediaRelay:send', MediaRelaySendResultSchema],
  ['mediaRelay:setMaximumLayer', MediaRelayStatusSchema],
  ['mediaRelay:stats', MediaRelayStatusSchema],
  ['mediaRelay:disconnect', mediaRelayStatusOrNull],
  ['groups:bootstrapCreateInvite', BootstrapInviteResultSchema],
  ['groups:bootstrapPublishJoin', BootstrapPublishJoinResultSchema],
  ['groups:bootstrapSyncRequests', BootstrapSyncRequestsResultSchema],
  ['groups:bootstrapPublishAdmission', BootstrapPublishAdmissionResultSchema],
  ['groups:bootstrapSyncAdmissions', BootstrapSyncAdmissionsResultSchema],
  ['groups:bootstrapAbuseStats', BootstrapAbuseStatsSchema],
  ['privacy:deleteManagedFiles', PrivacyDeleteSchema],
  ['privacy:setContentProtection', boolean],
  ['privacy:getContentProtectionStatus', ContentProtectionStatusSchema],
  ['privacy:clear', boolean],
  ['tor:test', TorSocksTestSchema],
  ['tor:controlTest', TorControlTestSchema],
  ['tor:onionStatus', OnionStatusSchema],
  ['tor:createOnion', OnionStatusSchema],
  ['tor:stopOnion', OnionStatusSchema],
  ['tor:destroyOnion', OnionStatusSchema],
  ['tor:runtimeStatus', TorRuntimeStatusSchema],
  ['tor:discover', TorInstallResultSchema],
  ['tor:install', TorInstallResultSchema],
  ['tor:repair', TorInstallResultSchema],
  ['tor:startRuntime', TorInstallResultSchema],
  ['tor:stopRuntime', torStatusOrNull],
  ['clipboard:write', nullResponse],
  ['clipboard:read', CommonSchemas.longText],
  ['shell:openPath', boolean],
  ['shell:showItem', boolean],
  ['shell:openLocalUrl', boolean],
  ['window:minimize', boolean],
  ['window:maximize', boolean],
  ['window:close', boolean]
])

export function responseSchemaForChannel(channel) {
  const response = endpointResponseSchemas.get(channel)
  if (!response) throw new Error(`No exact response schema is registered for ${channel}`)
  return response
}
