import { brands, object, optionalObject, schema } from './schemas.mjs'
import {
  ChatEventSchema,
  CommonSchemas,
  KeyRotationStateSchema,
  MediaPacketSchema,
  MediaRelayStatusSchema,
  MediaSignalSchema,
  LocalLinkIdSchema,
  NativeDiagnosticsSchema,
  NativeIdentitySchema,
  NativeSettingsSchema,
  NativeStateSchema,
  NetworkPrivacyStateSchema,
  OnionStatusSchema,
  TorRuntimeStatusSchema,
  VerificationSchema
} from './contracts.mjs'

const { boolean, byteCount, dataValue, finiteNumber, nonNegativeInteger, optionalFingerprint, timestampValue } = CommonSchemas
const text = schema.string({ maximum: 4096 })
const shortText = schema.string({ maximum: 512 })
const tinyText = schema.string({ maximum: 128 })
const envelope = Object.freeze({ nativeSessionId: brands.NativeSessionId, expectedFingerprint: optionalFingerprint })

function augmentObject(definition, optional = {}) {
  if (definition.kind !== 'object') throw new Error('Only object schemas can be augmented')
  return object(definition.required, { ...definition.optional, ...envelope, ...optional }, { maximumProperties: definition.maximumProperties })
}

function augment(definition, optional = {}) {
  if (definition.kind === 'object') return augmentObject(definition, optional)
  if (definition.kind === 'discriminatedUnion') {
    return schema.discriminatedUnion(definition.discriminator, Object.fromEntries(
      Object.entries(definition.variants).map(([name, variant]) => [name, augmentObject(variant, optional)])
    ))
  }
  throw new Error(`Unsupported event schema ${definition.kind}`)
}

const messageEvent = augment(ChatEventSchema)
const mediaSignalEvent = augment(MediaSignalSchema)
const localLinkOptionalGroupId = schema.union([schema.literal(''), LocalLinkIdSchema])
const localLinkOfferEvent = object({
  shareId: LocalLinkIdSchema,
  label: schema.string({ minimum: 1, maximum: 64 }),
  protocol: schema.enum(['tcp', 'udp']),
  targetAddress: schema.string({ minimum: 1, maximum: 512 }),
  targetPort: schema.integer({ minimum: 1, maximum: 65535 }),
  allowedAddresses: schema.array(schema.string({ minimum: 1, maximum: 512 }), { minimum: 1, maximum: 64 }),
  maxConnections: schema.integer({ minimum: 1, maximum: 128 }),
  bandwidthKbps: byteCount,
  idleTimeoutSeconds: schema.integer({ minimum: 10, maximum: 86400 }),
  expiresAt: timestampValue,
  oneUse: boolean,
  requireUserPresence: boolean,
  capabilityVersion: schema.literal(1),
  sourceKind: schema.enum(['contact', 'group']),
  sourceFingerprint: brands.Fingerprint,
  sourceGroupId: localLinkOptionalGroupId
}, envelope)
const localLinkStateEvent = object({
  shareId: LocalLinkIdSchema,
  direction: schema.enum(['shared', 'mounted']),
  label: schema.string({ minimum: 1, maximum: 64 }),
  protocol: schema.enum(['tcp', 'udp']),
  targetAddress: schema.string({ minimum: 1, maximum: 512 }),
  targetPort: schema.integer({ minimum: 1, maximum: 65535 }),
  localPort: schema.integer({ minimum: 1, maximum: 65535 }),
  maxConnections: schema.integer({ minimum: 1, maximum: 128 }),
  activeConnections: nonNegativeInteger,
  bandwidthKbps: byteCount,
  idleTimeoutSeconds: schema.integer({ minimum: 10, maximum: 86400 }),
  oneUse: boolean,
  requireUserPresence: boolean,
  sourceKind: schema.enum(['contact', 'group']),
  sourceFingerprint: brands.Fingerprint,
  sourceGroupId: localLinkOptionalGroupId,
  status: schema.string({ maximum: 64 }),
  connectionsOpened: nonNegativeInteger,
  connectionsDenied: nonNegativeInteger,
  expiresAt: timestampValue,
  bytesUp: byteCount,
  bytesDown: byteCount,
  lastUsedAt: timestampValue,
  detail: schema.string({ maximum: 512 })
}, envelope)
const localLinkAuditEvent = object({
  time: CommonSchemas.isoDate,
  shareId: LocalLinkIdSchema,
  action: tinyText,
  protocol: schema.enum(['tcp', 'udp']),
  port: schema.integer({ minimum: 1, maximum: 65535 }),
  sourceKind: schema.enum(['contact', 'group']),
  sourceGroupId: localLinkOptionalGroupId,
  connectionsOpened: nonNegativeInteger,
  connectionsDenied: nonNegativeInteger,
  activeConnections: nonNegativeInteger,
  bytesUp: byteCount,
  bytesDown: byteCount,
  detail: schema.string({ maximum: 160 })
}, envelope)
const transferProgressEvent = object({
  transferId: brands.TransferId,
  fileName: schema.string({ maximum: 720 }),
  completed: byteCount,
  total: byteCount,
  sending: boolean,
  kind: schema.enum(['file', 'image', 'voice']),
  wireBytes: byteCount
}, envelope)
const fullDataProgressEvent = object({
  direction: schema.enum(['incoming', 'outgoing']),
  name: schema.string({ maximum: 720 })
}, {
  ...envelope,
  transferId: brands.TransferId,
  objectId: brands.OfflineBundleId,
  completed: byteCount,
  total: byteCount,
  bytesCompleted: byteCount,
  bytesTotal: byteCount,
  percent: finiteNumber,
  transport: schema.string({ maximum: 64 }),
  routeId: brands.RouteId,
  detail: shortText
})
const onionMediaChunkEvent = optionalObject({
  ...envelope,
  version: schema.literal(1),
  callId: brands.InviteId,
  streamId: schema.string({ maximum: 256 }),
  kind: schema.enum(['audio', 'video', 'screen', 'control']),
  sequence: nonNegativeInteger,
  timestamp: timestampValue,
  receivedAt: timestampValue,
  layer: schema.integer({ minimum: 0, maximum: 2 }),
  mime: schema.string({ maximum: 128 }),
  start: boolean,
  final: boolean,
  dataBase64: schema.string({ maximum: 512 * 1024, pattern: /^(?:|[A-Za-z0-9+/=_-]+)$/ })
})

export const rendererEventSchemas = Object.freeze(new Map([
  ['backendCrash', object({ message: text })],
  ['backendLog', object({ message: text })],
  ['backendRecovered', object({ attempt: nonNegativeInteger })],
  ['backendRecovering', object({ attempt: nonNegativeInteger, delayMs: nonNegativeInteger, reason: text })],
  ['backendRecoveryFailed', object({ message: text })],
  ['chatEvent', messageEvent],
  ['groupInviteLink', object({ code: schema.string({ maximum: 32768, pattern: /^GPQG4:[A-Za-z0-9_-]+$/ }) })],
  ['compromiseModeActivated', optionalObject({ armed: boolean, active: boolean, locked: boolean, activatedAt: timestampValue, reason: shortText, ...envelope })],
  ['compromiseModeUnlocked', optionalObject({ armed: boolean, active: boolean, locked: boolean, unlockedAt: timestampValue, ...envelope })],
  ['connectionCode', object({ code: schema.string({ maximum: 1024 * 1024 }), kind: schema.enum(['offer', 'answer']) }, envelope)],
  ['diagnostics', augment(NativeDiagnosticsSchema)],
  ['disconnected', optionalObject(envelope)],
  ['fullDataProgress', fullDataProgressEvent],
  ['gatewayError', optionalObject({ nativeSessionId: brands.NativeSessionId, routeId: brands.RouteId, message: text, detail: text, expectedFingerprint: optionalFingerprint })],
  ['gatewayListening', optionalObject({ nativeSessionId: brands.NativeSessionId, routeId: brands.RouteId, host: schema.string({ maximum: 512 }), port: schema.integer({ minimum: 1, maximum: 65535 }), expectedFingerprint: optionalFingerprint })],
  ['gatewayRouted', optionalObject({ nativeSessionId: brands.NativeSessionId, routeId: brands.RouteId, peerFingerprint: optionalFingerprint, expectedFingerprint: optionalFingerprint, transport: tinyText })],
  ['identityRestored', optionalObject({ identity: NativeIdentitySchema, trustedPeers: schema.array(NativeIdentitySchema, { maximum: 1024 }), ...envelope })],
  ['incomingFile', object({ transferId: brands.TransferId, fileName: schema.string({ maximum: 720 }), size: byteCount, kind: schema.enum(['file', 'image', 'voice']), mime: schema.string({ maximum: 128 }), sha256: schema.string({ maximum: 64, pattern: /^[0-9a-fA-F]{64}$/ }), width: nonNegativeInteger, height: nonNegativeInteger, detectedType: tinyText, extension: schema.string({ maximum: 32 }), extensionMismatch: boolean, risk: schema.enum(['low', 'medium', 'high', 'unknown']), resumableBytes: byteCount, pieceBytes: byteCount, transferFormat: schema.literal('GPQSeed/2'), compression: schema.literal('zstd-adaptive') }, { name: schema.string({ maximum: 720 }), ...envelope })],
  ['keyRotationProposal', object({ proposalId: brands.InviteId, hours: schema.integer({ minimum: 1, maximum: 24 }) }, envelope)],
  ['keyRotationState', augment(KeyRotationStateSchema)],
  ['localLinkAudit', localLinkAuditEvent],
  ['localLinkOffered', localLinkOfferEvent],
  ['localLinkPresenceRequired', object({ shareId: LocalLinkIdSchema, streamId: LocalLinkIdSchema, label: schema.string({ minimum: 1, maximum: 64 }), protocol: schema.enum(['tcp', 'udp']), targetAddress: schema.string({ minimum: 1, maximum: 512 }), targetPort: schema.integer({ minimum: 1, maximum: 65535 }), sourceKind: schema.enum(['contact', 'group']), sourceFingerprint: brands.Fingerprint, sourceGroupId: localLinkOptionalGroupId, expiresAt: timestampValue }, envelope)],
  ['localLinkRemoved', object({ shareId: LocalLinkIdSchema, detail: shortText }, envelope)],
  ['localLinkState', localLinkStateEvent],
  ['log', object({ message: text }, envelope)],
  ['managedOnionStatus', OnionStatusSchema],
  ['mediaKeyEpoch', object({ epoch: timestampValue, suite: schema.string({ maximum: 128 }) }, envelope)],
  ['mediaRelayPacket', object({ packet: schema.bytes({ minimum: 32, maximum: 16 * 1024 * 1024 + 32 }) })],
  ['mediaRelayStatus', MediaRelayStatusSchema],
  ['mediaSignal', mediaSignalEvent],
  ['nativeSessionClosed', object({ nativeSessionId: brands.NativeSessionId, code: schema.integer({ minimum: -2147483648, maximum: 4294967295 }), signal: tinyText, expectedFingerprint: optionalFingerprint })],
  ['networkModeChanged', object({ networkMode: schema.enum(['paused', 'tor', 'direct']), torOnly: boolean, directNetworkConsent: boolean })],
  ['networkModeChanging', object({ networkMode: schema.literal('paused'), token: schema.string({ maximum: 192 }) })],
  ['networkPrivacyUpdate', NetworkPrivacyStateSchema],
  ['onionMediaChunk', onionMediaChunkEvent],
  ['panicWiped', object({ destroyedVaultHandles: nonNegativeInteger }, envelope)],
  ['peerDeviceIdentity', object({ fingerprint: optionalFingerprint, signatureValid: boolean, trusted: boolean, changed: boolean, algorithm: schema.string({ maximum: 128 }) }, envelope)],
  ['peerIdentity', object({ displayName: schema.string({ maximum: 128 }) }, envelope)],
  ['peerSafetyVerification', augment(VerificationSchema)],
  ['protocolError', object({ message: text }, envelope)],
  ['ready', augment(NativeStateSchema)],
  ['recoveryRestored', object({ recoveryId: schema.string({ maximum: 128 }), fingerprint: optionalFingerprint, contacts: nonNegativeInteger, groups: nonNegativeInteger, networkMode: schema.literal('paused') })],
  ['safetyVerification', augment(VerificationSchema)],
  ['secureEstablished', object({ safetyCode: schema.string({ maximum: 256 }), sessionBinding: schema.string({ maximum: 512 }), localVerified: boolean, peerVerified: boolean }, envelope)],
  ['secureVaultDestroyed', object({ destroyed: nonNegativeInteger }, envelope)],
  ['secureVaultLocked', object({ destroyedHandles: nonNegativeInteger }, envelope)],
  ['secureVaultUnavailable', object({ message: text }, envelope)],
  ['settingsChanged', augment(NativeSettingsSchema)],
  ['status', object({ status: shortText }, envelope)],
  ['torRuntimeStatus', TorRuntimeStatusSchema],
  ['transferFinished', object({ transferId: brands.TransferId, fileName: schema.string({ maximum: 720 }), path: schema.union([schema.literal(''), brands.FileHandle]), sending: boolean, verified: boolean, detail: text, kind: schema.enum(['file', 'image', 'voice']), mime: schema.string({ maximum: 128 }), width: nonNegativeInteger, height: nonNegativeInteger }, envelope)],
  ['transferProgress', transferProgressEvent],
  ['transferState', object({ transferId: brands.TransferId, fileName: schema.string({ maximum: 720 }), sending: boolean, paused: boolean, detail: text }, envelope)],
  ['windowState', object({ maximized: boolean })]
]))

export function eventSchemaForName(name) {
  const result = rendererEventSchemas.get(name)
  if (!result) throw new Error(`Missing renderer event schema for ${name}`)
  return result
}
