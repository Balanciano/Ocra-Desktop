import { createHash } from 'node:crypto'

const MAGIC = Buffer.from('GPQP', 'ascii')
const SERIALIZATION_VERSION = 1
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)
const DEFAULT_LIMITS = Object.freeze({ maximumBytes: 1024 * 1024, maximumDepth: 20, maximumArrayItems: 4096, maximumMapEntries: 512, maximumTextBytes: 256 * 1024, maximumByteStringBytes: 1024 * 1024 })

function bytesCompare(left, right) {
  const minimum = Math.min(left.length, right.length)
  for (let index = 0; index < minimum; index += 1) {
    if (left[index] !== right[index]) return left[index] - right[index]
  }
  return left.length - right.length
}

function uintHeader(major, value) {
  const number = typeof value === 'bigint' ? value : BigInt(value)
  if (number < 0n) throw new Error('CBOR unsigned integers cannot be negative')
  if (number < 24n) return Buffer.from([(major << 5) | Number(number)])
  if (number <= 0xffn) return Buffer.from([(major << 5) | 24, Number(number)])
  if (number <= 0xffffn) {
    const output = Buffer.allocUnsafe(3)
    output[0] = (major << 5) | 25
    output.writeUInt16BE(Number(number), 1)
    return output
  }
  if (number <= 0xffffffffn) {
    const output = Buffer.allocUnsafe(5)
    output[0] = (major << 5) | 26
    output.writeUInt32BE(Number(number), 1)
    return output
  }
  if (number <= 0xffffffffffffffffn) {
    const output = Buffer.allocUnsafe(9)
    output[0] = (major << 5) | 27
    output.writeBigUInt64BE(number, 1)
    return output
  }
  throw new Error('CBOR integer exceeds the uint64 range')
}

function encodeItem(value, limits, depth) {
  if (depth > limits.maximumDepth) throw new Error('CBOR nesting exceeds the configured maximum depth')
  if (value === null) return Buffer.from([0xf6])
  if (value === false) return Buffer.from([0xf4])
  if (value === true) return Buffer.from([0xf5])
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('Canonical CBOR accepts only safe integers')
    return value >= 0 ? uintHeader(0, value) : uintHeader(1, -1 - value)
  }
  if (typeof value === 'bigint') return value >= 0n ? uintHeader(0, value) : uintHeader(1, -1n - value)
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8')
    if (bytes.length > limits.maximumTextBytes) throw new Error('CBOR text string exceeds the configured maximum')
    return Buffer.concat([uintHeader(3, bytes.length), bytes])
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const bytes = Buffer.from(value)
    if (bytes.length > limits.maximumByteStringBytes) throw new Error('CBOR byte string exceeds the configured maximum')
    return Buffer.concat([uintHeader(2, bytes.length), bytes])
  }
  if (Array.isArray(value)) {
    if (value.length > limits.maximumArrayItems) throw new Error('CBOR array exceeds the configured item maximum')
    return Buffer.concat([uintHeader(4, value.length), ...value.map(item => encodeItem(item, limits, depth + 1))])
  }
  if (value instanceof Map) {
    if (value.size > limits.maximumMapEntries) throw new Error('CBOR map exceeds the configured entry maximum')
    const entries = [...value.entries()].map(([key, item]) => {
      if (!['string', 'number', 'bigint'].includes(typeof key)) throw new Error('Canonical CBOR map keys must be strings or integers')
      return { key: encodeItem(key, limits, depth + 1), value: encodeItem(item, limits, depth + 1) }
    })
    entries.sort((left, right) => left.key.length - right.key.length || bytesCompare(left.key, right.key))
    return Buffer.concat([uintHeader(5, entries.length), ...entries.flatMap(entry => [entry.key, entry.value])])
  }
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    const keys = Object.keys(value)
    if (keys.length > limits.maximumMapEntries) throw new Error('CBOR object exceeds the configured entry maximum')
    const entries = keys.map(key => ({ key: encodeItem(key, limits, depth + 1), value: encodeItem(value[key], limits, depth + 1) }))
    entries.sort((left, right) => left.key.length - right.key.length || bytesCompare(left.key, right.key))
    return Buffer.concat([uintHeader(5, entries.length), ...entries.flatMap(entry => [entry.key, entry.value])])
  }
  throw new Error('Unsupported value in canonical CBOR')
}

export function encodeCanonicalCbor(value, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...options }
  const encoded = encodeItem(value, limits, 0)
  if (!encoded.length || encoded.length > limits.maximumBytes) throw new Error('Canonical CBOR output exceeds the configured maximum')
  return encoded
}

function readLength(buffer, state, additional) {
  if (additional < 24) return additional
  if (additional === 24) {
    if (state.offset + 1 > buffer.length) throw new Error('Truncated CBOR uint8 length')
    return buffer[state.offset++]
  }
  if (additional === 25) {
    if (state.offset + 2 > buffer.length) throw new Error('Truncated CBOR uint16 length')
    const result = buffer.readUInt16BE(state.offset)
    state.offset += 2
    return result
  }
  if (additional === 26) {
    if (state.offset + 4 > buffer.length) throw new Error('Truncated CBOR uint32 length')
    const result = buffer.readUInt32BE(state.offset)
    state.offset += 4
    return result
  }
  if (additional === 27) {
    if (state.offset + 8 > buffer.length) throw new Error('Truncated CBOR uint64 length')
    const result = buffer.readBigUInt64BE(state.offset)
    state.offset += 8
    return result <= MAX_SAFE_BIGINT ? Number(result) : result
  }
  throw new Error('Indefinite-length and reserved CBOR encodings are forbidden')
}

function decodeItem(buffer, state, limits, depth) {
  if (depth > limits.maximumDepth) throw new Error('CBOR nesting exceeds the configured maximum depth')
  if (state.offset >= buffer.length) throw new Error('Truncated CBOR item')
  const initial = buffer[state.offset++]
  const major = initial >> 5
  const additional = initial & 31
  if (major === 7) {
    if (additional === 20) return false
    if (additional === 21) return true
    if (additional === 22) return null
    throw new Error('Floating point, undefined, and simple CBOR values are forbidden')
  }
  if (major === 6) throw new Error('CBOR tags are forbidden in protocol messages')
  const length = readLength(buffer, state, additional)
  if (major === 0) return length
  if (major === 1) return typeof length === 'bigint' ? -1n - length : -1 - length
  if (major === 2 || major === 3) {
    if (typeof length === 'bigint') throw new Error('CBOR string length is too large')
    const maximum = major === 2 ? limits.maximumByteStringBytes : limits.maximumTextBytes
    if (length > maximum || state.offset + length > buffer.length) throw new Error('CBOR string is truncated or exceeds its configured maximum')
    const bytes = buffer.subarray(state.offset, state.offset + length)
    state.offset += length
    if (major === 2) return Buffer.from(bytes)
    const text = bytes.toString('utf8')
    if (!Buffer.from(text, 'utf8').equals(bytes)) throw new Error('CBOR text is not valid canonical UTF-8')
    return text
  }
  if (major === 4) {
    if (typeof length === 'bigint' || length > limits.maximumArrayItems) throw new Error('CBOR array exceeds the configured maximum')
    const result = []
    for (let index = 0; index < length; index += 1) result.push(decodeItem(buffer, state, limits, depth + 1))
    return result
  }
  if (major === 5) {
    if (typeof length === 'bigint' || length > limits.maximumMapEntries) throw new Error('CBOR map exceeds the configured maximum')
    const result = {}
    const seen = new Set()
    let previousEncodedKey = null
    for (let index = 0; index < length; index += 1) {
      const keyStart = state.offset
      const key = decodeItem(buffer, state, limits, depth + 1)
      const keyEnd = state.offset
      const encodedKey = buffer.subarray(keyStart, keyEnd)
      if (previousEncodedKey && (encodedKey.length < previousEncodedKey.length || (encodedKey.length === previousEncodedKey.length && bytesCompare(previousEncodedKey, encodedKey) >= 0))) throw new Error('CBOR map keys are not in deterministic order')
      previousEncodedKey = encodedKey
      if (!['string', 'number', 'bigint'].includes(typeof key)) throw new Error('CBOR map keys must be strings or integers')
      const normalizedKey = typeof key === 'bigint' ? key.toString() : String(key)
      if (seen.has(normalizedKey)) throw new Error('Duplicate CBOR map key')
      seen.add(normalizedKey)
      result[normalizedKey] = decodeItem(buffer, state, limits, depth + 1)
    }
    return result
  }
  throw new Error('Unsupported CBOR major type')
}

export function decodeCanonicalCbor(value, options = {}) {
  const limits = { ...DEFAULT_LIMITS, ...options }
  const buffer = Buffer.from(value)
  if (!buffer.length || buffer.length > limits.maximumBytes) throw new Error('CBOR input is empty or exceeds the configured maximum')
  const state = { offset: 0 }
  const decoded = decodeItem(buffer, state, limits, 0)
  if (state.offset !== buffer.length) throw new Error('Trailing bytes after canonical CBOR value')
  const canonical = encodeCanonicalCbor(decoded, limits)
  if (!canonical.equals(buffer)) throw new Error('CBOR value is not deterministically encoded')
  canonical.fill(0)
  return decoded
}

const text = maximumBytes => ({ type: 'string', maximumBytes })
const integer = (minimum = 0, maximum = Number.MAX_SAFE_INTEGER) => ({ type: 'integer', minimum, maximum })
const boolean = () => ({ type: 'boolean' })
const bytes = maximumBytes => ({ type: 'bytes', maximumBytes })
const object = maximumBytes => ({ type: 'object', maximumBytes })
const array = (maximumItems, maximumBytes) => ({ type: 'array', maximumItems, maximumBytes })

const schemas = Object.freeze({
  identity_device_certificate_core: { protocolId: 1, messageType: 1, domain: 'GooglePQShare/Protocol/IdentityDeviceCertificate/v1', maximumBytes: 48 * 1024, required: { version: integer(1, 1), deviceFingerprint: text(64), devicePublicKey: text(16384), algorithm: text(64), label: text(64), issuedAt: text(32), authorizationSequence: integer(1, 1_000_000_000), issuerFingerprint: text(64) }, optional: {} },
  identity_record_core: { protocolId: 1, messageType: 2, domain: 'GooglePQShare/Protocol/IdentityRecord/v1', maximumBytes: 256 * 1024, required: { protocol: text(64), identityFingerprint: text(64), identityPublicKey: text(16384), sequence: integer(1, 1_000_000_000), previousRecordHash: text(64), issuedAt: text(32), devices: array(32, 196 * 1024), revokedDevices: array(32, 4096), routes: object(64 * 1024) }, optional: {} },
  identity_record_hash: { protocolId: 1, messageType: 3, domain: 'GooglePQShare/Protocol/IdentityRecordHash/v1', maximumBytes: 320 * 1024, required: { core: object(256 * 1024), signature: text(16384) }, optional: {} },
  identity_gossip_bundle: { protocolId: 1, messageType: 4, domain: 'GooglePQShare/Protocol/IdentityGossip/v1', maximumBytes: 512 * 1024, required: { protocol: text(64), historyTail: array(16, 384 * 1024), presentedRoutes: object(64 * 1024), claims: array(128, 96 * 1024) }, optional: {} },
  group_state: { protocolId: 2, messageType: 1, domain: 'GooglePQShare/Protocol/GroupState/v1', maximumBytes: 256 * 1024, required: { version: integer(1, 1), id: text(36), name: text(64), epoch: integer(0, 1_000_000), mailboxKeyVersion: integer(1, 1_000_000), mediaRelays: array(4, 8192), members: array(512, 192 * 1024) }, optional: {} },
  group_key_package: { protocolId: 2, messageType: 2, domain: 'GooglePQShare/Protocol/GroupKeyPackage/v1', maximumBytes: 192 * 1024, required: { groupSecret: text(4096), groupRoutingSecret: text(4096), keyVersion: integer(1, 1_000_000) }, optional: { bootstrapSecret: text(4096), bootstrapKemPrivateKey: text(8192), bootstrapKemPublicKey: text(4096), bootstrapCapability: text(128), bootstrapCapabilityId: text(64), bootstrapAbusePolicy: object(8192) } },
  governance_proposal: { protocolId: 2, messageType: 3, domain: 'GooglePQShare/Protocol/GovernanceProposal/v1', maximumBytes: 192 * 1024, required: { version: integer(1, 1), proposalId: text(36), groupId: text(36), epoch: integer(0, 1_000_000), baseStateHash: text(64), action: text(64), payload: object(160 * 1024), proposerFingerprint: text(95), proposerPubkey: text(64), createdAt: integer(0), expiresAt: integer(0) }, optional: {} },
  governance_vote: { protocolId: 2, messageType: 4, domain: 'GooglePQShare/Protocol/GovernanceVote/v1', maximumBytes: 32 * 1024, required: { version: integer(1, 1), voteId: text(36), groupId: text(36), proposalId: text(36), epoch: integer(0, 1_000_000), voterFingerprint: text(95), voterPubkey: text(64), approve: boolean(), createdAt: integer(0) }, optional: {} },
  governance_commit: { protocolId: 2, messageType: 5, domain: 'GooglePQShare/Protocol/GovernanceCommit/v1', maximumBytes: 512 * 1024, required: { version: integer(1, 1), commitId: text(36), groupId: text(36), epoch: integer(0, 1_000_000), previousState: object(256 * 1024), previousStateHash: text(64), resultingStateHash: text(64), proposal: object(192 * 1024), votes: array(64, 192 * 1024), threshold: integer(1, 512), committerFingerprint: text(95), committerPubkey: text(64), committedAt: integer(0) }, optional: {} },
  bootstrap_invitation: { protocolId: 3, messageType: 1, domain: 'GooglePQShare/Protocol/BootstrapInvitation/v1', maximumBytes: 24 * 1024, required: { version: integer(4, 4), suite: text(64), kem: text(32), groupId: text(36), groupName: text(64), bootstrapPubkey: text(64), bootstrapKemPublicKey: text(2048), capability: text(64), capabilityId: text(32), abusePolicy: object(4096), relays: array(8, 16384), createdAt: integer(0), expiresAt: integer(0) }, optional: {} },
  bootstrap_join: { protocolId: 3, messageType: 2, domain: 'GooglePQShare/Protocol/BootstrapJoin/v1', maximumBytes: 24 * 1024, required: { version: integer(4, 4), type: text(64), requestId: text(36), groupId: text(36), createdAt: integer(0), expiresAt: integer(0), replyPubkey: text(64), replyKemPublicKey: text(2048), applicant: object(16384) }, optional: {} },
  bootstrap_admission: { protocolId: 3, messageType: 3, domain: 'GooglePQShare/Protocol/BootstrapAdmission/v1', maximumBytes: 192 * 1024, required: { version: integer(4, 4), type: text(64), groupId: text(36), requestId: text(36), expiresAt: integer(0), inviteCode: text(65536), responderFingerprint: text(95), responderPubkey: text(64), commit: object(96 * 1024) }, optional: {} },
  bootstrap_envelope: { protocolId: 3, messageType: 4, domain: 'GooglePQShare/Protocol/BootstrapEnvelope/v1', maximumBytes: 320 * 1024, required: { version: integer(3, 3), suite: text(64), kem: text(32), messageType: text(64), groupId: text(36), kemCiphertext: text(2048), protection: object(8192), salt: text(64), nonce: text(32), ciphertext: text(384 * 1024), tag: text(32) }, optional: {} },
  mailbox_event: { protocolId: 4, messageType: 1, domain: 'GooglePQShare/Protocol/MailboxEvent/v1', maximumBytes: 384 * 1024, required: { version: integer(1, 1), id: text(36), kind: text(80), sentAt: integer(0), expiresAt: integer(0), senderFingerprint: text(256), groupId: text(36) }, optional: { text: text(16000), replyTo: text(36), name: text(720), mime: text(128), size: integer(0), sha256: text(64), data: text(360 * 1024), objectId: text(36), dataTransports: object(8192), targetId: text(36), deleteKind: text(16), groupSecret: text(64), keyVersion: integer(1, 1_000_000), removedFingerprint: text(256), memberFingerprints: array(32, 16384), routeVersion: integer(1, 1_000_000), bundleId: text(36), members: array(32, 192 * 1024), callId: text(36), mode: text(32), transport: text(64), mediaSuite: text(64), mediaTypes: array(16, 4096), relaySetHash: text(64), senderKeyId: integer(1, 0xffffffff), senderKey: text(64), initial: boolean(), targetFingerprint: text(256), signalType: text(64), onionInvite: text(65536), sdp: text(128 * 1024), muted: boolean(), camera: boolean(), screen: boolean(), bootstrapPubkey: text(64), bootstrapKemPublicKey: text(2048), bootstrapKemPrivateKey: text(4096), bootstrapKemPrivateKeyWrapped: object(8192), bootstrapCapability: text(64), bootstrapCapabilityId: text(32), bootstrapAbusePolicy: object(8192), bootstrapRelays: array(8, 16384), inviteCreatedAt: integer(0), inviteExpiresAt: integer(0), governance: object(192 * 1024), status: text(16), privacyProfile: object(4096), privacyEpoch: integer(0), relay: text(4096), sendLayer: integer(0, 2) } },
  mailbox_snapshot: { protocolId: 4, messageType: 2, domain: 'GooglePQShare/Protocol/MailboxSnapshot/v1', maximumBytes: 512 * 1024, required: { version: integer(2, 2), topic: text(128), events: array(96, 480 * 1024) }, optional: {} },
  mailbox_ciphertext: { protocolId: 4, messageType: 3, domain: 'GooglePQShare/Protocol/MailboxCiphertext/v1', maximumBytes: 512 * 1024, required: { version: integer(1, 1), nonce: bytes(12), ciphertext: bytes(384 * 1024), tag: bytes(16) }, optional: {} },
  mailbox_compressed: { protocolId: 4, messageType: 4, domain: 'GooglePQShare/Protocol/MailboxCompressed/v1', maximumBytes: 128 * 1024, required: { version: integer(1, 1), compressed: text(128 * 1024) }, optional: {} },
  mailbox_dht_wrapper: { protocolId: 4, messageType: 5, domain: 'GooglePQShare/Protocol/MailboxDhtWrapper/v1', maximumBytes: 160 * 1024, required: { version: integer(1, 1), topic: text(128), envelope: object(144 * 1024) }, optional: {} },
  full_data_message: { protocolId: 5, messageType: 1, domain: 'GooglePQShare/Protocol/FullData/v1', maximumBytes: 1024 * 1024, required: { kind: text(64), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(128), payload: object(960 * 1024) }, optional: {} },
  full_data_ciphertext: { protocolId: 5, messageType: 2, domain: 'GooglePQShare/Protocol/FullDataCiphertext/v1', maximumBytes: 1024 * 1024, required: { version: integer(1, 1), nonce: bytes(12), ciphertext: bytes(1024 * 1024), tag: bytes(16) }, optional: {} },
  media_relay_hello: { protocolId: 6, messageType: 1, domain: 'GooglePQShare/Protocol/MediaRelayHello/v1', maximumBytes: 8192, required: { version: integer(1, 1), roomId: text(64), accessToken: text(43), clientId: text(32), maximumLayer: integer(0, 2), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: { privacyMode: text(32), relayMode: text(32), relayRole: text(32), recordBytes: integer(0, 1048576), intervalMs: integer(0, 500), batchSlots: integer(0, 16), lifecycleEpochMs: integer(0, 4000), identifierRotationEpochs: integer(0, 16), activationEpoch: integer(0), participantCapability: text(43) } },
  media_relay_subscription: { protocolId: 6, messageType: 2, domain: 'GooglePQShare/Protocol/MediaRelaySubscription/v1', maximumBytes: 2048, required: { version: integer(1, 1), maximumLayer: integer(0, 2), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: {} },
  media_relay_welcome: { protocolId: 6, messageType: 3, domain: 'GooglePQShare/Protocol/MediaRelayWelcome/v1', maximumBytes: 4096, required: { version: integer(1, 1), maximumLayer: integer(0, 2), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: { privacyMode: text(32), relayMode: text(32), relayRole: text(32), serverEpoch: integer(0), recordBytes: integer(0, 1048576), intervalMs: integer(0, 500), batchSlots: integer(0, 16) } },
  media_relay_drop: { protocolId: 6, messageType: 4, domain: 'GooglePQShare/Protocol/MediaRelayDrop/v1', maximumBytes: 2048, required: { version: integer(1, 1), count: integer(1, 65535), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: {} },
  media_relay_error: { protocolId: 6, messageType: 5, domain: 'GooglePQShare/Protocol/MediaRelayError/v1', maximumBytes: 4096, required: { version: integer(1, 1), message: text(240), sequence: integer(0), createdAt: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: {} },
  media_frame_metadata: { protocolId: 6, messageType: 6, domain: 'GooglePQShare/Protocol/MediaFrameMetadata/v1', maximumBytes: 8 * 1024, required: { version: integer(1, 1), callId: text(128), kind: text(16), layer: integer(0, 2), streamId: text(256), redundantSequence: integer(-1, 0xffffffff) }, optional: { mime: text(128), start: boolean(), final: boolean(), durationMs: integer(0, 60000) } },
  media_keyframe_request: { protocolId: 6, messageType: 7, domain: 'GooglePQShare/Protocol/MediaKeyframeRequest/v1', maximumBytes: 8 * 1024, required: { version: integer(1, 1), type: text(64), targetTag: text(64), kind: text(16), layer: integer(0, 2), sentAt: integer(0), sequence: integer(0), expiresAt: integer(0), replayId: text(32) }, optional: {} },
  onion_rendezvous: { protocolId: 7, messageType: 1, domain: 'GooglePQShare/Protocol/OnionRendezvous/v1', maximumBytes: 96 * 1024, required: { version: integer(2, 2), transport: text(64), inviteCode: text(65536), createdAt: integer(0), expiresAt: integer(0), authorFingerprint: text(256), targetFingerprint: text(256) }, optional: {} },
  onion_rendezvous_ciphertext: { protocolId: 7, messageType: 2, domain: 'GooglePQShare/Protocol/OnionRendezvousCiphertext/v1', maximumBytes: 128 * 1024, required: { version: integer(1, 1), compression: text(32), nonce: bytes(12), ciphertext: bytes(112 * 1024), tag: bytes(16) }, optional: {} },
  transparency_checkpoint_core: { protocolId: 8, messageType: 1, domain: 'GooglePQShare/Protocol/TransparencyCheckpoint/v1', maximumBytes: 128 * 1024, required: { protocol: text(64), identityFingerprint: text(64), identityPublicKey: text(16384), sequence: integer(1, 1_000_000_000), previousCheckpointHash: text(64), identityRecordSequence: integer(1, 1_000_000_000), identityRecordHash: text(64), historyRoot: text(64), routeCommitment: text(64), deviceCommitment: text(64), issuedAt: text(32), expiresAt: text(32), lookup: object(4096) }, optional: {} },
  transparency_checkpoint_hash: { protocolId: 8, messageType: 2, domain: 'GooglePQShare/Protocol/TransparencyCheckpointHash/v1', maximumBytes: 160 * 1024, required: { core: object(128 * 1024), signature: text(16384) }, optional: {} },
  transparency_witness_core: { protocolId: 8, messageType: 3, domain: 'GooglePQShare/Protocol/TransparencyWitness/v1', maximumBytes: 64 * 1024, required: { protocol: text(64), checkpointHash: text(64), checkpointSequence: integer(1, 1_000_000_000), subjectFingerprint: text(64), witnessFingerprint: text(64), witnessPublicKey: text(16384), algorithm: text(64), observedAt: text(32) }, optional: {} },
  transparency_witness_hash: { protocolId: 8, messageType: 4, domain: 'GooglePQShare/Protocol/TransparencyWitnessHash/v1', maximumBytes: 96 * 1024, required: { core: object(64 * 1024), signature: text(16384) }, optional: {} }
})

function fieldBytes(value) {
  return encodeCanonicalCbor(value, { maximumBytes: 1024 * 1024 }).length
}

function validateField(name, value, rule) {
  if (rule.type === 'string') {
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > rule.maximumBytes) throw new Error(`Protocol field ${name} is not a bounded text string`)
    return
  }
  if (rule.type === 'integer') {
    if (!Number.isSafeInteger(value) || value < rule.minimum || value > rule.maximum) throw new Error(`Protocol field ${name} is outside its integer range`)
    return
  }
  if (rule.type === 'boolean') {
    if (typeof value !== 'boolean') throw new Error(`Protocol field ${name} is not Boolean`)
    return
  }
  if (rule.type === 'bytes') {
    if (!(Buffer.isBuffer(value) || value instanceof Uint8Array) || value.length > rule.maximumBytes) throw new Error(`Protocol field ${name} is not a bounded byte string`)
    return
  }
  if (rule.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value) || Buffer.isBuffer(value) || fieldBytes(value) > rule.maximumBytes) throw new Error(`Protocol field ${name} is not a bounded object`)
    return
  }
  if (rule.type === 'array') {
    if (!Array.isArray(value) || value.length > rule.maximumItems || fieldBytes(value) > rule.maximumBytes) throw new Error(`Protocol field ${name} is not a bounded array`)
    return
  }
  throw new Error(`Unknown protocol field rule for ${name}`)
}

export function validateProtocolBody(name, body) {
  const schema = schemas[name]
  if (!schema) throw new Error(`Unknown protocol message type ${name}`)
  if (!body || typeof body !== 'object' || Array.isArray(body) || Buffer.isBuffer(body)) throw new Error('Protocol message body must be an object')
  const allowed = new Set([...Object.keys(schema.required), ...Object.keys(schema.optional)])
  for (const key of Object.keys(body)) if (!allowed.has(key)) throw new Error(`Unknown field ${key} is forbidden in ${name}`)
  for (const [key, rule] of Object.entries(schema.required)) {
    if (!Object.hasOwn(body, key)) throw new Error(`Required field ${key} is missing from ${name}`)
    validateField(key, body[key], rule)
  }
  for (const [key, rule] of Object.entries(schema.optional)) if (Object.hasOwn(body, key)) validateField(key, body[key], rule)
  const encoded = encodeCanonicalCbor(body, { maximumBytes: schema.maximumBytes, maximumTextBytes: schema.maximumBytes, maximumByteStringBytes: schema.maximumBytes })
  encoded.fill(0)
  return body
}

function parseTime(value) {
  if (Number.isSafeInteger(value) && value >= 0) return value
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function replayBytes(value, body) {
  if (Buffer.isBuffer(value) && value.length === 16) return Buffer.from(value)
  if (typeof value === 'string') {
    const compact = value.replace(/-/g, '')
    if (/^[0-9a-fA-F]{32}$/.test(compact)) return Buffer.from(compact, 'hex')
  }
  return createHash('sha256').update(encodeCanonicalCbor(body)).digest().subarray(0, 16)
}

function envelopeFor(name, body, metadata = {}) {
  const schema = schemas[name]
  validateProtocolBody(name, body)
  const sequenceCandidate = metadata.sequence ?? body.sequence ?? body.epoch ?? body.authorizationSequence ?? 0
  const sequence = Number(sequenceCandidate)
  if (!Number.isSafeInteger(sequence) || sequence < 0) throw new Error('Protocol sequence must be a non-negative safe integer')
  const createdAt = parseTime(metadata.createdAt ?? body.createdAt ?? body.issuedAt ?? body.committedAt)
  const expiresAt = parseTime(metadata.expiresAt ?? body.expiresAt)
  if (expiresAt && createdAt && expiresAt <= createdAt) throw new Error('Protocol expiration must be after creation')
  return [MAGIC, SERIALIZATION_VERSION, schema.protocolId, 1, schema.messageType, 1, sequence, createdAt, expiresAt, replayBytes(metadata.replayId ?? body.replayId ?? body.requestId ?? body.proposalId ?? body.voteId ?? body.commitId ?? body.recordHash, body), body]
}

export function protocolTranscript(name, body, metadata = {}) {
  const schema = schemas[name]
  if (!schema) throw new Error(`Unknown protocol message type ${name}`)
  const envelope = envelopeFor(name, body, metadata)
  const encoded = encodeCanonicalCbor(envelope, { maximumBytes: schema.maximumBytes + 1024, maximumTextBytes: schema.maximumBytes, maximumByteStringBytes: schema.maximumBytes })
  const hash = createHash('sha256').update(encodeCanonicalCbor(['GooglePQShare/ProtocolTranscript/v1', schema.domain, encoded])).digest()
  return { envelope, encoded, hash }
}

export function protocolSignatureBytes(name, body, metadata = {}) {
  const { hash, encoded } = protocolTranscript(name, body, metadata)
  encoded.fill(0)
  const output = encodeCanonicalCbor(['GooglePQShare/ProtocolSignature/v1', schemas[name].domain, hash])
  hash.fill(0)
  return output
}

export function protocolAadBytes(name, body, metadata = {}) {
  const { hash, encoded } = protocolTranscript(name, body, metadata)
  encoded.fill(0)
  const output = encodeCanonicalCbor(['GooglePQShare/ProtocolAAD/v1', schemas[name].domain, hash])
  hash.fill(0)
  return output
}

export function encodeProtocolMessage(name, body, metadata = {}) {
  const schema = schemas[name]
  const { envelope, hash, encoded } = protocolTranscript(name, body, metadata)
  encoded.fill(0)
  const packet = encodeCanonicalCbor([envelope, hash], { maximumBytes: schema.maximumBytes + 2048, maximumTextBytes: schema.maximumBytes, maximumByteStringBytes: schema.maximumBytes })
  hash.fill(0)
  return packet
}

export function decodeProtocolMessage(name, value, options = {}) {
  const schema = schemas[name]
  if (!schema) throw new Error(`Unknown protocol message type ${name}`)
  const packet = Buffer.from(value)
  const decoded = decodeCanonicalCbor(packet, { maximumBytes: schema.maximumBytes + 2048, maximumTextBytes: schema.maximumBytes, maximumByteStringBytes: schema.maximumBytes })
  if (!Array.isArray(decoded) || decoded.length !== 2 || !Array.isArray(decoded[0]) || decoded[0].length !== 11 || !Buffer.isBuffer(decoded[1]) || decoded[1].length !== 32) throw new Error('Protocol packet has an invalid envelope shape')
  const envelope = decoded[0]
  if (!Buffer.isBuffer(envelope[0]) || !envelope[0].equals(MAGIC) || envelope[1] !== SERIALIZATION_VERSION || envelope[2] !== schema.protocolId || envelope[3] !== 1 || envelope[4] !== schema.messageType || envelope[5] !== 1) throw new Error('Protocol downgrade or message-type substitution was rejected')
  if (!Number.isSafeInteger(envelope[6]) || envelope[6] < 0 || !Number.isSafeInteger(envelope[7]) || envelope[7] < 0 || !Number.isSafeInteger(envelope[8]) || envelope[8] < 0 || !Buffer.isBuffer(envelope[9]) || envelope[9].length !== 16) throw new Error('Protocol header fields are malformed')
  const body = validateProtocolBody(name, envelope[10])
  const encodedEnvelope = encodeCanonicalCbor(envelope, { maximumBytes: schema.maximumBytes + 1024, maximumTextBytes: schema.maximumBytes, maximumByteStringBytes: schema.maximumBytes })
  const expected = createHash('sha256').update(encodeCanonicalCbor(['GooglePQShare/ProtocolTranscript/v1', schema.domain, encodedEnvelope])).digest()
  encodedEnvelope.fill(0)
  if (!expected.equals(decoded[1])) {
    expected.fill(0)
    throw new Error('Protocol transcript hash mismatch')
  }
  expected.fill(0)
  const now = Number(options.now ?? Date.now())
  if (options.rejectExpired !== false && envelope[8] && envelope[8] <= now) throw new Error('Protocol message expired')
  if (options.maximumClockSkewMs !== false && envelope[7] > now + Number(options.maximumClockSkewMs ?? 5 * 60 * 1000)) throw new Error('Protocol message creation time is too far in the future')
  return { body, header: { serializationVersion: envelope[1], protocolId: envelope[2], protocolVersion: envelope[3], messageType: envelope[4], messageVersion: envelope[5], sequence: envelope[6], createdAt: envelope[7], expiresAt: envelope[8], replayId: envelope[9].toString('hex'), transcriptHash: decoded[1].toString('hex') } }
}


export function decodeAnyProtocolMessage(value, allowedNames, options = {}) {
  const names = Array.isArray(allowedNames) ? allowedNames : []
  if (!names.length) throw new Error('At least one allowed protocol message type is required')
  const packet = Buffer.from(value)
  const maximumBytes = Math.max(...names.map(name => {
    const schema = schemas[name]
    if (!schema) throw new Error(`Unknown protocol message type ${name}`)
    return schema.maximumBytes + 2048
  }))
  const decoded = decodeCanonicalCbor(packet, { maximumBytes, maximumTextBytes: maximumBytes, maximumByteStringBytes: maximumBytes })
  if (!Array.isArray(decoded) || decoded.length !== 2 || !Array.isArray(decoded[0]) || decoded[0].length !== 11) throw new Error('Protocol packet has an invalid envelope shape')
  const protocolId = decoded[0][2]
  const messageType = decoded[0][4]
  const name = names.find(candidate => schemas[candidate].protocolId === protocolId && schemas[candidate].messageType === messageType)
  if (!name) throw new Error('Protocol message type is not allowed in this context')
  return { name, ...decodeProtocolMessage(name, packet, options) }
}

export function protocolReplayKey(name, value) {
  return decodeProtocolMessage(name, value, { rejectExpired: false, maximumClockSkewMs: false }).header.replayId
}

export function protocolSchemaManifest() {
  return Object.fromEntries(Object.entries(schemas).map(([name, schema]) => [name, { protocolId: schema.protocolId, protocolVersion: 1, messageType: schema.messageType, messageVersion: 1, domain: schema.domain, maximumBytes: schema.maximumBytes, requiredFields: Object.fromEntries(Object.entries(schema.required).map(([field, rule]) => [field, { ...rule }])), optionalFields: Object.fromEntries(Object.entries(schema.optional).map(([field, rule]) => [field, { ...rule }])), unknownFields: 'reject' }]))
}

export const protocolSerializationConstants = Object.freeze({ magicHex: MAGIC.toString('hex'), serializationVersion: SERIALIZATION_VERSION, schemas: protocolSchemaManifest() })
