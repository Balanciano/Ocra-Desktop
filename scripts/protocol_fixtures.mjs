const baseTime = 1700000000000
const expiresAt = baseTime + 3600000
const idA = '00000000-0000-4000-8000-000000000001'
const idB = '00000000-0000-4000-8000-000000000002'
const fingerprint = '11'.repeat(32)
const fingerprintB = '22'.repeat(32)
const hash = '33'.repeat(32)
const replayId = '44'.repeat(16)
const publicKey = 'AQIDBA'
const signature = 'BQYHCA'
const onion = `${'a'.repeat(56)}.onion`

export const protocolFixtureMetadata = Object.freeze({ baseTime, expiresAt, replayId })

export const protocolFixtures = Object.freeze({
  identity_device_certificate_core: { version: 1, deviceFingerprint: fingerprint, devicePublicKey: publicKey, algorithm: 'ML-DSA-65', label: 'Primary device', issuedAt: new Date(baseTime).toISOString(), authorizationSequence: 1, issuerFingerprint: fingerprint },
  identity_record_core: { protocol: 'GPQ-IdentityLog/1', identityFingerprint: fingerprint, identityPublicKey: publicKey, sequence: 1, previousRecordHash: '', issuedAt: new Date(baseTime).toISOString(), devices: [], revokedDevices: [], routes: { routeVersion: 1, onionKeyIds: [onion], nostrMailboxKeyHashes: [hash], dhtCapabilityHashes: [hash], googleStunAllowed: false } },
  identity_record_hash: { core: { protocol: 'GPQ-IdentityLog/1', identityFingerprint: fingerprint, sequence: 1 }, signature },
  identity_gossip_bundle: { protocol: 'GPQ-IdentityLog/1', historyTail: [], presentedRoutes: { onion }, claims: [{ identityFingerprint: fingerprintB, sequence: 2, recordHash: hash }] },
  transparency_checkpoint_core: { protocol: 'GPQ-TransparencyCheckpoint/1', identityFingerprint: fingerprint, identityPublicKey: publicKey, sequence: 1, previousCheckpointHash: '', identityRecordSequence: 1, identityRecordHash: hash, historyRoot: hash, routeCommitment: hash, deviceCommitment: hash, issuedAt: new Date(baseTime).toISOString(), expiresAt: new Date(expiresAt).toISOString(), lookup: { epoch: '2023-11-14', tag: hash } },
  transparency_checkpoint_hash: { core: { protocol: 'GPQ-TransparencyCheckpoint/1', identityFingerprint: fingerprint, sequence: 1 }, signature },
  transparency_witness_core: { protocol: 'GPQ-TransparencyWitness/1', checkpointHash: hash, checkpointSequence: 1, subjectFingerprint: fingerprint, witnessFingerprint: fingerprintB, witnessPublicKey: publicKey, algorithm: 'ML-DSA-65', observedAt: new Date(baseTime).toISOString() },
  transparency_witness_hash: { core: { protocol: 'GPQ-TransparencyWitness/1', checkpointHash: hash, checkpointSequence: 1 }, signature },
  group_state: { version: 1, id: idA, name: 'Vector group', epoch: 2, mailboxKeyVersion: 3, mediaRelays: ['wss://relay.example/'], members: [{ fingerprint, approved: true }] },
  group_key_package: { groupSecret: 'A'.repeat(43), groupRoutingSecret: 'B'.repeat(43), keyVersion: 3, bootstrapSecret: 'C'.repeat(43), bootstrapKemPrivateKey: 'private', bootstrapKemPublicKey: 'public', bootstrapCapability: 'D'.repeat(43), bootstrapCapabilityId: '55'.repeat(16), bootstrapAbusePolicy: { proofOfWorkDifficulty: 18 } },
  governance_proposal: { version: 1, proposalId: idA, groupId: idB, epoch: 2, baseStateHash: hash, action: 'update_media_relays', payload: { mediaRelays: ['wss://relay.example/'] }, proposerFingerprint: fingerprint, proposerPubkey: '66'.repeat(32), createdAt: baseTime, expiresAt },
  governance_vote: { version: 1, voteId: idA, groupId: idB, proposalId: idA, epoch: 2, voterFingerprint: fingerprint, voterPubkey: '66'.repeat(32), approve: true, createdAt: baseTime },
  governance_commit: { version: 1, commitId: idA, groupId: idB, epoch: 2, previousState: { epoch: 1 }, previousStateHash: hash, resultingStateHash: '77'.repeat(32), proposal: { proposalId: idA }, votes: [{ voteId: idB }], threshold: 1, committerFingerprint: fingerprint, committerPubkey: '66'.repeat(32), committedAt: baseTime },
  bootstrap_invitation: { version: 4, suite: 'GPQ-Bootstrap-PQ/3', kem: 'ML-KEM-768', groupId: idA, groupName: 'Vector group', bootstrapPubkey: '66'.repeat(32), bootstrapKemPublicKey: 'kem-public', capability: 'D'.repeat(43), capabilityId: '55'.repeat(16), abusePolicy: { proofOfWorkDifficulty: 18 }, relays: ['wss://relay.example/'], createdAt: baseTime, expiresAt },
  bootstrap_join: { version: 4, type: 'gpq-group-join-request-v4', requestId: idA, groupId: idB, createdAt: baseTime, expiresAt, replyPubkey: '66'.repeat(32), replyKemPublicKey: 'kem-reply', applicant: { fingerprint, username: 'vector.user' } },
  bootstrap_admission: { version: 4, type: 'gpq-group-admission-v4', groupId: idA, requestId: idB, expiresAt, inviteCode: 'GPQO2:vector', responderFingerprint: fingerprint, responderPubkey: '66'.repeat(32), commit: { commitId: idA } },
  bootstrap_envelope: { version: 3, suite: 'GPQ-Bootstrap-PQ/3', kem: 'ML-KEM-768', messageType: 'gpq-group-join-request-v4', groupId: idA, kemCiphertext: 'cipher', protection: { cookie: 'cookie' }, salt: 'salt', nonce: 'nonce', ciphertext: 'ciphertext', tag: 'tag' },
  mailbox_event: { version: 1, id: idA, kind: 'chat_message', sentAt: baseTime, expiresAt, senderFingerprint: fingerprint, groupId: idB, text: 'Normative vector' },
  mailbox_snapshot: { version: 2, topic: hash, events: [{ id: idA, kind: 'chat_message' }] },
  mailbox_ciphertext: { version: 1, nonce: Buffer.alloc(12, 1), ciphertext: Buffer.from('ciphertext'), tag: Buffer.alloc(16, 2) },
  mailbox_compressed: { version: 1, compressed: 'compressed-data' },
  mailbox_dht_wrapper: { version: 1, topic: hash, envelope: { sequence: 7, payload: 'data' } },
  full_data_message: { kind: 'object_chunk', sequence: 7, createdAt: baseTime, expiresAt, replayId, payload: { objectId: idA, index: 0, data: 'AQID' } },
  full_data_ciphertext: { version: 1, nonce: Buffer.alloc(12, 3), ciphertext: Buffer.from('full-data'), tag: Buffer.alloc(16, 4) },
  media_relay_hello: { version: 1, roomId: hash, accessToken: 'A'.repeat(43), clientId: '88'.repeat(16), maximumLayer: 2, sequence: 1, createdAt: baseTime, expiresAt, replayId },
  media_relay_subscription: { version: 1, maximumLayer: 1, sequence: 2, createdAt: baseTime, expiresAt, replayId },
  media_relay_welcome: { version: 1, maximumLayer: 2, sequence: 1, createdAt: baseTime, expiresAt, replayId },
  media_relay_drop: { version: 1, count: 3, sequence: 2, createdAt: baseTime, expiresAt, replayId },
  media_relay_error: { version: 1, message: 'Rejected vector request', sequence: 3, createdAt: baseTime, expiresAt, replayId },
  media_frame_metadata: { version: 1, callId: idA, kind: 'audio', layer: 0, streamId: idB, redundantSequence: -1, mime: 'audio/webm;codecs=opus', start: true, final: false, durationMs: 100 },
  media_keyframe_request: { version: 1, type: 'keyframe_request', targetTag: 'A'.repeat(22), kind: 'video', layer: 1, sentAt: baseTime, sequence: 4, expiresAt, replayId },
  onion_rendezvous: { version: 2, transport: 'tor-onion-tcp', inviteCode: 'GPQO2:vector', createdAt: baseTime, expiresAt, authorFingerprint: fingerprint, targetFingerprint: fingerprintB },
  onion_rendezvous_ciphertext: { version: 1, compression: 'deflate-raw', nonce: Buffer.alloc(12, 5), ciphertext: Buffer.from('rendezvous'), tag: Buffer.alloc(16, 6) },
})

export function metadataForFixture(name, body) {
  return { sequence: body.sequence ?? body.epoch ?? body.authorizationSequence ?? 1, createdAt: body.createdAt ?? body.sentAt ?? body.issuedAt ?? body.committedAt ?? baseTime, expiresAt: body.expiresAt ?? 0, replayId: body.replayId ?? replayId }
}
