import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { appendLocalIdentityRecord, appendLocalTransparencyCheckpoint, attachLocalTransparencyWitnesses, createIdentityTransparencyBundle, ingestIdentityTransparency, sanitizeTransparencyStore, transparencySummaries } from '../electron/identityTransparency.mjs'
import { encodeProtocolMessage, protocolSignatureBytes } from '../electron/protocolSerialization.mjs'
import { createWitnessAttestation, witnessAssessment } from '../electron/transparencyWitness.mjs'

function identity() {
  const pair = generateKeyPairSync('ed25519')
  const publicBytes = pair.publicKey.export({ type: 'spki', format: 'der' })
  const publicKey = Buffer.from(publicBytes).toString('base64url')
  const fingerprint = createHash('sha256').update(publicBytes).digest('hex')
  return {
    publicKey,
    fingerprint,
    signer: async message => ({
      algorithm: 'Ed25519-test-only',
      publicKey,
      fingerprint,
      signature: sign(null, Buffer.from(message), pair.privateKey).toString('base64url')
    }),
    verifier: async value => {
      try {
        const key = { key: Buffer.from(value.publicKey, 'base64url'), type: 'spki', format: 'der' }
        return verify(null, Buffer.from(value.message), key, Buffer.from(value.signature, 'base64url'))
      } catch {
        return false
      }
    }
  }
}

function signedRecordHash(core, signature) {
  const packet = encodeProtocolMessage('identity_record_hash', { core, signature }, { sequence: core.sequence, createdAt: core.issuedAt, replayId: core.previousRecordHash || core.identityFingerprint.slice(0, 32) })
  try { return createHash('sha256').update(packet).digest('hex') } finally { packet.fill(0) }
}

const onionA = `${'a'.repeat(56)}.onion`
const onionB = `${'b'.repeat(56)}.onion`
const nostrA = '1'.repeat(64)
const nostrB = '2'.repeat(64)
const route = (version, onion, nostrPubkey, magnetDht) => [{ routeVersion: version, endpoints: { onion, nostrPubkey, magnetDht, googleStun: false } }]

const alice = identity()
let aliceStore = sanitizeTransparencyStore({})
let update = await appendLocalIdentityRecord(aliceStore, { routeBindings: route(1, onionA, nostrA, 'magnet:?xt=urn:btih:alpha') }, alice.signer)
aliceStore = update.store
assert.equal(update.appended, true)
assert.equal(update.latest.sequence, 1)
update = await appendLocalIdentityRecord(aliceStore, { routeBindings: route(1, onionA, nostrA, 'magnet:?xt=urn:btih:alpha') }, alice.signer)
assert.equal(update.appended, false)
update = await appendLocalIdentityRecord(aliceStore, { routeBindings: route(2, onionB, nostrB, 'magnet:?xt=urn:btih:beta') }, alice.signer)
aliceStore = update.store
assert.equal(update.latest.previousRecordHash, aliceStore.local.records[0].recordHash)
update = await appendLocalIdentityRecord(aliceStore, { routeBindings: route(3, onionA, nostrA, 'magnet:?xt=urn:btih:alpha') }, alice.signer)
aliceStore = update.store
assert.equal(update.latest.sequence, 3)

const aliceBundle = createIdentityTransparencyBundle(aliceStore, { onion: onionA, nostrPubkey: nostrA, magnetDht: 'magnet:?xt=urn:btih:alpha' })
let observer = sanitizeTransparencyStore({})
let ingested = await ingestIdentityTransparency(observer, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: aliceBundle.historyTail,
  presentedRoutes: aliceBundle.presentedRoutes,
  claims: []
}, alice.verifier)
observer = ingested.store
assert.equal(ingested.rejected, false)
assert.equal(ingested.peer.records.length, 3)
assert.ok(ingested.peer.warnings.some(item => item.code === 'old_key_reappeared'))
assert.equal(transparencySummaries(observer).peers[alice.fingerprint].sequence, 3)

const gapIdentity = identity()
let gapStore = sanitizeTransparencyStore({})
let gapUpdate = await appendLocalIdentityRecord(gapStore, { routeBindings: route(1, onionA, nostrA, 'magnet:?xt=urn:btih:one') }, gapIdentity.signer)
gapStore = gapUpdate.store
gapUpdate = await appendLocalIdentityRecord(gapStore, { routeBindings: route(5, onionB, nostrB, 'magnet:?xt=urn:btih:two') }, gapIdentity.signer)
gapStore = gapUpdate.store
const gapRecords = structuredClone(gapStore.local.records)
const { signature: ignoredGapSignature, recordHash: ignoredGapHash, ...gapSecondCore } = gapRecords[1]
gapSecondCore.routes.routeVersion = 5
const gapSecondSignature = (await gapIdentity.signer(protocolSignatureBytes('identity_record_core', gapSecondCore, { sequence: gapSecondCore.sequence, createdAt: gapSecondCore.issuedAt, replayId: gapSecondCore.previousRecordHash || gapSecondCore.identityFingerprint.slice(0, 32) }))).signature
const gapSecondRecord = { ...gapSecondCore, signature: gapSecondSignature, recordHash: signedRecordHash(gapSecondCore, gapSecondSignature) }
const gapBundle = {
  historyTail: [gapRecords[0], gapSecondRecord],
  presentedRoutes: { onion: onionB, nostrPubkey: nostrB, magnetDht: 'magnet:?xt=urn:btih:two' }
}
const gapResult = await ingestIdentityTransparency({}, {
  reporterFingerprint: gapIdentity.fingerprint,
  expectedFingerprint: gapIdentity.fingerprint,
  historyTail: gapBundle.historyTail,
  presentedRoutes: gapBundle.presentedRoutes,
  claims: []
}, gapIdentity.verifier)
assert.ok(gapResult.peer.warnings.some(item => item.code === 'route_sequence_gap'))

const tailOnly = await ingestIdentityTransparency({}, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: [aliceBundle.historyTail.at(-1)],
  presentedRoutes: aliceBundle.presentedRoutes,
  claims: []
}, alice.verifier)
assert.ok(tailOnly.peer.warnings.some(item => item.code === 'sequence_gap'))

const uncommitted = await ingestIdentityTransparency({}, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: aliceBundle.historyTail,
  presentedRoutes: { onion: `${'c'.repeat(56)}.onion`, nostrPubkey: '3'.repeat(64), magnetDht: 'magnet:?xt=urn:btih:unknown' },
  claims: []
}, alice.verifier)
assert.ok(uncommitted.peer.warnings.some(item => item.code === 'uncommitted_route' && item.active))
const recommitted = await ingestIdentityTransparency(uncommitted.store, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: aliceBundle.historyTail,
  presentedRoutes: aliceBundle.presentedRoutes,
  claims: []
}, alice.verifier)
assert.ok(!recommitted.peer.warnings.some(item => item.code === 'uncommitted_route' && item.active), 'a current route that is committed by the signed identity history must clear a stale presented-route alert')

const rogueDevice = identity()
const unauthorizedIssuedAt = new Date().toISOString()
const unauthorizedCertificateCore = {
  version: 1,
  deviceFingerprint: rogueDevice.fingerprint,
  devicePublicKey: rogueDevice.publicKey,
  algorithm: 'Ed25519-test-only',
  label: 'Unrecognized device',
  issuedAt: unauthorizedIssuedAt,
  authorizationSequence: 1,
  issuerFingerprint: alice.fingerprint
}
const unauthorizedCertificateSignature = (await rogueDevice.signer(protocolSignatureBytes('identity_device_certificate_core', unauthorizedCertificateCore, { sequence: unauthorizedCertificateCore.authorizationSequence, createdAt: unauthorizedCertificateCore.issuedAt, replayId: unauthorizedCertificateCore.deviceFingerprint.slice(0, 32) }))).signature
const unauthorizedRecordCore = {
  protocol: 'GPQ-IdentityLog/1',
  identityFingerprint: alice.fingerprint,
  identityPublicKey: alice.publicKey,
  sequence: 1,
  previousRecordHash: '',
  issuedAt: unauthorizedIssuedAt,
  devices: [{ ...unauthorizedCertificateCore, authorizationSignature: unauthorizedCertificateSignature }],
  revokedDevices: [],
  routes: {
    routeVersion: 0,
    onionKeyIds: [],
    nostrMailboxKeyHashes: [],
    dhtCapabilityHashes: [],
    googleStunAllowed: false
  }
}
const unauthorizedSignature = (await alice.signer(protocolSignatureBytes('identity_record_core', unauthorizedRecordCore, { sequence: unauthorizedRecordCore.sequence, createdAt: unauthorizedRecordCore.issuedAt, replayId: unauthorizedRecordCore.previousRecordHash || unauthorizedRecordCore.identityFingerprint.slice(0, 32) }))).signature
const unauthorizedRecord = { ...unauthorizedRecordCore, signature: unauthorizedSignature, recordHash: signedRecordHash(unauthorizedRecordCore, unauthorizedSignature) }
const unauthorizedResult = await ingestIdentityTransparency({}, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: [unauthorizedRecord],
  presentedRoutes: {},
  claims: []
}, alice.verifier)
assert.ok(unauthorizedResult.peer.warnings.some(item => item.code === 'unauthorized_device'))

const resetIdentity = identity()
let resetStore = sanitizeTransparencyStore({})
resetStore = (await appendLocalIdentityRecord(resetStore, { routeBindings: route(1, onionB, nostrB, 'magnet:?xt=urn:btih:reset') }, resetIdentity.signer)).store
const resetBundle = createIdentityTransparencyBundle(resetStore, {})
const resetResult = await ingestIdentityTransparency({}, {
  reporterFingerprint: resetIdentity.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: resetBundle.historyTail,
  presentedRoutes: {},
  claims: []
}, resetIdentity.verifier)
assert.equal(resetResult.rejected, true)
assert.ok(resetResult.peer.warnings.some(item => item.code === 'identity_reset'))

const bob = identity()
let bobStore = sanitizeTransparencyStore({})
bobStore = (await appendLocalIdentityRecord(bobStore, { routeBindings: route(1, onionB, nostrB, 'magnet:?xt=urn:btih:bob') }, bob.signer)).store
const bobBundle = createIdentityTransparencyBundle(bobStore, {})
const carol = identity()
let carolStore = sanitizeTransparencyStore({})
carolStore = (await appendLocalIdentityRecord(carolStore, { routeBindings: route(1, onionA, nostrA, 'magnet:?xt=urn:btih:carol') }, carol.signer)).store
const carolBundle = createIdentityTransparencyBundle(carolStore, {})
const claimedFingerprint = 'f'.repeat(64)
let gossipStore = sanitizeTransparencyStore({})
let gossip = await ingestIdentityTransparency(gossipStore, {
  reporterFingerprint: bob.fingerprint,
  expectedFingerprint: bob.fingerprint,
  historyTail: bobBundle.historyTail,
  presentedRoutes: {},
  claims: [{ identityFingerprint: claimedFingerprint, sequence: 7, recordHash: 'a'.repeat(64) }]
}, bob.verifier)
gossipStore = gossip.store
gossip = await ingestIdentityTransparency(gossipStore, {
  reporterFingerprint: carol.fingerprint,
  expectedFingerprint: carol.fingerprint,
  historyTail: carolBundle.historyTail,
  presentedRoutes: {},
  claims: [{ identityFingerprint: claimedFingerprint, sequence: 7, recordHash: 'b'.repeat(64) }]
}, carol.verifier)
assert.ok(gossip.store.peers[claimedFingerprint].warnings.some(item => item.code === 'history_conflict'))

const tampered = structuredClone(aliceBundle.historyTail)
tampered[0].routes.routeVersion = 99
await assert.rejects(() => ingestIdentityTransparency({}, {
  reporterFingerprint: alice.fingerprint,
  expectedFingerprint: alice.fingerprint,
  historyTail: tampered,
  presentedRoutes: {},
  claims: []
}, alice.verifier), /record hash|signature/i)

// Direct encrypted peer gossip does not itself prove that the independent witness network
// was reachable.  An unwitnessed but otherwise valid checkpoint is therefore informational,
// not an active security warning.  Explicit witness-network lookup can promote it to an
// under-quorum warning, and a later direct exchange must resolve that stale warning again.
const witnessSubject = identity()
let witnessStore = sanitizeTransparencyStore({})
witnessStore = (await appendLocalIdentityRecord(witnessStore, { routeBindings: route(1, onionA, nostrA, 'magnet:?xt=urn:btih:witness-subject') }, witnessSubject.signer)).store
const witnessCheckpointResult = await appendLocalTransparencyCheckpoint(witnessStore, { now: Date.now(), blindingSecret: Buffer.alloc(32, 7).toString('base64url') }, witnessSubject.signer)
witnessStore = witnessCheckpointResult.store
assert.equal(witnessAssessment(witnessCheckpointResult.checkpoint).level, 'notice')
assert.equal(witnessAssessment(witnessCheckpointResult.checkpoint).status, 'witnesses-unavailable')
const witnessBundle = createIdentityTransparencyBundle(witnessStore, {})
let directWitnessResult = await ingestIdentityTransparency({}, {
  reporterFingerprint: witnessSubject.fingerprint,
  expectedFingerprint: witnessSubject.fingerprint,
  historyTail: witnessBundle.historyTail,
  presentedRoutes: {},
  claims: [],
  witnessBundle: witnessBundle.witnessBundle
}, witnessSubject.verifier)
assert.equal(directWitnessResult.peer.status, 'verified')
assert.ok(directWitnessResult.peer.warnings.some(item => item.active && item.code === 'witnesses_unavailable' && item.severity === 'notice'))
assert.ok(!directWitnessResult.peer.warnings.some(item => item.active && item.code === 'insufficient_witnesses'))

const reachableWitnessResult = await ingestIdentityTransparency(directWitnessResult.store, {
  reporterFingerprint: witnessSubject.fingerprint,
  expectedFingerprint: witnessSubject.fingerprint,
  historyTail: witnessBundle.historyTail,
  presentedRoutes: {},
  claims: [],
  witnessBundle: witnessBundle.witnessBundle,
  witnessesReachable: true
}, witnessSubject.verifier)
assert.equal(reachableWitnessResult.peer.status, 'warning')
assert.ok(reachableWitnessResult.peer.warnings.some(item => item.active && item.code === 'insufficient_witnesses' && item.severity === 'warning'))
assert.ok(!reachableWitnessResult.peer.warnings.some(item => item.active && item.code === 'witnesses_unavailable'))

// Returning to a direct-only exchange must clear the stale under-quorum warning.
directWitnessResult = await ingestIdentityTransparency(reachableWitnessResult.store, {
  reporterFingerprint: witnessSubject.fingerprint,
  expectedFingerprint: witnessSubject.fingerprint,
  historyTail: witnessBundle.historyTail,
  presentedRoutes: {},
  claims: [],
  witnessBundle: witnessBundle.witnessBundle,
  witnessesReachable: false
}, witnessSubject.verifier)
assert.equal(directWitnessResult.peer.status, 'verified')
assert.ok(directWitnessResult.peer.warnings.some(item => item.active && item.code === 'witnesses_unavailable' && item.severity === 'notice'))
assert.ok(!directWitnessResult.peer.warnings.some(item => item.active && item.code === 'insufficient_witnesses'))
assert.equal(transparencySummaries(directWitnessResult.store).peers[witnessSubject.fingerprint].witnessAssessment.status, 'witnesses-unavailable')

// Two cryptographically distinct witness identities must promote the local checkpoint to a
// genuine 2/2 witnessed state without altering the checkpoint hash or lowering the threshold.
const witnessC = identity()
const witnessD = identity()
const checkpointBeforeWitnesses = witnessCheckpointResult.checkpoint
const attestationC = await createWitnessAttestation(checkpointBeforeWitnesses, witnessC.signer)
const attestationD = await createWitnessAttestation(checkpointBeforeWitnesses, witnessD.signer)
const witnessedLocal = await attachLocalTransparencyWitnesses(witnessCheckpointResult.store, [attestationC, attestationD], witnessSubject.verifier)
assert.equal(witnessedLocal.checkpoint.checkpointHash, checkpointBeforeWitnesses.checkpointHash)
assert.equal(witnessedLocal.checkpoint.witnesses.length, 2)
assert.equal(witnessedLocal.assessment.level, 'verified')
assert.equal(witnessedLocal.assessment.status, 'witnessed')
assert.equal(witnessedLocal.assessment.independentWitnesses, 2)
assert.equal(witnessedLocal.assessment.requiredWitnesses, 2)

const witnessInput = bundle => ({
  reporterFingerprint: witnessSubject.fingerprint,
  expectedFingerprint: witnessSubject.fingerprint,
  ...bundle
})
const legacyAlert = {
  code: 'checkpoint_consistency_failure', message: 'Legacy checkpoint warning', severity: 'danger', active: true,
  details: { previousSequence: 1, observedSequence: 1 },
  firstSeenAt: new Date().toISOString(), lastSeenAt: new Date().toISOString()
}
directWitnessResult.store.peers[witnessSubject.fingerprint].warnings.push(legacyAlert)
const repeated = await ingestIdentityTransparency(directWitnessResult.store, witnessInput(witnessBundle), witnessSubject.verifier)
assert.ok(!repeated.peer.warnings.some(item => item.active && item.code === legacyAlert.code))

const checkpointOptions = { blindingSecret: Buffer.alloc(32, 7).toString('base64url') }
const successor = await appendLocalTransparencyCheckpoint(witnessStore, { ...checkpointOptions, now: Date.now() + 1000 }, witnessSubject.signer)
const successorBundle = createIdentityTransparencyBundle(successor.store)
const advanced = await ingestIdentityTransparency(repeated.store, witnessInput(successorBundle), witnessSubject.verifier)
assert.equal(advanced.peer.checkpoints.at(-1).checkpointHash, successor.checkpoint.checkpointHash)
const third = await appendLocalTransparencyCheckpoint(successor.store, { ...checkpointOptions, now: Date.now() + 2000 }, witnessSubject.signer)
const fourth = await appendLocalTransparencyCheckpoint(third.store, { ...checkpointOptions, now: Date.now() + 3000 }, witnessSubject.signer)
const fourthBundle = createIdentityTransparencyBundle(fourth.store)
const brokenBundle = structuredClone(fourthBundle)
brokenBundle.witnessBundle.consistencyProof.chain.at(-1).previousCheckpointHash = 'a'.repeat(64)
const broken = await ingestIdentityTransparency(advanced.store, witnessInput(brokenBundle), witnessSubject.verifier)
assert.ok(broken.peer.warnings.some(item => item.active && item.code === legacyAlert.code))
assert.equal(broken.peer.checkpoints.at(-1).sequence, 2)
const caughtUp = await ingestIdentityTransparency(broken.store, witnessInput(fourthBundle), witnessSubject.verifier)
assert.equal(caughtUp.peer.checkpoints.at(-1).sequence, 4)
assert.ok(!caughtUp.peer.warnings.some(item => item.active && item.code === legacyAlert.code))

const fork = await appendLocalTransparencyCheckpoint(third.store, { ...checkpointOptions, now: Date.now() + 4000 }, witnessSubject.signer)
const forked = await ingestIdentityTransparency(caughtUp.store, witnessInput(createIdentityTransparencyBundle(fork.store)), witnessSubject.verifier)
const replayAfterFork = await ingestIdentityTransparency(forked.store, witnessInput(fourthBundle), witnessSubject.verifier)
assert.ok(replayAfterFork.peer.warnings.some(item => item.active && item.code === 'checkpoint_equivocation'))
assert.equal(replayAfterFork.peer.checkpoints.at(-1).checkpointHash, fourth.checkpoint.checkpointHash)

process.stdout.write('Identity transparency and route-history tests passed\n')
