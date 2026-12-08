import { readMainContract, readPreloadContract, readRendererContract } from './source_contract.mjs'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createGroupBootstrapInvite, parseGroupBootstrapInvite } from '../electron/groupBootstrap.mjs'
import { BootstrapAbuseGuard, createJoinProtection, sanitizeBootstrapAbusePolicy, sanitizeBootstrapAbuseStats, validateJoinProtectionCheap } from '../electron/bootstrapAbuseGuard.mjs'
import { BootstrapAbusePolicySchema, BootstrapAbuseStatsSchema } from '../electron/ipc/contracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'
import { generateNostrPrivateKey, getNostrPublicKey } from '../electron/nostrCrypto.mjs'

function kemPublic(seed) {
  return Buffer.alloc(1184, seed).toString('base64url')
}

const groupId = randomUUID()
validateSchema(sanitizeBootstrapAbusePolicy(), BootstrapAbusePolicySchema)
validateSchema(sanitizeBootstrapAbuseStats(), BootstrapAbuseStatsSchema)
assert.throws(() => validateSchema({ version: 1, singleUse: false }, BootstrapAbusePolicySchema), /expected true/)
const bootstrapSecret = Buffer.alloc(32, 39).toString('base64url')
const privateInviteResult = createGroupBootstrapInvite({
  groupId,
  groupName: 'Private abuse guard',
  bootstrapSecret,
  bootstrapKemPublicKey: kemPublic(4),
  relays: ['wss://relay.example'],
  expiresSeconds: 3600,
  abusePolicy: { publiclyPosted: false, proofOfWorkDifficulty: 22, maximumPendingJoins: 4 }
})
const privateInvite = parseGroupBootstrapInvite(privateInviteResult.inviteCode)
assert.match(privateInviteResult.inviteCode, /^GPQG4:/)
assert.equal(privateInvite.version, 4)
assert.equal(privateInvite.abusePolicy.publiclyPosted, false)
assert.equal(privateInvite.abusePolicy.proofOfWorkDifficulty, 0)
assert.equal(privateInvite.abusePolicy.singleUse, true)
assert.equal(privateInvite.abusePolicy.maximumPendingJoins, 4)
assert.throws(() => parseGroupBootstrapInvite(privateInviteResult.inviteCode.replace(/^GPQG4:/, 'GPQG2:')), /lack/)

const senderPrivate = generateNostrPrivateKey()
const senderPubkey = getNostrPublicKey(senderPrivate)
const requestId = randomUUID()
const privateProtection = await createJoinProtection(privateInvite, senderPubkey, requestId)
assert.equal(privateProtection.proofOfWorkDifficulty, 0)
assert.equal(privateProtection.proofOfWorkNonce, '')
assert.equal(validateJoinProtectionCheap(privateProtection, privateInvite, senderPubkey).requestId, requestId)
assert.throws(() => validateJoinProtectionCheap({ ...privateProtection, cookie: `${privateProtection.cookie.startsWith('A') ? 'B' : 'A'}${privateProtection.cookie.slice(1)}` }, privateInvite, senderPubkey), /cookie/)
assert.throws(() => validateJoinProtectionCheap({ ...privateProtection, bucket: privateProtection.bucket - 8 }, privateInvite, senderPubkey), /cookie_expired/)

const publicInviteResult = createGroupBootstrapInvite({
  groupId: randomUUID(),
  groupName: 'Public abuse guard',
  bootstrapSecret: Buffer.alloc(32, 44).toString('base64url'),
  bootstrapKemPublicKey: kemPublic(5),
  relays: ['wss://relay.example'],
  expiresSeconds: 3600,
  abusePolicy: { publiclyPosted: true, proofOfWorkDifficulty: 10, maximumPendingJoins: 2 }
})
const publicInvite = parseGroupBootstrapInvite(publicInviteResult.inviteCode)
const publicSender = getNostrPublicKey(generateNostrPrivateKey())
const publicRequestId = randomUUID()
const publicProtection = await createJoinProtection(publicInvite, publicSender, publicRequestId)
assert.equal(publicProtection.proofOfWorkDifficulty, 10)
assert.ok(publicProtection.proofOfWorkNonce)
assert.equal(validateJoinProtectionCheap(publicProtection, publicInvite, publicSender).requestId, publicRequestId)
assert.throws(() => validateJoinProtectionCheap({ ...publicProtection, proofOfWorkNonce: Buffer.alloc(8, 255).toString('base64url') }, publicInvite, publicSender), /pow_invalid/)

assert.equal(sanitizeBootstrapAbusePolicy({ publiclyPosted: false, proofOfWorkDifficulty: 22 }).proofOfWorkDifficulty, 0)
assert.ok(sanitizeBootstrapAbusePolicy({ publiclyPosted: false }, { suspicious: true }).proofOfWorkDifficulty >= 14)

const replayGuard = new BootstrapAbuseGuard({ sourceLimit: 20, relayLimit: 20, globalLimit: 20 })
const firstInspection = replayGuard.inspect({
  groupId: privateInvite.groupId,
  sourcePubkey: senderPubkey,
  relay: 'wss://relay.example/',
  eventId: 'event-one',
  protection: privateProtection,
  invite: privateInvite,
  maximumPendingJoins: 4
})
assert.equal(firstInspection.protection.requestId, requestId)
assert.throws(() => replayGuard.inspect({
  groupId: privateInvite.groupId,
  sourcePubkey: senderPubkey,
  relay: 'wss://relay.example/',
  eventId: 'event-one',
  protection: privateProtection,
  invite: privateInvite,
  maximumPendingJoins: 4
}), /replay/)
assert.equal(replayGuard.stats(privateInvite.groupId).counters.replay, 1)
replayGuard.close()

const rateGuard = new BootstrapAbuseGuard({ sourceLimit: 1, relayLimit: 10, globalLimit: 10 })
rateGuard.inspect({ groupId, sourcePubkey: senderPubkey, relay: 'wss://relay.example/', eventId: 'rate-one', protection: privateProtection, invite: privateInvite, maximumPendingJoins: 4 })
const secondRateRequest = randomUUID()
const secondRateProtection = await createJoinProtection(privateInvite, senderPubkey, secondRateRequest)
assert.throws(() => rateGuard.inspect({ groupId, sourcePubkey: senderPubkey, relay: 'wss://relay.example/', eventId: 'rate-two', protection: secondRateProtection, invite: privateInvite, maximumPendingJoins: 4 }), /rateLimited/)
assert.equal(rateGuard.stats(groupId).counters.rateLimited, 1)
assert.ok(rateGuard.stats(groupId).activeBackoffs >= 1)
rateGuard.close()

const pendingGuard = new BootstrapAbuseGuard({ sourceLimit: 20, relayLimit: 20, globalLimit: 20 })
pendingGuard.accept(groupId, requestId, Date.now() + 3600000)
const pendingSender = getNostrPublicKey(generateNostrPrivateKey())
const pendingRequest = randomUUID()
const pendingProtection = await createJoinProtection(privateInvite, pendingSender, pendingRequest)
assert.throws(() => pendingGuard.inspect({ groupId, sourcePubkey: pendingSender, relay: 'wss://relay.example/', eventId: 'pending-two', protection: pendingProtection, invite: privateInvite, maximumPendingJoins: 1 }), /pendingLimit/)
assert.equal(pendingGuard.stats(groupId).counters.pendingLimit, 1)
pendingGuard.close()

const hydratedGuard = new BootstrapAbuseGuard({ sourceLimit: 20, relayLimit: 20, globalLimit: 20 })
hydratedGuard.hydrate(groupId, {
  since: Date.now() - 10000,
  counters: { blockedTotal: 7, replay: 2 },
  lastRotationAt: Date.now() - 5000,
}, [requestId], [], Date.now() + 3600000)
assert.equal(hydratedGuard.stats(groupId).counters.blockedTotal, 7)
assert.equal(hydratedGuard.stats(groupId).counters.replay, 2)
assert.equal(hydratedGuard.stats(groupId).currentPending, 1)
hydratedGuard.hydrate(groupId, hydratedGuard.stats(groupId), [requestId], [requestId], Date.now() + 3600000)
assert.equal(hydratedGuard.stats(groupId).currentPending, 0)
hydratedGuard.accept(groupId, requestId, Date.now() + 3600000)
const preservedBlocked = hydratedGuard.stats(groupId).counters.blockedTotal
hydratedGuard.beginInvitation(groupId, hydratedGuard.stats(groupId))
assert.equal(hydratedGuard.stats(groupId).currentPending, 0)
assert.equal(hydratedGuard.stats(groupId).counters.blockedTotal, preservedBlocked)
hydratedGuard.close()

const consumedGuard = new BootstrapAbuseGuard({ sourceLimit: 20, relayLimit: 20, globalLimit: 20 })
const consumedSender = getNostrPublicKey(generateNostrPrivateKey())
const consumedRequest = randomUUID()
const consumedProtection = await createJoinProtection(privateInvite, consumedSender, consumedRequest)
assert.throws(() => consumedGuard.inspect({ groupId, sourcePubkey: consumedSender, relay: 'wss://relay.example/', eventId: 'consumed-two', protection: consumedProtection, invite: privateInvite, maximumPendingJoins: 4, consumedCapabilityId: privateInvite.capabilityId, consumedRequestId: requestId }), /capabilityConsumed/)
assert.equal(consumedGuard.stats(groupId).counters.capabilityConsumed, 1)
consumedGuard.close()

const rotationGuard = new BootstrapAbuseGuard({ sourceLimit: 20, relayLimit: 20, globalLimit: 20, rotationThreshold: 8 })
for (let index = 0; index < 8; index += 1) {
  const source = index.toString(16).padStart(64, '0')
  try { rotationGuard.rejectCheap(groupId, source, 'bootstrap_cookie_invalid') } catch {}
}
const rotationStats = rotationGuard.stats(groupId)
assert.equal(rotationStats.rotationRecommended, true)
assert.equal(rotationStats.counters.cookieRejected, 8)
const serializedStats = JSON.stringify(rotationStats)
assert.equal(serializedStats.includes(senderPubkey), false)
assert.equal(serializedStats.includes('relay.example'), false)
rotationGuard.markRotation(groupId)
assert.equal(rotationGuard.stats(groupId).rotationRecommended, false)
assert.equal(rotationGuard.stats(groupId).counters.rotations, 1)
rotationGuard.close()

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const bootstrapSource = fs.readFileSync(path.join(root, 'electron/groupBootstrap.mjs'), 'utf8')
const mainSource = readMainContract()
const preloadSource = readPreloadContract()
const mailboxSource = fs.readFileSync(path.join(root, 'electron/mailboxTransport.mjs'), 'utf8')
const appSource = readRendererContract()
const syncStart = bootstrapSource.indexOf('export async function syncGroupJoinRequests')
const cheapIndex = bootstrapSource.indexOf('validateJoinEnvelopeCheap(event.payload', syncStart)
const decapsulationIndex = bootstrapSource.indexOf('openPostQuantumBootstrapPayload(event.payload', syncStart)
assert.ok(cheapIndex > syncStart && decapsulationIndex > cheapIndex, 'cheap bootstrap validation must run before ML-KEM decapsulation')
for (const marker of ['maximumJoinCiphertextBytes', 'limit: 128', 'consumedCapabilityId', 'abuseGuard.inspect', 'rejectCheap']) assert.ok(bootstrapSource.includes(marker), `missing bounded bootstrap marker: ${marker}`)
for (const marker of ['BootstrapAbuseGuard', 'bootstrapAbuseStats', 'rotationRecommended', 'bootstrapCapabilityId', 'bootstrapPendingRequestIds', "groups:bootstrapAbuseStats"]) assert.ok(mainSource.includes(marker), `missing main-process abuse guard marker: ${marker}`)
for (const marker of ['bootstrapCapability', 'bootstrapCapabilityId', 'bootstrapAbusePolicy']) assert.ok(mailboxSource.includes(marker), `missing encrypted bootstrap announcement marker: ${marker}`)
assert.ok(preloadSource.includes('getGroupBootstrapAbuseStats'))
for (const marker of ['Copy private single-use invite', 'Copy public proof-of-work invite', 'Blocked bootstrap requests', 'active exponential backoff', 'GPQG4']) assert.ok(appSource.includes(marker), `missing renderer abuse-resistance marker: ${marker}`)

console.log('Public bootstrap abuse-resistance checks passed')
