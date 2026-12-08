import { readMainContract, readPreloadContract, readRendererContract } from './source_contract.mjs'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { randomUUID } from 'node:crypto'
import { generateNostrPrivateKey, getNostrPublicKey } from '../electron/nostrCrypto.mjs'
import {
  applyGovernanceCommit,
  createGovernanceCommit,
  createGovernanceProposal,
  createGovernanceVote,
  ensureAutonomousGroupState,
} from '../electron/groupAutonomy.mjs'
import {
  CURRENT_SECURITY_PROTOCOL_VERSION,
  evaluateConversationPolicy,
  groupEffectiveConversationPolicy,
  sanitizeConversationPolicy,
  strictestConversationPolicy,
} from '../electron/conversationPolicy.mjs'

const torOnly = sanitizeConversationPolicy({
  transportPolicy: 'tor-only',
  filesAllowed: true,
  maximumFileBytes: 50,
  callsAllowed: true,
  capturePolicy: 'discouraged',
  autoDeleteAfterSession: true,
  requireVerifiedIdentity: true,
  minimumProtocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
})
const restrictive = sanitizeConversationPolicy({
  transportPolicy: 'onion-mailbox',
  filesAllowed: false,
  maximumFileBytes: 10,
  callsAllowed: false,
  capturePolicy: 'required',
  minimumProtocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION + 1,
})
const merged = strictestConversationPolicy(torOnly, restrictive)
assert.equal(merged.transportPolicy, 'tor-only')
assert.equal(merged.filesAllowed, false)
assert.equal(merged.maximumFileBytes, 10)
assert.equal(merged.callsAllowed, false)
assert.equal(merged.capturePolicy, 'required')
assert.equal(merged.autoDeleteAfterSession, true)
assert.equal(merged.requireVerifiedIdentity, true)
assert.equal(merged.minimumProtocolVersion, CURRENT_SECURITY_PROTOCOL_VERSION + 1)

assert.equal(evaluateConversationPolicy(torOnly, {
  action: 'connect',
  transport: 'direct-webrtc',
  networkMode: 'direct',
  identityVerified: true,
  protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
}).ok, false)
assert.equal(evaluateConversationPolicy(torOnly, {
  action: 'connect',
  transport: 'nostr',
  networkMode: 'tor',
  identityVerified: true,
  protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
}).ok, true)
assert.equal(evaluateConversationPolicy(torOnly, {
  action: 'file-receive',
  transport: 'onion',
  networkMode: 'tor',
  identityVerified: true,
  protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
  fileSize: 51,
}).ok, false)
assert.equal(evaluateConversationPolicy(restrictive, {
  action: 'call',
  transport: 'onion-media-v1',
  networkMode: 'tor',
  identityVerified: true,
  protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION + 1,
}).ok, false)
assert.equal(evaluateConversationPolicy(restrictive, {
  action: 'capture',
  transport: 'onion',
  networkMode: 'tor',
  identityVerified: true,
  protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION + 1,
  captureProtectionEnabled: false,
}).ok, false)

const groupPolicy = groupEffectiveConversationPolicy({
  securityPolicy: { transportPolicy: 'direct-allowed', callsAllowed: true },
  members: [
    { approved: true, securityPolicy: { transportPolicy: 'onion-mailbox', maximumFileBytes: 100 } },
    { approved: true, securityPolicy: { transportPolicy: 'tor-only', maximumFileBytes: 25, callsAllowed: false } },
    { approved: false, securityPolicy: { filesAllowed: false } },
  ],
})
assert.equal(groupPolicy.transportPolicy, 'tor-only')
assert.equal(groupPolicy.maximumFileBytes, 25)
assert.equal(groupPolicy.callsAllowed, false)
assert.equal(groupPolicy.filesAllowed, true)


function testFingerprint(index) {
  return Array.from({ length: 32 }, (_, offset) => ((index * 37 + offset * 11) & 255).toString(16).padStart(2, '0').toUpperCase()).join(':')
}

const participantSigners = Array.from({ length: 3 }, (_, index) => {
  const privateKey = generateNostrPrivateKey()
  return {
    privateKey,
    member: {
      username: `policy_${index + 1}`,
      fingerprint: testFingerprint(index + 1),
      approved: true,
      endpoints: {},
      mailboxNostrPubkey: getNostrPublicKey(privateKey),
      mailboxMagnetDht: '',
      addedAt: new Date(1700000000000 + index * 1000).toISOString(),
      securityPolicy: sanitizeConversationPolicy(),
    },
  }
})
let governedGroup = ensureAutonomousGroupState({
  id: randomUUID(),
  name: 'Policy group',
  mailboxKeyVersion: 1,
  securityPolicy: sanitizeConversationPolicy(),
  members: participantSigners.map(item => item.member),
})
const participantProposal = createGovernanceProposal({
  group: governedGroup,
  action: 'update_member_security_policy',
  payload: {
    fingerprint: participantSigners[2].member.fingerprint,
    securityPolicy: { transportPolicy: 'tor-only', callsAllowed: false },
  },
  localFingerprint: participantSigners[0].member.fingerprint,
  privateKey: participantSigners[0].privateKey,
})
const participantVotes = participantSigners.slice(0, 2).map(signer => createGovernanceVote({
  group: governedGroup,
  proposal: participantProposal,
  approve: true,
  localFingerprint: signer.member.fingerprint,
  privateKey: signer.privateKey,
}))
const participantCommit = createGovernanceCommit({
  group: governedGroup,
  proposal: participantProposal,
  votes: participantVotes,
  localFingerprint: participantSigners[0].member.fingerprint,
  privateKey: participantSigners[0].privateKey,
})
governedGroup = applyGovernanceCommit({
  group: governedGroup,
  commit: participantCommit,
  localFingerprint: participantSigners[0].member.fingerprint,
  privateKey: participantSigners[0].privateKey,
}).group
assert.equal(groupEffectiveConversationPolicy(governedGroup).transportPolicy, 'tor-only')
assert.equal(groupEffectiveConversationPolicy(governedGroup).callsAllowed, false)
const afterParticipantLeaves = ensureAutonomousGroupState({
  ...governedGroup,
  members: governedGroup.members.filter(member => member.fingerprint !== participantSigners[2].member.fingerprint),
})
assert.equal(groupEffectiveConversationPolicy(afterParticipantLeaves).transportPolicy, 'direct-allowed')
assert.equal(groupEffectiveConversationPolicy(afterParticipantLeaves).callsAllowed, true)

const main = readMainContract()
const group = fs.readFileSync(new URL('../electron/groupAutonomy.mjs', import.meta.url), 'utf8')
const app = readRendererContract()
for (const marker of [
  'securityPolicy: sanitizeConversationPolicy',
  'peerSecurityPolicy: sanitizeConversationPolicy',
  'securityPolicy:evaluate',
  'assertCompromiseModeUnlocked',
]) assert.ok(main.includes(marker), marker)
for (const marker of ['update_security_policy', 'update_member_security_policy', 'strictestConversationPolicy', 'securityPolicy']) assert.ok(group.includes(marker), marker)
for (const marker of [
  'SecurityPolicyEditor',
  'security_policy_hello',
  'authorizeConversation',
  'clearConversationSessionData',
  'Propose strict policy update',
  'Propose my participant policy',
  'securityContext',
]) assert.ok(app.includes(marker), marker)

console.log('conversation security policy tests passed')
