import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { generateNostrPrivateKey, getNostrPublicKey } from '../electron/nostrCrypto.mjs'
import {
  applyGovernanceCommit,
  createGovernanceCommit,
  createGovernanceProposal,
  createGovernanceVote,
  ensureAutonomousGroupState,
  verifyGovernanceCommit,
  verifyGovernanceProposal,
  verifyGovernanceVote
} from '../electron/groupAutonomy.mjs'

function fingerprint(index) {
  return Array.from({ length: 32 }, (_, offset) => ((index * 29 + offset * 13) & 255).toString(16).padStart(2, '0').toUpperCase()).join(':')
}

function makeMember(index, privateKey) {
  return {
    username: `byzantine_${index}`,
    fingerprint: fingerprint(index),
    approved: true,
    endpoints: { nostrRelays: ['wss://relay.example'] },
    mailboxNostrPubkey: getNostrPublicKey(privateKey),
    mailboxMagnetDht: `magnet:?xt=urn:btpk:${String(index).padStart(64, 'a')}&xs=urn:gpqcap:${Buffer.alloc(32, index).toString('base64url')}`,
    addedAt: new Date(1700000000000 + index).toISOString()
  }
}

const signers = Array.from({ length: 6 }, (_, index) => {
  const privateKey = generateNostrPrivateKey()
  return { privateKey, member: makeMember(index + 1, privateKey) }
})

let group = ensureAutonomousGroupState({
  id: randomUUID(),
  name: 'Byzantine governance',
  governanceEpoch: 0,
  mailboxKeyVersion: 1,
  mailboxSecret: Buffer.alloc(32, 45).toString('base64url'),
  mailboxRoutingSecret: Buffer.alloc(32, 46).toString('base64url'),
  members: signers.slice(0, 5).map(item => item.member)
})

const proposal = createGovernanceProposal({ group, action: 'rename_group', payload: { name: 'Quorum accepted' }, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
const votes = signers.slice(0, 4).map(signer => createGovernanceVote({ group, proposal, approve: true, localFingerprint: signer.member.fingerprint, privateKey: signer.privateKey }))
assert.equal(verifyGovernanceProposal(group, proposal), true)
assert.equal(verifyGovernanceVote(group, proposal, votes[0]), true)

assert.throws(() => createGovernanceCommit({ group, proposal, votes: [votes[0], votes[0], votes[0]], localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey }), /approval/)

const deny = createGovernanceVote({ group, proposal, approve: false, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
assert.throws(() => createGovernanceCommit({ group, proposal, votes: [votes[0], deny, votes[1]], localFingerprint: signers[1].member.fingerprint, privateKey: signers[1].privateKey }), /approval/)

const forgedVote = structuredClone(votes[1])
forgedVote.approve = false
assert.equal(verifyGovernanceVote(group, proposal, forgedVote), false)

const nonmemberVote = structuredClone(votes[1])
nonmemberVote.voterFingerprint = signers[5].member.fingerprint
nonmemberVote.voterPubkey = signers[5].member.mailboxNostrPubkey
assert.equal(verifyGovernanceVote(group, proposal, nonmemberVote), false)

const staleProposal = structuredClone(proposal)
staleProposal.epoch += 1
assert.equal(verifyGovernanceProposal(group, staleProposal), false)
const alteredProposal = structuredClone(proposal)
alteredProposal.payload.name = 'Tampered'
assert.equal(verifyGovernanceProposal(group, alteredProposal), false)

const commit = createGovernanceCommit({ group, proposal, votes, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
assert.equal(verifyGovernanceCommit(group, commit), true)
const forgedCommit = structuredClone(commit)
forgedCommit.resultingStateHash = '0'.repeat(64)
assert.equal(verifyGovernanceCommit(group, forgedCommit), false)
const truncatedCommit = structuredClone(commit)
truncatedCommit.votes = truncatedCommit.votes.slice(0, 2)
assert.equal(verifyGovernanceCommit(group, truncatedCommit), false)

const applied = applyGovernanceCommit({ group, commit, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
group = applied.group
assert.equal(group.name, 'Quorum accepted')
assert.throws(() => applyGovernanceCommit({ group, commit, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey }), /invalid|stale|quorum/i)
assert.equal(verifyGovernanceCommit(group, commit), false)

const removeProposal = createGovernanceProposal({ group, action: 'remove_member', payload: { fingerprint: signers[4].member.fingerprint }, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
const targetVote = createGovernanceVote({ group, proposal: removeProposal, approve: true, localFingerprint: signers[4].member.fingerprint, privateKey: signers[4].privateKey })
const twoEligible = signers.slice(0, 2).map(signer => createGovernanceVote({ group, proposal: removeProposal, approve: true, localFingerprint: signer.member.fingerprint, privateKey: signer.privateKey }))
assert.throws(() => createGovernanceCommit({ group, proposal: removeProposal, votes: [...twoEligible, targetVote], localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey }), /approval/)

const rotateProposal = createGovernanceProposal({ group, action: 'rotate_keys', payload: {}, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
const rotateVotes = signers.slice(0, 4).map(signer => createGovernanceVote({ group, proposal: rotateProposal, approve: true, localFingerprint: signer.member.fingerprint, privateKey: signer.privateKey }))
const rotateCommit = createGovernanceCommit({ group, proposal: rotateProposal, votes: rotateVotes, localFingerprint: signers[0].member.fingerprint, privateKey: signers[0].privateKey })
const missingPackage = structuredClone(rotateCommit)
delete missingPackage.proposal.payload.keyPackages[signers[0].member.fingerprint]
assert.equal(verifyGovernanceCommit(group, missingPackage), false)
const wrongDigest = structuredClone(rotateCommit)
wrongDigest.proposal.payload.keyDigest = 'f'.repeat(64)
assert.equal(verifyGovernanceCommit(group, wrongDigest), false)

process.stdout.write('group-governance Byzantine tests passed (duplicate, equivocation, forgery, stale-state, replay, self-removal, and key-package faults)\n')
