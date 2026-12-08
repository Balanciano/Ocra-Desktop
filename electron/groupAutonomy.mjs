import { createCipheriv, createDecipheriv, createECDH, createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import { decodeProtocolMessage, encodeCanonicalCbor, encodeProtocolMessage, protocolSignatureBytes } from './protocolSerialization.mjs'
import { getNostrPublicKey, schnorrSign, schnorrVerify } from './nostrCrypto.mjs'
import { sanitizeConversationPolicy, strictestConversationPolicy } from './conversationPolicy.mjs'

const fingerprintPattern = /^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$/
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const publicKeyPattern = /^[0-9a-f]{64}$/
const capabilityPattern = /^[A-Za-z0-9_-]{43}$/
const allowedActions = new Set(['add_member', 'remove_member', 'rotate_keys', 'update_route', 'update_media_relays', 'update_security_policy', 'update_member_security_policy', 'rename_group', 'delete_group'])
const maximumMembers = 32
const maximumEnvelopeBytes = 192 * 1024

function normalizeFingerprint(value) {
  const compact = String(value || '').replace(/[^A-Fa-f0-9]/g, '').toUpperCase()
  if (compact.length !== 64) return ''
  const formatted = compact.match(/.{2}/g).join(':')
  return fingerprintPattern.test(formatted) ? formatted : ''
}

function normalizeUuid(value) {
  const text = String(value || '').toLowerCase()
  return uuidPattern.test(text) ? text : ''
}

function normalizePubkey(value) {
  const text = String(value || '').toLowerCase()
  return publicKeyPattern.test(text) ? text : ''
}

function normalizeKemPublicKey(value) {
  const text = String(value || '')
  if (!text || !/^[A-Za-z0-9_-]+$/.test(text)) return ''
  const bytes = Buffer.from(text, 'base64url')
  const valid = bytes.length === 1184 && bytes.toString('base64url') === text
  bytes.fill(0)
  return valid ? text : ''
}

function normalizeCapability(value) {
  const text = String(value || '').trim()
  if (!capabilityPattern.test(text)) return ''
  const decoded = Buffer.from(text, 'base64url')
  const valid = decoded.length === 32 && decoded.toString('base64url') === text
  decoded.fill(0)
  return valid ? text : ''
}

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(canonicalize)
  const result = {}
  for (const key of Object.keys(value).sort()) result[key] = canonicalize(value[key])
  return result
}

export function canonicalJson(value) {
  return JSON.stringify(canonicalize(value))
}

export function canonicalHash(value) {
  const encoded = encodeCanonicalCbor(value, { maximumBytes: maximumEnvelopeBytes })
  try { return createHash('sha256').update(encoded).digest('hex') } finally { encoded.fill(0) }
}

function boundedObject(value, label) {
  const normalized = value && typeof value === 'object' && !Array.isArray(value) ? JSON.parse(JSON.stringify(value)) : {}
  if (Buffer.byteLength(canonicalJson(normalized), 'utf8') > maximumEnvelopeBytes) throw new Error(`${label} exceeds the 192 KiB safety bound`)
  return normalized
}

function sanitizeEndpoints(value = {}) {
  return {
    onion: String(value.onion || '').trim().slice(0, 255),
    nostrRelays: [...new Set((Array.isArray(value.nostrRelays) ? value.nostrRelays : []).map(item => String(item || '').trim()).filter(Boolean))].slice(0, 8),
    nostrPubkey: normalizePubkey(value.nostrPubkey),
    rendezvousSecret: normalizeCapability(value.rendezvousSecret),
    magnetDht: String(value.magnetDht || '').trim().slice(0, 4096),
    googleStun: String(value.googleStun || '').trim().slice(0, 512)
  }
}

export function sanitizeMediaRelays(value = []) {
  const relays = []
  for (const source of Array.isArray(value) ? value : []) {
    const text = String(source || '').trim().slice(0, 2048)
    if (!text || relays.includes(text)) continue
    let parsed
    try { parsed = new URL(text) } catch { continue }
    const host = parsed.hostname.toLowerCase()
    const loopback = ['127.1.0.1', '::1', 'localhost', '[::1]'].includes(host)
    const onion = host.endsWith('.onion')
    if (!['wss:', 'ws:'].includes(parsed.protocol) || (parsed.protocol === 'ws:' && !loopback && !onion) || parsed.username || parsed.password || parsed.hash) continue
    relays.push(parsed.toString())
    if (relays.length >= 4) break
  }
  return relays
}

function sanitizeMember(value = {}) {
  const fingerprint = normalizeFingerprint(value.fingerprint)
  if (!fingerprint) throw new Error('A governance member fingerprint is invalid')
  const mailboxNostrPubkey = normalizePubkey(value.mailboxNostrPubkey)
  if (!mailboxNostrPubkey) throw new Error('A governance member has no authenticated mailbox signing key')
  return {
    username: String(value.username || '').replace(/[^A-Za-z0-9._]/g, '').slice(0, 20),
    fingerprint,
    approved: value.approved !== false,
    endpoints: sanitizeEndpoints(value.endpoints || {}),
    mailboxNostrPubkey,
    mailboxMagnetDht: String(value.mailboxMagnetDht || '').trim().slice(0, 4096),
    addedAt: Number.isFinite(Date.parse(value.addedAt)) ? new Date(value.addedAt).toISOString() : '1970-01-01T00:00:00.000Z',
    securityPolicy: sanitizeConversationPolicy(value.securityPolicy || {})
  }
}

function activeMembers(group) {
  const seen = new Set()
  const members = []
  for (const source of Array.isArray(group?.members) ? group.members.slice(0, maximumMembers) : []) {
    try {
      const member = sanitizeMember(source)
      if (!member.approved || seen.has(member.fingerprint)) continue
      seen.add(member.fingerprint)
      members.push(member)
    } catch {}
  }
  return members.sort((left, right) => left.fingerprint.localeCompare(right.fingerprint))
}

function publicState(group) {
  return {
    version: 1,
    id: normalizeUuid(group?.id),
    name: String(group?.name || 'Encrypted group').trim().slice(0, 64) || 'Encrypted group',
    epoch: Math.max(0, Math.min(1_000_000, Math.floor(Number(group?.governanceEpoch || 0)))),
    mailboxKeyVersion: Math.max(1, Math.min(1_000_000, Math.floor(Number(group?.mailboxKeyVersion || 1)))),
    mediaRelays: sanitizeMediaRelays(group?.mediaRelays),
    securityPolicy: strictestConversationPolicy(group?.securityPolicy, activeMembers(group).map(member => member.securityPolicy)),
    members: activeMembers(group).map(member => ({
      username: member.username,
      fingerprint: member.fingerprint,
      approved: true,
      mailboxNostrPubkey: member.mailboxNostrPubkey,
      securityPolicy: member.securityPolicy
    }))
  }
}

export function calculateGroupStateHash(group) {
  const state = publicState(group)
  if (!state.id) throw new Error('The governance group identifier is invalid')
  return canonicalHash(state)
}

export function ensureAutonomousGroupState(group = {}) {
  const epoch = Math.max(0, Math.min(1_000_000, Math.floor(Number(group.governanceEpoch || 0))))
  const normalized = { ...group, governanceVersion: 1, governanceMode: 'quorum', governanceEpoch: epoch, governancePolicy: 'two-thirds', ownerFingerprint: '', mediaRelays: sanitizeMediaRelays(group.mediaRelays), securityPolicy: sanitizeConversationPolicy(group.securityPolicy || {}) }
  normalized.governanceStateHash = calculateGroupStateHash(normalized)
  normalized.governanceProposals = Array.isArray(group.governanceProposals) ? group.governanceProposals.slice(-64) : []
  normalized.governanceCommits = Array.isArray(group.governanceCommits) ? group.governanceCommits.slice(-64) : []
  return normalized
}

function memberFor(group, fingerprint) {
  const normalized = normalizeFingerprint(fingerprint)
  return activeMembers(group).find(member => member.fingerprint === normalized) || null
}

export function governanceThreshold(group, action, payload = {}) {
  if (!allowedActions.has(action)) throw new Error('The governance action is unsupported')
  const members = activeMembers(group)
  if (!members.length) throw new Error('The autonomous group has no active members')
  if (action === 'remove_member') {
    const removed = normalizeFingerprint(payload.fingerprint)
    const eligible = members.filter(member => member.fingerprint !== removed).length
    return Math.max(1, Math.ceil((eligible * 2) / 3))
  }
  if (action === 'delete_group') return Math.max(1, Math.ceil(members.length * 0.75))
  return Math.max(1, Math.ceil((members.length * 2) / 3))
}

function eligibleVoteFingerprints(group, proposal) {
  const removed = proposal?.action === 'remove_member' ? normalizeFingerprint(proposal.payload?.fingerprint) : ''
  return new Set(activeMembers(group).filter(member => member.fingerprint !== removed).map(member => member.fingerprint))
}

function signatureMessageName(domain) {
  if (domain.endsWith('/Proposal/v1')) return 'governance_proposal'
  if (domain.endsWith('/Vote/v1')) return 'governance_vote'
  if (domain.endsWith('/Commit/v1')) return 'governance_commit'
  throw new Error('The autonomous-group signature domain is unsupported')
}

function signatureHash(domain, value) {
  const name = signatureMessageName(domain)
  const signable = protocolSignatureBytes(name, value, { sequence: value.epoch, createdAt: value.createdAt ?? value.committedAt, expiresAt: value.expiresAt, replayId: value.proposalId ?? value.voteId ?? value.commitId })
  try { return createHash('sha256').update(signable).digest() } finally { signable.fill(0) }
}

function verifySignature(domain, core, signature, pubkey) {
  const digest = signatureHash(domain, core)
  try {
    return schnorrVerify(String(signature || ''), digest, String(pubkey || ''))
  } finally {
    digest.fill(0)
  }
}

function signCore(domain, core, privateKey) {
  const digest = signatureHash(domain, core)
  try {
    return schnorrSign(digest, privateKey)
  } finally {
    digest.fill(0)
  }
}

function keyPackageAad(groupId, proposalId, recipientFingerprint, keyVersion) {
  return `GooglePQShare/AutonomousGroup/KeyPackage/v1/${groupId}/${proposalId}/${recipientFingerprint}/${keyVersion}`
}

function packageKey(shared, aad) {
  return createHmac('sha256', shared).update('GooglePQShare/AutonomousGroup/ECIES/v1\0', 'utf8').update(aad, 'utf8').digest()
}

export function sealGroupKeyPackage(value, recipientPubkey, aad) {
  const pubkey = normalizePubkey(recipientPubkey)
  if (!pubkey) throw new Error('The key-package recipient public key is invalid')
  const clear = encodeProtocolMessage('group_key_package', boundedObject(value, 'The key package'), { sequence: Number(value?.keyVersion || 0), replayId: createHash('sha256').update(String(aad), 'utf8').digest().subarray(0, 16) })
  const ecdh = createECDH('secp256k1')
  ecdh.generateKeys()
  const recipientPoint = Buffer.concat([Buffer.from([2]), Buffer.from(pubkey, 'hex')])
  const shared = ecdh.computeSecret(recipientPoint)
  const key = packageKey(shared, aad)
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
  const tag = cipher.getAuthTag()
  clear.fill(0)
  shared.fill(0)
  key.fill(0)
  recipientPoint.fill(0)
  return {
    version: 1,
    ephemeralPublicKey: ecdh.getPublicKey('hex', 'compressed'),
    nonce: nonce.toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
    tag: tag.toString('base64url')
  }
}

export function openGroupKeyPackage(value, recipientPrivateKey, aad) {
  const ephemeral = Buffer.from(String(value?.ephemeralPublicKey || ''), 'hex')
  const nonce = Buffer.from(String(value?.nonce || ''), 'base64url')
  const ciphertext = Buffer.from(String(value?.ciphertext || ''), 'base64url')
  const tag = Buffer.from(String(value?.tag || ''), 'base64url')
  if (ephemeral.length !== 33 || nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > maximumEnvelopeBytes) throw new Error('The autonomous group key package is malformed')
  const ecdh = createECDH('secp256k1')
  ecdh.setPrivateKey(Buffer.from(String(recipientPrivateKey || ''), 'hex'))
  const shared = ecdh.computeSecret(ephemeral)
  const key = packageKey(shared, aad)
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(tag)
  const clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  try {
    return decodeProtocolMessage('group_key_package', clear, { rejectExpired: false, maximumClockSkewMs: false }).body
  } finally {
    ephemeral.fill(0)
    nonce.fill(0)
    ciphertext.fill(0)
    tag.fill(0)
    shared.fill(0)
    key.fill(0)
    clear.fill(0)
  }
}

function normalizeActionPayload(action, payload, group, proposalId) {
  const source = boundedObject(payload, 'The governance proposal payload')
  if (action === 'add_member') {
    const bootstrap = source.bootstrap && typeof source.bootstrap === 'object' && !Array.isArray(source.bootstrap) ? {
      requestId: normalizeUuid(source.bootstrap.requestId),
      capabilityId: /^[A-Za-z0-9_-]{22}$/.test(String(source.bootstrap.capabilityId || '')) ? String(source.bootstrap.capabilityId) : '',
      replyPubkey: normalizePubkey(source.bootstrap.replyPubkey),
      replyKemPublicKey: normalizeKemPublicKey(source.bootstrap.replyKemPublicKey)
    } : null
    return { member: sanitizeMember(source.member || {}), ...(bootstrap?.requestId && bootstrap?.replyPubkey && bootstrap?.replyKemPublicKey ? { bootstrap } : {}) }
  }
  if (action === 'remove_member') {
    const fingerprint = normalizeFingerprint(source.fingerprint)
    if (!fingerprint || !memberFor(group, fingerprint)) throw new Error('The member selected for removal is invalid')
    return { fingerprint }
  }
  if (action === 'rotate_keys') return {}
  if (action === 'update_route') {
    const fingerprint = normalizeFingerprint(source.fingerprint)
    const member = memberFor(group, fingerprint)
    if (!member) throw new Error('The route-update member is invalid')
    const mailboxNostrPubkey = normalizePubkey(source.mailboxNostrPubkey)
    if (!mailboxNostrPubkey) throw new Error('The route update has no authenticated mailbox author')
    return {
      fingerprint,
      endpoints: sanitizeEndpoints(source.endpoints || {}),
      mailboxNostrPubkey,
      mailboxMagnetDht: String(source.mailboxMagnetDht || '').trim().slice(0, 4096)
    }
  }
  if (action === 'update_media_relays') {
    const relays = sanitizeMediaRelays(source.relays)
    if (!relays.length) throw new Error('At least one valid media relay is required')
    return { relays }
  }
  if (action === 'update_security_policy') return { securityPolicy: sanitizeConversationPolicy(source.securityPolicy || source) }
  if (action === 'update_member_security_policy') {
    const fingerprint = normalizeFingerprint(source.fingerprint)
    if (!fingerprint) throw new Error('The member security-policy fingerprint is invalid')
    return { fingerprint, securityPolicy: sanitizeConversationPolicy(source.securityPolicy || {}) }
  }
  if (action === 'rename_group') {
    const name = String(source.name || '').trim().slice(0, 64)
    if (!name) throw new Error('The new group name is empty')
    return { name }
  }
  if (action === 'delete_group') return { reason: String(source.reason || '').trim().slice(0, 280) }
  throw new Error('The governance action is unsupported')
}

function withRotatedKeys(action, payload, group, proposalId) {
  if (!['remove_member', 'rotate_keys'].includes(action)) return payload
  const removed = action === 'remove_member' ? payload.fingerprint : ''
  const remaining = activeMembers(group).filter(member => member.fingerprint !== removed)
  if (!remaining.length) throw new Error('A key rotation cannot remove every group member')
  const groupSecret = randomBytes(32).toString('base64url')
  const groupRoutingSecret = normalizeCapability(group.mailboxRoutingSecret) || normalizeCapability(group.mailboxSecret)
  if (!groupRoutingSecret) throw new Error('The stable group routing capability is unavailable')
  const keyVersion = Math.max(1, Number(group.mailboxKeyVersion || 1)) + 1
  const packages = {}
  for (const member of remaining) {
    const aad = keyPackageAad(group.id, proposalId, member.fingerprint, keyVersion)
    packages[member.fingerprint] = sealGroupKeyPackage({ groupSecret, groupRoutingSecret, keyVersion }, member.mailboxNostrPubkey, aad)
  }
  const digest = createHash('sha256').update(groupSecret, 'utf8').update('\0').update(groupRoutingSecret, 'utf8').update('\0').update(String(keyVersion), 'utf8').digest('hex')
  return { ...payload, keyVersion, keyDigest: digest, keyPackages: packages }
}

export function createGovernanceProposal(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const action = String(value.action || '')
  if (!allowedActions.has(action)) throw new Error('The governance action is unsupported')
  const proposerFingerprint = normalizeFingerprint(value.localFingerprint)
  const proposer = memberFor(group, proposerFingerprint)
  if (!proposer) throw new Error('Only an approved group member can create a governance proposal')
  const privateKey = String(value.privateKey || '')
  if (getNostrPublicKey(privateKey) !== proposer.mailboxNostrPubkey) throw new Error('The governance signer does not match the approved member route')
  const proposalId = randomUUID()
  let payload = normalizeActionPayload(action, value.payload || {}, group, proposalId)
  if (action === 'update_route' && payload.fingerprint !== proposerFingerprint) throw new Error('A member may only propose its own route update')
  payload = withRotatedKeys(action, payload, group, proposalId)
  const now = Date.now()
  const core = {
    version: 1,
    proposalId,
    groupId: group.id,
    epoch: group.governanceEpoch,
    baseStateHash: group.governanceStateHash,
    action,
    payload,
    proposerFingerprint,
    proposerPubkey: proposer.mailboxNostrPubkey,
    createdAt: now,
    expiresAt: now + Math.max(5 * 60 * 1000, Math.min(7 * 24 * 60 * 60 * 1000, Number(value.lifetimeMs || 24 * 60 * 60 * 1000)))
  }
  return { ...core, signature: signCore('GooglePQShare/AutonomousGroup/Proposal/v1', core, privateKey) }
}

export function verifyGovernanceProposal(groupValue, proposalValue) {
  const group = ensureAutonomousGroupState(groupValue || {})
  const proposal = boundedObject(proposalValue, 'The governance proposal')
  const core = { ...proposal }
  delete core.signature
  if (proposal.version !== 1 || !normalizeUuid(proposal.proposalId) || normalizeUuid(proposal.groupId) !== group.id || !allowedActions.has(proposal.action)) return false
  if (Number(proposal.epoch) !== group.governanceEpoch || String(proposal.baseStateHash || '') !== group.governanceStateHash) return false
  if (!Number.isFinite(Number(proposal.createdAt)) || !Number.isFinite(Number(proposal.expiresAt)) || Number(proposal.expiresAt) <= Date.now() || Number(proposal.createdAt) > Date.now() + 5 * 60 * 1000) return false
  const proposer = memberFor(group, proposal.proposerFingerprint)
  if (!proposer || proposer.mailboxNostrPubkey !== normalizePubkey(proposal.proposerPubkey)) return false
  try {
    normalizeActionPayload(proposal.action, proposal.payload || {}, group, proposal.proposalId)
  } catch {
    return false
  }
  return verifySignature('GooglePQShare/AutonomousGroup/Proposal/v1', core, proposal.signature, proposal.proposerPubkey)
}

export function createGovernanceVote(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const proposal = value.proposal || {}
  if (!verifyGovernanceProposal(group, proposal)) throw new Error('The governance proposal is invalid or stale')
  const voterFingerprint = normalizeFingerprint(value.localFingerprint)
  const voter = memberFor(group, voterFingerprint)
  if (!voter) throw new Error('Only an approved group member can vote')
  const privateKey = String(value.privateKey || '')
  if (getNostrPublicKey(privateKey) !== voter.mailboxNostrPubkey) throw new Error('The governance voter key does not match the approved member route')
  const core = {
    version: 1,
    voteId: randomUUID(),
    groupId: group.id,
    proposalId: proposal.proposalId,
    epoch: group.governanceEpoch,
    voterFingerprint,
    voterPubkey: voter.mailboxNostrPubkey,
    approve: Boolean(value.approve),
    createdAt: Date.now()
  }
  return { ...core, signature: signCore('GooglePQShare/AutonomousGroup/Vote/v1', core, privateKey) }
}

export function verifyGovernanceVote(groupValue, proposalValue, voteValue) {
  const group = ensureAutonomousGroupState(groupValue || {})
  const proposal = proposalValue || {}
  if (!verifyGovernanceProposal(group, proposal)) return false
  const vote = boundedObject(voteValue, 'The governance vote')
  const core = { ...vote }
  delete core.signature
  if (vote.version !== 1 || !normalizeUuid(vote.voteId) || normalizeUuid(vote.groupId) !== group.id || vote.proposalId !== proposal.proposalId || Number(vote.epoch) !== group.governanceEpoch) return false
  const voter = memberFor(group, vote.voterFingerprint)
  if (!voter || voter.mailboxNostrPubkey !== normalizePubkey(vote.voterPubkey)) return false
  return verifySignature('GooglePQShare/AutonomousGroup/Vote/v1', core, vote.signature, vote.voterPubkey)
}

function applyPublicAction(groupValue, proposal) {
  const group = ensureAutonomousGroupState(groupValue || {})
  const payload = proposal.payload || {}
  if (proposal.action === 'add_member') {
    const member = sanitizeMember(payload.member || {})
    group.members = [...activeMembers(group).filter(item => item.fingerprint !== member.fingerprint), member]
  } else if (proposal.action === 'remove_member') {
    group.members = activeMembers(group).filter(member => member.fingerprint !== normalizeFingerprint(payload.fingerprint))
  } else if (proposal.action === 'update_route') {
    group.members = activeMembers(group).map(member => member.fingerprint === normalizeFingerprint(payload.fingerprint) ? { ...member, endpoints: sanitizeEndpoints(payload.endpoints || {}), mailboxNostrPubkey: normalizePubkey(payload.mailboxNostrPubkey), mailboxMagnetDht: String(payload.mailboxMagnetDht || '').trim().slice(0, 4096) } : member)
    group.mailboxRouteVersion = Math.max(1, Number(group.mailboxRouteVersion || 1)) + 1
  } else if (proposal.action === 'update_media_relays') {
    group.mediaRelays = sanitizeMediaRelays(payload.relays)
  } else if (proposal.action === 'update_security_policy') {
    group.securityPolicy = sanitizeConversationPolicy(payload.securityPolicy || {})
  } else if (proposal.action === 'update_member_security_policy') {
    group.members = group.members.map(member => normalizeFingerprint(member.fingerprint || member.identityFingerprint || '') === payload.fingerprint
      ? { ...member, securityPolicy: sanitizeConversationPolicy(payload.securityPolicy || {}) }
      : member)
  } else if (proposal.action === 'rename_group') {
    group.name = String(payload.name || '').trim().slice(0, 64) || group.name
  }
  if (proposal.action === 'remove_member' || proposal.action === 'rotate_keys') group.mailboxKeyVersion = Math.max(Number(group.mailboxKeyVersion || 1), Number(payload.keyVersion || 1))
  group.governanceEpoch = Math.max(0, Number(group.governanceEpoch || 0)) + 1
  group.governanceStateHash = calculateGroupStateHash(group)
  return group
}

export function createGovernanceCommit(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const proposal = value.proposal || {}
  if (!verifyGovernanceProposal(group, proposal)) throw new Error('The governance proposal is invalid or stale')
  const validVotes = new Map()
  for (const vote of Array.isArray(value.votes) ? value.votes.slice(0, 64) : []) {
    if (verifyGovernanceVote(group, proposal, vote)) validVotes.set(normalizeFingerprint(vote.voterFingerprint), vote)
  }
  const eligible = eligibleVoteFingerprints(group, proposal)
  const approvals = [...validVotes.values()].filter(vote => vote.approve && eligible.has(normalizeFingerprint(vote.voterFingerprint)))
  const threshold = governanceThreshold(group, proposal.action, proposal.payload || {})
  if (approvals.length < threshold) throw new Error(`The proposal has ${approvals.length} approval(s); ${threshold} are required`)
  const committerFingerprint = normalizeFingerprint(value.localFingerprint)
  const committer = memberFor(group, committerFingerprint)
  if (!committer) throw new Error('Only an approved group member can finalize a commit')
  const privateKey = String(value.privateKey || '')
  if (getNostrPublicKey(privateKey) !== committer.mailboxNostrPubkey) throw new Error('The governance committer key does not match the approved member route')
  const preview = applyPublicAction(group, proposal)
  const core = {
    version: 1,
    commitId: randomUUID(),
    groupId: group.id,
    epoch: group.governanceEpoch,
    previousState: publicState(group),
    previousStateHash: group.governanceStateHash,
    resultingStateHash: preview.governanceStateHash,
    proposal,
    votes: [...validVotes.values()].sort((left, right) => left.voterFingerprint.localeCompare(right.voterFingerprint)),
    threshold,
    committerFingerprint,
    committerPubkey: committer.mailboxNostrPubkey,
    committedAt: Date.now()
  }
  return { ...core, signature: signCore('GooglePQShare/AutonomousGroup/Commit/v1', core, privateKey) }
}

export function verifyGovernanceCommit(groupValue, commitValue) {
  const group = ensureAutonomousGroupState(groupValue || {})
  const commit = boundedObject(commitValue, 'The governance commit')
  const core = { ...commit }
  delete core.signature
  if (commit.version !== 1 || !normalizeUuid(commit.commitId) || normalizeUuid(commit.groupId) !== group.id || Number(commit.epoch) !== group.governanceEpoch || commit.previousStateHash !== group.governanceStateHash) return false
  if (!commit.previousState || canonicalHash(commit.previousState) !== commit.previousStateHash || canonicalHash(publicState(group)) !== commit.previousStateHash) return false
  if (!verifyGovernanceProposal(group, commit.proposal)) return false
  const threshold = governanceThreshold(group, commit.proposal.action, commit.proposal.payload || {})
  if (Number(commit.threshold) !== threshold) return false
  const votes = new Map()
  for (const vote of Array.isArray(commit.votes) ? commit.votes : []) {
    if (verifyGovernanceVote(group, commit.proposal, vote)) votes.set(normalizeFingerprint(vote.voterFingerprint), vote)
  }
  const eligible = eligibleVoteFingerprints(group, commit.proposal)
  if ([...votes.values()].filter(vote => vote.approve && eligible.has(normalizeFingerprint(vote.voterFingerprint))).length < threshold) return false
  const committer = memberFor(group, commit.committerFingerprint)
  if (!committer || committer.mailboxNostrPubkey !== normalizePubkey(commit.committerPubkey)) return false
  const preview = applyPublicAction(group, commit.proposal)
  if (preview.governanceStateHash !== commit.resultingStateHash) return false
  return verifySignature('GooglePQShare/AutonomousGroup/Commit/v1', core, commit.signature, commit.committerPubkey)
}

export function applyGovernanceCommit(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const commit = value.commit || {}
  if (!verifyGovernanceCommit(group, commit)) throw new Error('The autonomous group commit is invalid, stale, or lacks quorum')
  if (commit.proposal.action === 'delete_group') return { deleted: true, removed: false, group: null, commit }
  const localFingerprint = normalizeFingerprint(value.localFingerprint)
  if (commit.proposal.action === 'remove_member' && normalizeFingerprint(commit.proposal.payload?.fingerprint) === localFingerprint) return { deleted: true, removed: true, group: null, commit }
  const localPrivateKey = String(value.privateKey || '')
  const updated = applyPublicAction(group, commit.proposal)
  const payload = commit.proposal.payload || {}
  if (['remove_member', 'rotate_keys'].includes(commit.proposal.action)) {
    const removed = commit.proposal.action === 'remove_member' ? normalizeFingerprint(payload.fingerprint) : ''
    if (localFingerprint && localFingerprint !== removed) {
      const packageValue = payload.keyPackages?.[localFingerprint]
      if (!packageValue) throw new Error('The quorum commit has no key package for this retained member')
      const aad = keyPackageAad(group.id, commit.proposal.proposalId, localFingerprint, Number(payload.keyVersion))
      const opened = openGroupKeyPackage(packageValue, localPrivateKey, aad)
      const groupSecret = normalizeCapability(opened.groupSecret)
      const groupRoutingSecret = normalizeCapability(opened.groupRoutingSecret)
      const keyVersion = Number(opened.keyVersion)
      const digest = createHash('sha256').update(groupSecret, 'utf8').update('\0').update(groupRoutingSecret, 'utf8').update('\0').update(String(keyVersion), 'utf8').digest('hex')
      if (!groupSecret || !groupRoutingSecret || keyVersion !== Number(payload.keyVersion) || digest !== payload.keyDigest) throw new Error('The quorum key package failed its commitment check')
      updated.mailboxSecret = groupSecret
      updated.mailboxRoutingSecret = groupRoutingSecret
      updated.mailboxKeyVersion = keyVersion
      updated.bootstrapEnabled = false
      updated.bootstrapSecret = ''
      updated.bootstrapKemPublicKey = ''
      updated.bootstrapKemPrivateKey = ''
      updated.bootstrapReplyKemPublicKey = ''
      updated.bootstrapReplyKemPrivateKey = ''
      updated.bootstrapCapability = ''
      updated.bootstrapCapabilityId = ''
      updated.bootstrapAbusePolicy = {}
      updated.bootstrapAbuseStats = {}
      updated.bootstrapConsumedCapabilityId = ''
      updated.bootstrapConsumedRequestId = ''
      updated.bootstrapPendingRequestIds = []
      updated.bootstrapRelays = []
      updated.bootstrapInviteCreatedAt = 0
      updated.bootstrapInviteExpiresAt = 0
      updated.bootstrapProcessedRequestIds = []
      updated.rotationPendingFingerprints = []
      updated.removalPendingFingerprints = []
      updated.routePendingFingerprints = []
    }
  }
  updated.governanceCommits = [...(Array.isArray(group.governanceCommits) ? group.governanceCommits : []), JSON.parse(JSON.stringify(commit))].slice(-64)
  updated.governanceProposals = (Array.isArray(group.governanceProposals) ? group.governanceProposals : []).filter(item => item?.proposalId !== commit.proposal.proposalId).slice(-64)
  updated.ownerFingerprint = ''
  return { deleted: false, group: ensureAutonomousGroupState(updated), commit }
}

async function providerPublicKey(handle, signer) {
  if (!signer || typeof signer.publicKey !== 'function') throw new Error('The native governance signer is unavailable')
  const publicKey = normalizePubkey(await signer.publicKey(handle))
  if (!publicKey) throw new Error('The native governance signer returned an invalid public key')
  return publicKey
}

async function providerSignature(domain, core, handle, signer, expectedPublicKey) {
  if (!signer || typeof signer.signDigest !== 'function') throw new Error('The native governance signer is unavailable')
  const digest = signatureHash(domain, core)
  try {
    const signed = await signer.signDigest(handle, digest)
    const publicKey = normalizePubkey(signed?.publicKey)
    const signature = String(signed?.signature || '').toLowerCase()
    if (publicKey !== normalizePubkey(expectedPublicKey) || !/^[0-9a-f]{128}$/.test(signature) || !schnorrVerify(signature, digest, publicKey)) throw new Error('The native governance signature failed verification')
    return signature
  } finally {
    digest.fill(0)
  }
}

async function withRotatedKeysProvider(action, payload, group, proposalId, rotateKeys) {
  if (!['remove_member', 'rotate_keys'].includes(action)) return payload
  if (typeof rotateKeys !== 'function') throw new Error('Native group key rotation is unavailable')
  const removed = action === 'remove_member' ? payload.fingerprint : ''
  const remaining = activeMembers(group).filter(member => member.fingerprint !== removed)
  if (!remaining.length) throw new Error('A key rotation cannot remove every group member')
  const keyVersion = Math.max(1, Number(group.mailboxKeyVersion || 1)) + 1
  const members = remaining.map(member => ({ fingerprint: member.fingerprint, publicKey: member.mailboxNostrPubkey, aad: keyPackageAad(group.id, proposalId, member.fingerprint, keyVersion) }))
  const rotated = await rotateKeys({ group, proposalId, action, keyVersion, members })
  const keyDigest = String(rotated?.keyDigest || '').toLowerCase()
  const memberSetHash = String(rotated?.memberSetHash || '').toLowerCase()
  const keyPackages = rotated?.keyPackages && typeof rotated.keyPackages === 'object' && !Array.isArray(rotated.keyPackages) ? structuredClone(rotated.keyPackages) : null
  if (!/^[0-9a-f]{64}$/.test(keyDigest) || !/^[0-9a-f]{64}$/.test(memberSetHash) || !keyPackages || Object.keys(keyPackages).length !== remaining.length || remaining.some(member => !keyPackages[member.fingerprint])) throw new Error('The native group rotation result is incomplete')
  return { ...payload, keyVersion, keyDigest, memberSetHash, keyPackages }
}

export async function createGovernanceProposalWithSigner(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const action = String(value.action || '')
  if (!allowedActions.has(action)) throw new Error('The governance action is unsupported')
  const proposerFingerprint = normalizeFingerprint(value.localFingerprint)
  const proposer = memberFor(group, proposerFingerprint)
  if (!proposer) throw new Error('Only an approved group member can create a governance proposal')
  const signerPublicKey = await providerPublicKey(value.signerHandle, value.signer)
  if (signerPublicKey !== proposer.mailboxNostrPubkey) throw new Error('The governance signer does not match the approved member route')
  const proposalId = randomUUID()
  let payload = normalizeActionPayload(action, value.payload || {}, group, proposalId)
  if (action === 'update_route' && payload.fingerprint !== proposerFingerprint) throw new Error('A member may only propose its own route update')
  payload = await withRotatedKeysProvider(action, payload, group, proposalId, value.rotateKeys)
  const now = Date.now()
  const core = {
    version: 1,
    proposalId,
    groupId: group.id,
    epoch: group.governanceEpoch,
    baseStateHash: group.governanceStateHash,
    action,
    payload,
    proposerFingerprint,
    proposerPubkey: proposer.mailboxNostrPubkey,
    createdAt: now,
    expiresAt: now + Math.max(5 * 60 * 1000, Math.min(7 * 24 * 60 * 60 * 1000, Number(value.lifetimeMs || 24 * 60 * 60 * 1000)))
  }
  return { ...core, signature: await providerSignature('GooglePQShare/AutonomousGroup/Proposal/v1', core, value.signerHandle, value.signer, proposer.mailboxNostrPubkey) }
}

export async function createGovernanceVoteWithSigner(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const proposal = value.proposal || {}
  if (!verifyGovernanceProposal(group, proposal)) throw new Error('The governance proposal is invalid or stale')
  const voterFingerprint = normalizeFingerprint(value.localFingerprint)
  const voter = memberFor(group, voterFingerprint)
  if (!voter || !eligibleVoteFingerprints(group, proposal).has(voterFingerprint)) throw new Error('This member is not eligible to vote on the proposal')
  const signerPublicKey = await providerPublicKey(value.signerHandle, value.signer)
  if (signerPublicKey !== voter.mailboxNostrPubkey) throw new Error('The governance voter key does not match the approved member route')
  const core = {
    version: 1,
    voteId: randomUUID(),
    groupId: group.id,
    proposalId: proposal.proposalId,
    epoch: group.governanceEpoch,
    voterFingerprint,
    voterPubkey: voter.mailboxNostrPubkey,
    approve: Boolean(value.approve),
    createdAt: Date.now()
  }
  return { ...core, signature: await providerSignature('GooglePQShare/AutonomousGroup/Vote/v1', core, value.signerHandle, value.signer, voter.mailboxNostrPubkey) }
}

export async function createGovernanceCommitWithSigner(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const proposal = value.proposal || {}
  if (!verifyGovernanceProposal(group, proposal)) throw new Error('The governance proposal is invalid or stale')
  const validVotes = new Map()
  for (const vote of Array.isArray(value.votes) ? value.votes.slice(0, 64) : []) if (verifyGovernanceVote(group, proposal, vote)) validVotes.set(normalizeFingerprint(vote.voterFingerprint), vote)
  const eligible = eligibleVoteFingerprints(group, proposal)
  const approvals = [...validVotes.values()].filter(vote => vote.approve && eligible.has(normalizeFingerprint(vote.voterFingerprint)))
  const threshold = governanceThreshold(group, proposal.action, proposal.payload || {})
  if (approvals.length < threshold) throw new Error(`The proposal has ${approvals.length} approval(s); ${threshold} are required`)
  const committerFingerprint = normalizeFingerprint(value.localFingerprint)
  const committer = memberFor(group, committerFingerprint)
  if (!committer) throw new Error('Only an approved group member can finalize a commit')
  const signerPublicKey = await providerPublicKey(value.signerHandle, value.signer)
  if (signerPublicKey !== committer.mailboxNostrPubkey) throw new Error('The governance committer key does not match the approved member route')
  const preview = applyPublicAction(group, proposal)
  const core = {
    version: 1,
    commitId: randomUUID(),
    groupId: group.id,
    epoch: group.governanceEpoch,
    previousState: publicState(group),
    previousStateHash: group.governanceStateHash,
    resultingStateHash: preview.governanceStateHash,
    proposal,
    votes: [...validVotes.values()].sort((left, right) => left.voterFingerprint.localeCompare(right.voterFingerprint)),
    threshold,
    committerFingerprint,
    committerPubkey: committer.mailboxNostrPubkey,
    committedAt: Date.now()
  }
  return { ...core, signature: await providerSignature('GooglePQShare/AutonomousGroup/Commit/v1', core, value.signerHandle, value.signer, committer.mailboxNostrPubkey) }
}

export async function applyGovernanceCommitWithKeyOpener(value = {}) {
  const group = ensureAutonomousGroupState(value.group || {})
  const commit = value.commit || {}
  if (!verifyGovernanceCommit(group, commit)) throw new Error('The autonomous group commit is invalid, stale, or lacks quorum')
  if (commit.proposal.action === 'delete_group') return { deleted: true, removed: false, group: null, commit }
  const localFingerprint = normalizeFingerprint(value.localFingerprint)
  if (commit.proposal.action === 'remove_member' && normalizeFingerprint(commit.proposal.payload?.fingerprint) === localFingerprint) return { deleted: true, removed: true, group: null, commit }
  const updated = applyPublicAction(group, commit.proposal)
  const payload = commit.proposal.payload || {}
  if (['remove_member', 'rotate_keys'].includes(commit.proposal.action)) {
    const removed = commit.proposal.action === 'remove_member' ? normalizeFingerprint(payload.fingerprint) : ''
    if (localFingerprint && localFingerprint !== removed) {
      if (typeof value.openKeyPackage !== 'function') throw new Error('Native group key-package opening is unavailable')
      const packageValue = payload.keyPackages?.[localFingerprint]
      if (!packageValue) throw new Error('The quorum commit has no key package for this retained member')
      const aad = keyPackageAad(group.id, commit.proposal.proposalId, localFingerprint, Number(payload.keyVersion))
      const opened = await value.openKeyPackage({ group, commit, packageValue, aad, keyVersion: Number(payload.keyVersion), localFingerprint })
      if (!opened || String(opened.keyVersion) !== String(payload.keyVersion) || String(opened.keyDigest || '').toLowerCase() !== String(payload.keyDigest || '').toLowerCase() || String(opened.memberSetHash || '').toLowerCase() !== String(payload.memberSetHash || '').toLowerCase()) throw new Error('The quorum key package failed its native commitment check')
      if (!String(opened.contentHandle || '').startsWith('gpqvault:v1:') || !String(opened.routingHandle || '').startsWith('gpqvault:v1:')) throw new Error('The native key package did not return opaque group handles')
      updated.mailboxSecret = String(opened.contentHandle)
      updated.mailboxRoutingSecret = String(opened.routingHandle)
      updated.mailboxKeyVersion = Number(payload.keyVersion)
      updated.bootstrapEnabled = false
      updated.bootstrapSecret = ''
      updated.bootstrapKemPublicKey = ''
      updated.bootstrapKemPrivateKey = ''
      updated.bootstrapReplyKemPublicKey = ''
      updated.bootstrapReplyKemPrivateKey = ''
      updated.bootstrapCapability = ''
      updated.bootstrapCapabilityId = ''
      updated.bootstrapAbusePolicy = {}
      updated.bootstrapAbuseStats = {}
      updated.bootstrapConsumedCapabilityId = ''
      updated.bootstrapConsumedRequestId = ''
      updated.bootstrapPendingRequestIds = []
      updated.bootstrapRelays = []
      updated.bootstrapInviteCreatedAt = 0
      updated.bootstrapInviteExpiresAt = 0
      updated.bootstrapProcessedRequestIds = []
      updated.rotationPendingFingerprints = []
      updated.removalPendingFingerprints = []
      updated.routePendingFingerprints = []
    }
  }
  updated.governanceCommits = [...(Array.isArray(group.governanceCommits) ? group.governanceCommits : []), JSON.parse(JSON.stringify(commit))].slice(-64)
  updated.governanceProposals = (Array.isArray(group.governanceProposals) ? group.governanceProposals : []).filter(item => item?.proposalId !== commit.proposal.proposalId).slice(-64)
  updated.ownerFingerprint = ''
  return { deleted: false, group: ensureAutonomousGroupState(updated), commit }
}

export function deriveSharedGroupTransportIdentity(groupIdValue, groupRoutingSecretValue) {
  const groupId = normalizeUuid(groupIdValue)
  const secret = normalizeCapability(groupRoutingSecretValue)
  if (!groupId || !secret) throw new Error('The shared group transport identity is incomplete')
  const root = Buffer.from(secret, 'base64url')
  try {
    for (let counter = 0; counter < 256; counter += 1) {
      const candidate = createHmac('sha256', root).update('GooglePQShare/GroupMulticast/SharedIdentity/v1\0', 'utf8').update(groupId, 'utf8').update(Buffer.from([counter])).digest()
      try {
        const privateKey = candidate.toString('hex')
        const nostrPubkey = getNostrPublicKey(privateKey)
        const capabilityBytes = createHmac('sha256', root).update('GooglePQShare/GroupMulticast/Capability/v1\0', 'utf8').update(groupId, 'utf8').digest()
        const capability = capabilityBytes.toString('base64url')
        capabilityBytes.fill(0)
        const dhtSeed = createHmac('sha256', root).update('GooglePQShare/GroupMulticast/DHTSeed/v1\0', 'utf8').update(groupId, 'utf8').digest()
        candidate.fill(0)
        return { privateKey, nostrPubkey, capability, dhtPrivateSeed: dhtSeed }
      } catch {
        candidate.fill(0)
      }
    }
  } finally {
    root.fill(0)
  }
  throw new Error('Unable to derive the shared group transport identity')
}

export function multicastTopology(value = {}) {
  const groupId = normalizeUuid(value.groupId)
  const senderFingerprint = normalizeFingerprint(value.senderFingerprint)
  const fanout = Math.max(2, Math.min(6, Math.floor(Number(value.fanout || 3))))
  const members = [...new Set((Array.isArray(value.memberFingerprints) ? value.memberFingerprints : []).map(normalizeFingerprint).filter(Boolean))]
  if (!groupId || !senderFingerprint || !members.includes(senderFingerprint)) throw new Error('The multicast topology input is invalid')
  const seed = String(value.seed || randomUUID()).slice(0, 256)
  const ordered = [senderFingerprint, ...members.filter(item => item !== senderFingerprint).sort((left, right) => {
    const leftHash = createHash('sha256').update(groupId).update('\0').update(seed).update('\0').update(left).digest('hex')
    const rightHash = createHash('sha256').update(groupId).update('\0').update(seed).update('\0').update(right).digest('hex')
    return leftHash.localeCompare(rightHash)
  })]
  const nodes = ordered.map((fingerprint, index) => {
    const parentIndex = index === 0 ? -1 : Math.floor((index - 1) / fanout)
    const children = []
    for (let offset = 1; offset <= fanout; offset += 1) {
      const childIndex = index * fanout + offset
      if (childIndex < ordered.length) children.push(ordered[childIndex])
    }
    return { fingerprint, parentFingerprint: parentIndex >= 0 ? ordered[parentIndex] : '', children }
  })
  const topologyHash = canonicalHash({ version: 1, groupId, seed, fanout, ordered, nodes })
  return { version: 1, groupId, seed, fanout, rootFingerprint: senderFingerprint, ordered, nodes, topologyHash }
}
