import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import { encodeProtocolMessage, protocolSignatureBytes } from './protocolSerialization.mjs'

const checkpointProtocol = 'GPQ-TransparencyCheckpoint/1'
const witnessProtocol = 'GPQ-TransparencyWitness/1'
const lookupProtocol = 'GPQ-TransparencyLookup/1'
const fingerprintPattern = /^[0-9a-f]{64}$/
const hashPattern = /^[0-9a-f]{64}$/
const maximumCheckpoints = 256
const maximumWitnesses = 32
const maximumProofLength = 128
const defaultCheckpointIntervalMs = 6 * 60 * 60 * 1000
const minimumIndependentWitnesses = 2

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]))
}

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

function normalizedFingerprint(value) {
  const result = String(value || '').replace(/[^0-9a-f]/gi, '').toLowerCase()
  return fingerprintPattern.test(result) ? result : ''
}

function normalizedHash(value) {
  const result = String(value || '').trim().toLowerCase()
  return hashPattern.test(result) ? result : ''
}

function boundedInteger(value, minimum, maximum, fallback = minimum) {
  const number = Number(value)
  return Number.isSafeInteger(number) ? Math.max(minimum, Math.min(maximum, number)) : fallback
}

function normalizedIso(value, fallback = '') {
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : fallback
}

function publicKeyFingerprint(publicKey) {
  try {
    const bytes = Buffer.from(String(publicKey || ''), 'base64url')
    if (!bytes.length || bytes.toString('base64url') !== String(publicKey || '')) return ''
    return sha256Hex(bytes)
  } catch {
    return ''
  }
}

function checkpointCore(checkpoint) {
  const { signature, checkpointHash, witnesses, ...core } = checkpoint
  return core
}

function witnessCore(attestation) {
  const { signature, attestationHash, ...core } = attestation
  return core
}

function checkpointHashFor(core, signature) {
  const packet = encodeProtocolMessage('transparency_checkpoint_hash', { core, signature }, { sequence: core.sequence, createdAt: core.issuedAt, replayId: core.previousCheckpointHash || core.identityFingerprint.slice(0, 32) })
  try { return sha256Hex(packet) } finally { packet.fill(0) }
}

function attestationHashFor(core, signature) {
  const packet = encodeProtocolMessage('transparency_witness_hash', { core, signature }, { sequence: core.checkpointSequence, createdAt: core.observedAt, replayId: core.checkpointHash.slice(0, 32) })
  try { return sha256Hex(packet) } finally { packet.fill(0) }
}

function recordHistoryRoot(records) {
  let root = Buffer.alloc(32)
  for (const record of records) {
    const recordHash = Buffer.from(normalizedHash(record?.recordHash), 'hex')
    if (recordHash.length !== 32) continue
    const next = createHash('sha256').update('GooglePQShare/Transparency/history-root/v1\0').update(root).update(recordHash).digest()
    root.fill(0)
    recordHash.fill(0)
    root = next
  }
  const result = root.toString('hex')
  root.fill(0)
  return result
}

function routeDigest(record) {
  return sha256Hex(Buffer.from(JSON.stringify(stableValue(record?.routes || {})), 'utf8'))
}

function deviceDigest(record) {
  return sha256Hex(Buffer.from(JSON.stringify(stableValue({ devices: record?.devices || [], revokedDevices: record?.revokedDevices || [] })), 'utf8'))
}

function normalizeBlindingSecret(value) {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('The transparency lookup blinding secret is invalid')
  const secret = Buffer.from(text, 'base64url')
  if (secret.length !== 32 || secret.toString('base64url') !== text) {
    secret.fill(0)
    throw new Error('The transparency lookup blinding secret is invalid')
  }
  return secret
}

export function blindedFingerprint(identityFingerprintValue, blindingSecretValue, epochValue = '') {
  const identityFingerprint = normalizedFingerprint(identityFingerprintValue)
  if (!identityFingerprint) throw new Error('The transparency identity fingerprint is invalid')
  const epoch = String(epochValue || new Date().toISOString().slice(0, 10)).slice(0, 32)
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2})?$/.test(epoch)) throw new Error('The transparency lookup epoch is invalid')
  const secret = normalizeBlindingSecret(blindingSecretValue)
  const tag = createHmac('sha256', secret).update('GooglePQShare/Transparency/blinded-fingerprint/v1\0').update(epoch, 'utf8').update('\0').update(identityFingerprint, 'utf8').digest('hex')
  secret.fill(0)
  return { epoch, tag }
}

export function blindedFingerprintMatches(identityFingerprintValue, blindingSecretValue, lookup = {}) {
  try {
    const expected = blindedFingerprint(identityFingerprintValue, blindingSecretValue, lookup.epoch)
    const left = Buffer.from(expected.tag, 'hex')
    const right = Buffer.from(normalizedHash(lookup.tag), 'hex')
    const result = left.length === right.length && left.length === 32 && timingSafeEqual(left, right)
    left.fill(0)
    right.fill(0)
    return result
  } catch {
    return false
  }
}

export function sanitizeWitnessAttestation(value = {}) {
  const checkpointHash = normalizedHash(value.checkpointHash)
  const subjectFingerprint = normalizedFingerprint(value.subjectFingerprint)
  const witnessFingerprint = normalizedFingerprint(value.witnessFingerprint)
  const witnessPublicKey = String(value.witnessPublicKey || '').trim()
  const signature = String(value.signature || '').trim()
  const attestationHash = normalizedHash(value.attestationHash)
  if (value.protocol !== witnessProtocol || !checkpointHash || !subjectFingerprint || !witnessFingerprint || !witnessPublicKey || witnessPublicKey.length > 16384 || !signature || signature.length > 16384 || !attestationHash) return null
  return {
    protocol: witnessProtocol,
    checkpointHash,
    checkpointSequence: boundedInteger(value.checkpointSequence, 1, 1_000_000_000, 1),
    subjectFingerprint,
    witnessFingerprint,
    witnessPublicKey,
    algorithm: String(value.algorithm || '').trim().slice(0, 64),
    observedAt: normalizedIso(value.observedAt),
    signature,
    attestationHash
  }
}

export function sanitizeCheckpoint(value = {}) {
  const identityFingerprint = normalizedFingerprint(value.identityFingerprint)
  const identityPublicKey = String(value.identityPublicKey || '').trim()
  const identityRecordHash = normalizedHash(value.identityRecordHash)
  const historyRoot = normalizedHash(value.historyRoot)
  const routeCommitment = normalizedHash(value.routeCommitment)
  const deviceCommitment = normalizedHash(value.deviceCommitment)
  const checkpointHash = normalizedHash(value.checkpointHash)
  const signature = String(value.signature || '').trim()
  const sequence = boundedInteger(value.sequence, 1, 1_000_000_000, 1)
  const previousCheckpointHash = sequence === 1 ? '' : normalizedHash(value.previousCheckpointHash)
  if (value.protocol !== checkpointProtocol || !identityFingerprint || !identityPublicKey || identityPublicKey.length > 16384 || !identityRecordHash || !historyRoot || !routeCommitment || !deviceCommitment || !checkpointHash || !signature || signature.length > 16384 || (sequence > 1 && !previousCheckpointHash)) return null
  const lookup = {
    epoch: String(value?.lookup?.epoch || '').slice(0, 32),
    tag: normalizedHash(value?.lookup?.tag)
  }
  const issuedAt = normalizedIso(value.issuedAt)
  const expiresAt = normalizedIso(value.expiresAt)
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2})?$/.test(lookup.epoch) || !lookup.tag || !issuedAt || !expiresAt || Date.parse(expiresAt) <= Date.parse(issuedAt)) return null
  const witnesses = (Array.isArray(value.witnesses) ? value.witnesses : []).map(sanitizeWitnessAttestation).filter(item => item?.checkpointHash === checkpointHash && item?.subjectFingerprint === identityFingerprint && item?.checkpointSequence === sequence).slice(0, maximumWitnesses)
  return {
    protocol: checkpointProtocol,
    identityFingerprint,
    identityPublicKey,
    sequence,
    previousCheckpointHash,
    identityRecordSequence: boundedInteger(value.identityRecordSequence, 1, 1_000_000_000, 1),
    identityRecordHash,
    historyRoot,
    routeCommitment,
    deviceCommitment,
    issuedAt,
    expiresAt,
    lookup,
    signature,
    checkpointHash,
    witnesses
  }
}

export function sanitizeCheckpointList(values, identityFingerprintValue = '') {
  const expected = normalizedFingerprint(identityFingerprintValue)
  const map = new Map()
  for (const value of Array.isArray(values) ? values.slice(-maximumCheckpoints * 2) : []) {
    const checkpoint = sanitizeCheckpoint(value)
    if (!checkpoint || (expected && checkpoint.identityFingerprint !== expected)) continue
    const key = `${checkpoint.sequence}:${checkpoint.checkpointHash}`
    if (!map.has(key)) map.set(key, checkpoint)
  }
  return [...map.values()].sort((left, right) => left.sequence - right.sequence || left.checkpointHash.localeCompare(right.checkpointHash)).slice(-maximumCheckpoints)
}

export function checkpointDue(checkpointsValue, nowValue = Date.now(), intervalMsValue = defaultCheckpointIntervalMs) {
  const checkpoints = sanitizeCheckpointList(checkpointsValue)
  const latest = checkpoints.at(-1)
  if (!latest) return true
  const intervalMs = Math.max(15 * 60 * 1000, Math.min(7 * 24 * 60 * 60 * 1000, Number(intervalMsValue || defaultCheckpointIntervalMs)))
  return Number(nowValue) - Date.parse(latest.issuedAt) >= intervalMs
}

export async function createTransparencyCheckpoint(input = {}, signer) {
  const records = Array.isArray(input.records) ? input.records : []
  const latestRecord = records.at(-1)
  const identityFingerprint = normalizedFingerprint(latestRecord?.identityFingerprint)
  const identityPublicKey = String(latestRecord?.identityPublicKey || '')
  const identityRecordHash = normalizedHash(latestRecord?.recordHash)
  if (!identityFingerprint || publicKeyFingerprint(identityPublicKey) !== identityFingerprint || !identityRecordHash) throw new Error('A valid signed local identity record is required for a checkpoint')
  const checkpoints = sanitizeCheckpointList(input.checkpoints, identityFingerprint)
  const latestCheckpoint = checkpoints.at(-1)
  const suppliedLookup = {
    epoch: String(input?.lookup?.epoch || '').slice(0, 32),
    tag: normalizedHash(input?.lookup?.tag)
  }
  const suppliedLookupValid = /^\d{4}-\d{2}-\d{2}(?:T\d{2})?$/.test(suppliedLookup.epoch) && Boolean(suppliedLookup.tag)
  const lookup = suppliedLookupValid ? suppliedLookup : blindedFingerprint(identityFingerprint, input.blindingSecret, input.lookupEpoch)
  const issuedAt = new Date(Number.isFinite(Number(input.now)) ? Number(input.now) : Date.now()).toISOString()
  const expiresAt = new Date(Date.parse(issuedAt) + Math.max(60 * 60 * 1000, Math.min(30 * 24 * 60 * 60 * 1000, Number(input.expiresMs || 7 * 24 * 60 * 60 * 1000)))).toISOString()
  const core = {
    protocol: checkpointProtocol,
    identityFingerprint,
    identityPublicKey,
    sequence: latestCheckpoint ? latestCheckpoint.sequence + 1 : 1,
    previousCheckpointHash: latestCheckpoint?.checkpointHash || '',
    identityRecordSequence: boundedInteger(latestRecord.sequence, 1, 1_000_000_000, 1),
    identityRecordHash,
    historyRoot: recordHistoryRoot(records),
    routeCommitment: routeDigest(latestRecord),
    deviceCommitment: deviceDigest(latestRecord),
    issuedAt,
    expiresAt,
    lookup
  }
  const signable = protocolSignatureBytes('transparency_checkpoint_core', core, { sequence: core.sequence, createdAt: core.issuedAt, expiresAt: core.expiresAt, replayId: core.previousCheckpointHash || core.identityFingerprint.slice(0, 32) })
  const signed = await signer(signable)
  signable.fill(0)
  const signature = String(signed?.signature || '')
  if (!signature) throw new Error('The checkpoint signer returned an empty signature')
  const checkpointHash = checkpointHashFor(core, signature)
  return { ...core, signature, checkpointHash, witnesses: [] }
}

export async function verifyTransparencyCheckpoint(checkpointValue, verifier, recordsValue = []) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  if (!checkpoint) throw new Error('The transparency checkpoint is malformed')
  if (publicKeyFingerprint(checkpoint.identityPublicKey) !== checkpoint.identityFingerprint) throw new Error('The transparency checkpoint identity key is invalid')
  const core = checkpointCore(checkpoint)
  if (checkpointHashFor(core, checkpoint.signature) !== checkpoint.checkpointHash) throw new Error('The transparency checkpoint hash is invalid')
  const signable = protocolSignatureBytes('transparency_checkpoint_core', core, { sequence: checkpoint.sequence, createdAt: checkpoint.issuedAt, expiresAt: checkpoint.expiresAt, replayId: checkpoint.previousCheckpointHash || checkpoint.identityFingerprint.slice(0, 32) })
  const valid = await verifier({ publicKey: checkpoint.identityPublicKey, message: signable, signature: checkpoint.signature, fingerprint: checkpoint.identityFingerprint })
  signable.fill(0)
  if (!valid) throw new Error('The transparency checkpoint identity signature is invalid')
  const records = Array.isArray(recordsValue) ? recordsValue : []
  if (records.length) {
    const matching = records.find(record => Number(record?.sequence) === checkpoint.identityRecordSequence)
    if (!matching || normalizedHash(matching.recordHash) !== checkpoint.identityRecordHash) throw new Error('The transparency checkpoint does not match the signed identity history')
    const prefix = records.filter(record => Number(record?.sequence) <= checkpoint.identityRecordSequence)
    if (recordHistoryRoot(prefix) !== checkpoint.historyRoot) throw new Error('The transparency checkpoint history root is invalid')
    if (routeDigest(matching) !== checkpoint.routeCommitment || deviceDigest(matching) !== checkpoint.deviceCommitment) throw new Error('The transparency checkpoint commitments are invalid')
  }
  return checkpoint
}

export async function createWitnessAttestation(checkpointValue, signer, nowValue = Date.now()) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  if (!checkpoint) throw new Error('The witnessed checkpoint is malformed')
  const probe = await signer(Buffer.from('GooglePQShare/transparency-witness/witness-probe/v1', 'utf8'))
  const witnessFingerprint = normalizedFingerprint(probe?.fingerprint)
  const witnessPublicKey = String(probe?.publicKey || '')
  if (!witnessFingerprint || publicKeyFingerprint(witnessPublicKey) !== witnessFingerprint || witnessFingerprint === checkpoint.identityFingerprint) throw new Error('The witness identity is invalid or is not independent')
  const core = {
    protocol: witnessProtocol,
    checkpointHash: checkpoint.checkpointHash,
    checkpointSequence: checkpoint.sequence,
    subjectFingerprint: checkpoint.identityFingerprint,
    witnessFingerprint,
    witnessPublicKey,
    algorithm: String(probe?.algorithm || 'ML-DSA-65').slice(0, 64),
    observedAt: new Date(Number.isFinite(Number(nowValue)) ? Number(nowValue) : Date.now()).toISOString()
  }
  const signable = protocolSignatureBytes('transparency_witness_core', core, { sequence: core.checkpointSequence, createdAt: core.observedAt, replayId: core.checkpointHash.slice(0, 32) })
  const signed = await signer(signable)
  signable.fill(0)
  const signature = String(signed?.signature || '')
  if (!signature) throw new Error('The witness signer returned an empty signature')
  return { ...core, signature, attestationHash: attestationHashFor(core, signature) }
}

export async function verifyWitnessAttestation(attestationValue, checkpointValue, verifier) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  const attestation = sanitizeWitnessAttestation(attestationValue)
  if (!checkpoint || !attestation) throw new Error('The witness attestation is malformed')
  if (attestation.checkpointHash !== checkpoint.checkpointHash || attestation.checkpointSequence !== checkpoint.sequence || attestation.subjectFingerprint !== checkpoint.identityFingerprint || attestation.witnessFingerprint === checkpoint.identityFingerprint) throw new Error('The witness attestation targets a different checkpoint')
  if (publicKeyFingerprint(attestation.witnessPublicKey) !== attestation.witnessFingerprint) throw new Error('The witness public key fingerprint is invalid')
  const core = witnessCore(attestation)
  if (attestationHashFor(core, attestation.signature) !== attestation.attestationHash) throw new Error('The witness attestation hash is invalid')
  const signable = protocolSignatureBytes('transparency_witness_core', core, { sequence: core.checkpointSequence, createdAt: core.observedAt, replayId: core.checkpointHash.slice(0, 32) })
  const valid = await verifier({ publicKey: attestation.witnessPublicKey, message: signable, signature: attestation.signature, fingerprint: attestation.witnessFingerprint })
  signable.fill(0)
  if (!valid) throw new Error('The witness attestation signature is invalid')
  return attestation
}

export async function attachVerifiedWitnesses(checkpointValue, attestationsValue, verifier) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  if (!checkpoint) throw new Error('The transparency checkpoint is malformed')
  const byWitness = new Map()
  const candidates = [...checkpoint.witnesses, ...(Array.isArray(attestationsValue) ? attestationsValue : [])].slice(0, maximumWitnesses * 3)
  for (const value of candidates) {
    const attestation = await verifyWitnessAttestation(value, checkpoint, verifier)
    const existing = byWitness.get(attestation.witnessFingerprint)
    if (!existing || Date.parse(attestation.observedAt) > Date.parse(existing.observedAt)) byWitness.set(attestation.witnessFingerprint, attestation)
  }
  return { ...checkpoint, witnesses: [...byWitness.values()].sort((left, right) => left.witnessFingerprint.localeCompare(right.witnessFingerprint)).slice(0, maximumWitnesses) }
}

export function createConsistencyProof(checkpointsValue, fromSequenceValue, toSequenceValue) {
  const checkpoints = sanitizeCheckpointList(checkpointsValue)
  const fromSequence = boundedInteger(fromSequenceValue, 1, 1_000_000_000, 1)
  const toSequence = boundedInteger(toSequenceValue, fromSequence, 1_000_000_000, fromSequence)
  const chain = checkpoints.filter(item => item.sequence >= fromSequence && item.sequence <= toSequence)
  if (!chain.length || chain[0].sequence !== fromSequence || chain.at(-1).sequence !== toSequence || chain.length > maximumProofLength) throw new Error('A bounded contiguous checkpoint range is required for a consistency proof')
  for (let index = 1; index < chain.length; index += 1) if (chain[index].sequence !== chain[index - 1].sequence + 1 || chain[index].previousCheckpointHash !== chain[index - 1].checkpointHash) throw new Error('The checkpoint history is not contiguous')
  return {
    protocol: checkpointProtocol,
    identityFingerprint: chain[0].identityFingerprint,
    fromSequence,
    fromCheckpointHash: chain[0].checkpointHash,
    toSequence,
    toCheckpointHash: chain.at(-1).checkpointHash,
    chain: chain.map(item => ({ sequence: item.sequence, checkpointHash: item.checkpointHash, previousCheckpointHash: item.previousCheckpointHash, identityRecordSequence: item.identityRecordSequence, identityRecordHash: item.identityRecordHash, historyRoot: item.historyRoot }))
  }
}

export function verifyConsistencyProof(proofValue, trustedCheckpointValue = null, expectedCheckpointValue = null) {
  const fingerprint = normalizedFingerprint(proofValue?.identityFingerprint)
  if (!Array.isArray(proofValue?.chain) || proofValue.chain.length > maximumProofLength) return false
  const chain = proofValue.chain.map(item => ({
    sequence: boundedInteger(item?.sequence, 1, 1_000_000_000, 1),
    checkpointHash: normalizedHash(item?.checkpointHash),
    previousCheckpointHash: item?.sequence === 1 ? '' : normalizedHash(item?.previousCheckpointHash),
    identityRecordSequence: boundedInteger(item?.identityRecordSequence, 1, 1_000_000_000, 1),
    identityRecordHash: normalizedHash(item?.identityRecordHash),
    historyRoot: normalizedHash(item?.historyRoot)
  }))
  if (proofValue?.protocol !== checkpointProtocol || !fingerprint || !chain.length || chain.some(item => !item.checkpointHash || !item.identityRecordHash || !item.historyRoot)) return false
  if (chain[0].sequence !== Number(proofValue.fromSequence) || chain[0].checkpointHash !== normalizedHash(proofValue.fromCheckpointHash) || chain.at(-1).sequence !== Number(proofValue.toSequence) || chain.at(-1).checkpointHash !== normalizedHash(proofValue.toCheckpointHash)) return false
  for (let index = 1; index < chain.length; index += 1) if (chain[index].sequence !== chain[index - 1].sequence + 1 || chain[index].previousCheckpointHash !== chain[index - 1].checkpointHash || chain[index].identityRecordSequence < chain[index - 1].identityRecordSequence) return false
  const trusted = trustedCheckpointValue ? sanitizeCheckpoint(trustedCheckpointValue) : null
  const expected = expectedCheckpointValue ? sanitizeCheckpoint(expectedCheckpointValue) : null
  const matches = (checkpoint, link) => link && checkpoint.identityFingerprint === fingerprint &&
    checkpoint.sequence === link.sequence && checkpoint.checkpointHash === link.checkpointHash &&
    checkpoint.previousCheckpointHash === link.previousCheckpointHash && checkpoint.identityRecordSequence === link.identityRecordSequence &&
    checkpoint.identityRecordHash === link.identityRecordHash && checkpoint.historyRoot === link.historyRoot
  if (trusted && !matches(trusted, chain.find(item => item.sequence === trusted.sequence))) return false
  if (expected && !matches(expected, chain.at(-1))) return false
  return true
}

export function detectCheckpointEquivocation(checkpointsValue, observationsValue = []) {
  const all = [...sanitizeCheckpointList(checkpointsValue), ...(Array.isArray(observationsValue) ? observationsValue : []).map(item => sanitizeCheckpoint(item?.checkpoint || item)).filter(Boolean)]
  const bySequence = new Map()
  for (const checkpoint of all) {
    const key = `${checkpoint.identityFingerprint}:${checkpoint.sequence}`
    const hashes = bySequence.get(key) || new Set()
    hashes.add(checkpoint.checkpointHash)
    bySequence.set(key, hashes)
  }
  return [...bySequence.entries()].filter(([, hashes]) => hashes.size > 1).map(([key, hashes]) => {
    const [identityFingerprint, sequence] = key.split(':')
    return { identityFingerprint, sequence: Number(sequence), hashes: [...hashes].sort(), proven: true }
  })
}

export function detectCrossDeviceRouteReappearance(peerStatesValue = {}) {
  const activeByKey = new Map()
  const retiredByKey = new Map()
  const findings = []
  const routeFields = ['onionKeyIds', 'nostrMailboxKeyHashes', 'dhtCapabilityHashes']
  for (const [identityFingerprint, peer] of Object.entries(peerStatesValue && typeof peerStatesValue === 'object' ? peerStatesValue : {})) {
    const records = Array.isArray(peer?.records) ? peer.records : []
    for (let index = 0; index < records.length; index += 1) {
      const record = records[index]
      const deviceSet = new Set((record?.devices || []).map(item => normalizedFingerprint(item?.deviceFingerprint)).filter(Boolean))
      for (const field of routeFields) {
        const current = new Set(Array.isArray(record?.routes?.[field]) ? record.routes[field] : [])
        const previous = new Set(index ? records[index - 1]?.routes?.[field] || [] : [])
        for (const key of previous) if (!current.has(key)) retiredByKey.set(`${field}:${key}`, { identityFingerprint, devices: new Set(deviceSet), sequence: Number(record.sequence || 0) })
        for (const key of current) {
          const globalKey = `${field}:${key}`
          const retired = retiredByKey.get(globalKey)
          const priorActive = activeByKey.get(globalKey)
          const deviceChanged = retired && [...deviceSet].some(device => !retired.devices.has(device))
          const identityChanged = retired && retired.identityFingerprint !== identityFingerprint
          if ((deviceChanged || identityChanged) && (!priorActive || priorActive.identityFingerprint !== identityFingerprint || priorActive.sequence !== Number(record.sequence || 0))) findings.push({ routeType: field, key, retiredIdentityFingerprint: retired.identityFingerprint, observedIdentityFingerprint: identityFingerprint, sequence: Number(record.sequence || 0), acrossDevices: deviceChanged, acrossIdentities: identityChanged })
          activeByKey.set(globalKey, { identityFingerprint, devices: deviceSet, sequence: Number(record.sequence || 0) })
        }
      }
    }
  }
  return findings.slice(0, 256)
}

export function witnessAssessment(checkpointValue, options = {}) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  if (!checkpoint) return { level: 'danger', status: 'invalid', independentWitnesses: 0, requiredWitnesses: minimumIndependentWitnesses, provenEquivocation: false }
  const requiredWitnesses = Math.max(1, Math.min(8, Number(options.requiredWitnesses || minimumIndependentWitnesses)))
  const independentWitnesses = new Set(checkpoint.witnesses.map(item => item.witnessFingerprint).filter(item => item !== checkpoint.identityFingerprint)).size
  const provenEquivocation = Boolean(options.provenEquivocation)
  const witnessesReachable = options.witnessesReachable === true
  if (provenEquivocation) return { level: 'danger', status: 'equivocation', independentWitnesses, requiredWitnesses, provenEquivocation: true }
  // A checkpoint that already carries a full verified witness quorum remains witnessed even
  // when no witness network lookup was performed during this particular exchange.
  if (independentWitnesses >= requiredWitnesses) return { level: 'verified', status: 'witnessed', independentWitnesses, requiredWitnesses, provenEquivocation: false }
  // Direct peer gossip does not prove that independent witnesses were reachable.  Treat an
  // unqueried/unavailable quorum as informational rather than claiming the quorum was queried
  // and found deficient.
  if (!witnessesReachable) return { level: 'notice', status: 'witnesses-unavailable', independentWitnesses, requiredWitnesses, provenEquivocation: false }
  return { level: 'warning', status: 'insufficient-witnesses', independentWitnesses, requiredWitnesses, provenEquivocation: false }
}

export function createWitnessGossipBundle(checkpointsValue, claimsValue = [], options = {}) {
  const checkpoints = sanitizeCheckpointList(checkpointsValue)
  const latest = checkpoints.at(-1)
  if (!latest) throw new Error('A signed transparency checkpoint is required for gossip')
  const claims = (Array.isArray(claimsValue) ? claimsValue : []).map(item => ({
    identityFingerprint: normalizedFingerprint(item?.identityFingerprint),
    sequence: boundedInteger(item?.sequence, 1, 1_000_000_000, 1),
    checkpointHash: normalizedHash(item?.checkpointHash),
    witnessCount: boundedInteger(item?.witnessCount, 0, maximumWitnesses, 0)
  })).filter(item => item.identityFingerprint && item.checkpointHash).slice(0, 128)
  const fromSequence = Math.max(1, latest.sequence - Math.max(1, Math.min(16, Number(options.proofDepth || 8))) + 1)
  return {
    protocol: witnessProtocol,
    checkpoint: latest,
    consistencyProof: createConsistencyProof(checkpoints, fromSequence, latest.sequence),
    claims
  }
}

export function createWitnessLookupRecord(checkpointValue, encryptedPayloadValue) {
  const checkpoint = sanitizeCheckpoint(checkpointValue)
  if (!checkpoint || !checkpoint.lookup.tag || !checkpoint.lookup.epoch) throw new Error('The checkpoint has no blinded lookup commitment')
  const payload = String(encryptedPayloadValue || '')
  if (!payload || Buffer.byteLength(payload, 'utf8') > 256 * 1024) throw new Error('The encrypted transparency payload is invalid')
  return {
    protocol: lookupProtocol,
    epoch: checkpoint.lookup.epoch,
    lookupTag: checkpoint.lookup.tag,
    checkpointSequence: checkpoint.sequence,
    checkpointHash: checkpoint.checkpointHash,
    expiresAt: checkpoint.expiresAt,
    encryptedPayload: payload
  }
}

export function validateWitnessLookupRecord(value = {}, lookup = {}) {
  const record = {
    protocol: value.protocol,
    epoch: String(value.epoch || '').slice(0, 32),
    lookupTag: normalizedHash(value.lookupTag),
    checkpointSequence: boundedInteger(value.checkpointSequence, 1, 1_000_000_000, 1),
    checkpointHash: normalizedHash(value.checkpointHash),
    expiresAt: normalizedIso(value.expiresAt),
    encryptedPayload: String(value.encryptedPayload || '')
  }
  if (record.protocol !== lookupProtocol || !record.lookupTag || !record.checkpointHash || !record.expiresAt || Date.parse(record.expiresAt) <= Date.now() || !record.encryptedPayload || Buffer.byteLength(record.encryptedPayload, 'utf8') > 256 * 1024) throw new Error('The witnessed transparency lookup record is invalid or expired')
  const expectedTag = normalizedHash(lookup.tag)
  if (expectedTag && (record.epoch !== String(lookup.epoch || '') || record.lookupTag !== expectedTag)) throw new Error('The witnessed transparency lookup record does not match the blinded lookup')
  return record
}

export const transparencyWitnessConstants = Object.freeze({ checkpointProtocol, witnessProtocol, lookupProtocol, maximumCheckpoints, maximumWitnesses, defaultCheckpointIntervalMs, minimumIndependentWitnesses })
