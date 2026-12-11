import { createHash } from 'node:crypto'
import { encodeProtocolMessage, protocolSignatureBytes } from './protocolSerialization.mjs'
import { attachVerifiedWitnesses, createTransparencyCheckpoint, createWitnessGossipBundle, detectCheckpointEquivocation, detectCrossDeviceRouteReappearance, sanitizeCheckpointList, verifyConsistencyProof, verifyTransparencyCheckpoint, witnessAssessment } from './transparencyWitness.mjs'

const protocol = 'GPQ-IdentityLog/1'
const fingerprintPattern = /^[0-9a-f]{64}$/
const hashPattern = /^[0-9a-f]{64}$/
const onionPattern = /^[a-z2-7]{56}\.onion$/
const nostrPattern = /^[0-9a-f]{64}$/
const maximumRecords = 128
const maximumPeers = 2048
const maximumClaims = 128
const maximumDevices = 32
const maximumWarnings = 64
const maximumWitnessObservations = 512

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

function uniqueSorted(values, pattern, maximum = 256) {
  return [...new Set((Array.isArray(values) ? values : []).map(value => String(value || '').trim().toLowerCase()).filter(value => pattern.test(value)))].sort().slice(0, maximum)
}

function routeCommitments(routeBindings = []) {
  const onions = []
  const nostr = []
  const dht = []
  let routeVersion = 0
  let googleStunAllowed = false
  for (const binding of Array.isArray(routeBindings) ? routeBindings.slice(0, 256) : []) {
    routeVersion = Math.max(routeVersion, boundedInteger(binding?.routeVersion, 0, 1_000_000_000, 0))
    const endpoints = binding?.endpoints || binding || {}
    const onion = String(endpoints.onion || '').trim().toLowerCase()
    const nostrPubkey = String(endpoints.nostrPubkey || '').trim().toLowerCase()
    const magnetDht = String(endpoints.magnetDht || '').trim()
    if (onionPattern.test(onion)) onions.push(onion)
    if (nostrPattern.test(nostrPubkey)) nostr.push(sha256Hex(Buffer.from(nostrPubkey, 'utf8')))
    if (magnetDht) dht.push(sha256Hex(Buffer.from(magnetDht, 'utf8')))
    googleStunAllowed ||= Boolean(endpoints.googleStun)
  }
  return {
    routeVersion,
    onionKeyIds: uniqueSorted(onions, onionPattern, 16),
    nostrMailboxKeyHashes: uniqueSorted(nostr, hashPattern, 256),
    dhtCapabilityHashes: uniqueSorted(dht, hashPattern, 256),
    googleStunAllowed
  }
}

function sanitizeCertificate(value = {}) {
  const fingerprint = normalizedFingerprint(value.deviceFingerprint)
  const issuerFingerprint = normalizedFingerprint(value.issuerFingerprint)
  const publicKey = String(value.devicePublicKey || '').trim()
  const signature = String(value.authorizationSignature || '').trim()
  if (!fingerprint || !issuerFingerprint || !publicKey || publicKey.length > 16384 || !signature || signature.length > 16384) return null
  return {
    version: 1,
    deviceFingerprint: fingerprint,
    devicePublicKey: publicKey,
    algorithm: String(value.algorithm || '').trim().slice(0, 64),
    label: String(value.label || '').trim().slice(0, 64),
    issuedAt: normalizedIso(value.issuedAt),
    authorizationSequence: boundedInteger(value.authorizationSequence, 1, 1_000_000_000, 1),
    issuerFingerprint,
    authorizationSignature: signature
  }
}

function certificateCore(certificate) {
  const { authorizationSignature, ...core } = certificate
  return core
}

function sanitizeRecord(value = {}) {
  const identityFingerprint = normalizedFingerprint(value.identityFingerprint)
  const identityPublicKey = String(value.identityPublicKey || '').trim()
  const signature = String(value.signature || '').trim()
  const recordHash = normalizedHash(value.recordHash)
  const previousRecordHash = value.sequence === 1 ? '' : normalizedHash(value.previousRecordHash)
  if (value.protocol !== protocol || !identityFingerprint || !identityPublicKey || identityPublicKey.length > 16384 || !signature || signature.length > 16384 || !recordHash) return null
  const devices = (Array.isArray(value.devices) ? value.devices : []).map(sanitizeCertificate).filter(Boolean).slice(0, maximumDevices)
  const routes = value.routes || {}
  return {
    protocol,
    identityFingerprint,
    identityPublicKey,
    sequence: boundedInteger(value.sequence, 1, 1_000_000_000, 1),
    previousRecordHash,
    issuedAt: normalizedIso(value.issuedAt),
    devices,
    revokedDevices: uniqueSorted((Array.isArray(value.revokedDevices) ? value.revokedDevices : []).map(normalizedFingerprint), fingerprintPattern, maximumDevices),
    routes: {
      routeVersion: boundedInteger(routes.routeVersion, 0, 1_000_000_000, 0),
      onionKeyIds: uniqueSorted(routes.onionKeyIds, onionPattern, 16),
      nostrMailboxKeyHashes: uniqueSorted(routes.nostrMailboxKeyHashes, hashPattern, 256),
      dhtCapabilityHashes: uniqueSorted(routes.dhtCapabilityHashes, hashPattern, 256),
      googleStunAllowed: Boolean(routes.googleStunAllowed)
    },
    signature,
    recordHash
  }
}

function recordCore(record) {
  const { signature, recordHash, ...core } = record
  return core
}

function signedRecordHash(core, signature) {
  const packet = encodeProtocolMessage('identity_record_hash', { core, signature }, { sequence: core.sequence, createdAt: core.issuedAt, replayId: core.previousRecordHash || core.identityFingerprint.slice(0, 32) })
  try { return sha256Hex(packet) } finally { packet.fill(0) }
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

function warning(code, message, details = {}, severity = 'danger') {
  const now = new Date().toISOString()
  return { code, severity, message, details, firstSeenAt: now, lastSeenAt: now, active: true }
}

function mergeWarnings(existing, additions) {
  const map = new Map((Array.isArray(existing) ? existing : []).map(item => [`${item.code}:${JSON.stringify(item.details || {})}`, item]))
  for (const item of additions) {
    const key = `${item.code}:${JSON.stringify(item.details || {})}`
    const prior = map.get(key)
    map.set(key, prior ? { ...prior, ...item, firstSeenAt: prior.firstSeenAt || item.firstSeenAt, lastSeenAt: item.lastSeenAt || new Date().toISOString(), active: true } : item)
  }
  return [...map.values()].sort((left, right) => String(right.lastSeenAt || '').localeCompare(String(left.lastSeenAt || ''))).slice(0, maximumWarnings)
}

function deactivateWarningsByCode(existing, codes) {
  const targets = new Set(codes)
  const now = new Date().toISOString()
  return (Array.isArray(existing) ? existing : []).map(item =>
    targets.has(item?.code) && item?.active !== false ? { ...item, active: false, lastSeenAt: now } : item
  )
}

function witnessReachabilityWasConfirmed(state) {
  return (Array.isArray(state?.warnings) ? state.warnings : []).some(item =>
    item?.active !== false && item?.code === 'insufficient_witnesses'
  )
}

function sanitizePeerState(value = {}, fallbackFingerprint = '') {
  const fingerprint = normalizedFingerprint(value.identityFingerprint || fallbackFingerprint)
  if (!fingerprint) return null
  const records = (Array.isArray(value.records) ? value.records : []).map(sanitizeRecord).filter(record => record?.identityFingerprint === fingerprint).sort((left, right) => left.sequence - right.sequence).slice(-maximumRecords)
  const observations = (Array.isArray(value.gossipObservations) ? value.gossipObservations : []).map(item => ({
    reporterFingerprint: normalizedFingerprint(item?.reporterFingerprint),
    sequence: boundedInteger(item?.sequence, 1, 1_000_000_000, 1),
    recordHash: normalizedHash(item?.recordHash),
    observedAt: normalizedIso(item?.observedAt)
  })).filter(item => item.reporterFingerprint && item.recordHash).slice(-512)
  const warnings = (Array.isArray(value.warnings) ? value.warnings : []).map(item => ({
    code: String(item?.code || '').slice(0, 80),
    severity: item?.severity === 'notice' ? 'notice' : item?.severity === 'warning' ? 'warning' : 'danger',
    message: String(item?.message || '').slice(0, 300),
    details: item?.details && typeof item.details === 'object' && !Array.isArray(item.details) ? item.details : {},
    firstSeenAt: normalizedIso(item?.firstSeenAt),
    lastSeenAt: normalizedIso(item?.lastSeenAt),
    active: item?.active !== false
  })).filter(item => item.code && item.message).slice(0, maximumWarnings)
  const checkpoints = sanitizeCheckpointList(value.checkpoints, fingerprint)
  const witnessObservations = (Array.isArray(value.witnessObservations) ? value.witnessObservations : []).map(item => ({
    reporterFingerprint: normalizedFingerprint(item?.reporterFingerprint),
    observedAt: normalizedIso(item?.observedAt),
    checkpoint: sanitizeCheckpointList([item?.checkpoint], fingerprint)[0] || null
  })).filter(item => item.reporterFingerprint && item.checkpoint).slice(-maximumWitnessObservations)
  const danger = warnings.some(item => item.active && item.severity === 'danger')
  const degraded = warnings.some(item => item.active && item.severity === 'warning')
  return {
    identityFingerprint: fingerprint,
    records,
    gossipObservations: observations,
    checkpoints,
    witnessObservations,
    warnings,
    lastVerifiedAt: normalizedIso(value.lastVerifiedAt),
    status: danger ? 'danger' : degraded ? 'warning' : records.length ? 'verified' : 'unknown'
  }
}

export function sanitizeTransparencyStore(value = {}) {
  const peers = {}
  for (const [key, state] of Object.entries(value?.peers && typeof value.peers === 'object' ? value.peers : {}).slice(0, maximumPeers)) {
    const safe = sanitizePeerState(state, key)
    if (safe) peers[safe.identityFingerprint] = safe
  }
  const localRecords = (Array.isArray(value?.local?.records) ? value.local.records : []).map(sanitizeRecord).filter(Boolean).sort((left, right) => left.sequence - right.sequence).slice(-maximumRecords)
  const localFingerprint = localRecords.at(-1)?.identityFingerprint || ''
  const localCheckpoints = sanitizeCheckpointList(value?.local?.checkpoints, localFingerprint)
  return { version: 2, local: { records: localRecords, checkpoints: localCheckpoints }, peers }
}

function routeMaterial(value = {}) {
  return {
    onionKeyIds: value.onionKeyIds || [],
    nostrMailboxKeyHashes: value.nostrMailboxKeyHashes || [],
    dhtCapabilityHashes: value.dhtCapabilityHashes || [],
    googleStunAllowed: Boolean(value.googleStunAllowed)
  }
}

function sameRouteState(left, right) {
  return JSON.stringify(stableValue(routeMaterial(left))) === JSON.stringify(stableValue(routeMaterial(right)))
}

export async function appendLocalIdentityRecord(storeValue, input, signer) {
  const store = sanitizeTransparencyStore(storeValue)
  const signedIdentity = await signer(Buffer.from('GooglePQShare/identity-log/identity-probe/v1', 'utf8'))
  const identityFingerprint = normalizedFingerprint(signedIdentity?.fingerprint)
  const identityPublicKey = String(signedIdentity?.publicKey || '')
  if (!identityFingerprint || publicKeyFingerprint(identityPublicKey) !== identityFingerprint) throw new Error('The local identity public key does not match its fingerprint')
  const existing = store.local.records.filter(record => record.identityFingerprint === identityFingerprint)
  const latest = existing.at(-1)
  const proposedRoutes = routeCommitments(input?.routeBindings)
  const routeChanged = !latest || !sameRouteState(latest.routes, proposedRoutes)
  const routes = { ...proposedRoutes, routeVersion: latest ? latest.routes.routeVersion + (routeChanged ? 1 : 0) : 1 }
  const revokedDevices = uniqueSorted(input?.revokedDevices, fingerprintPattern, maximumDevices)
  if (latest && !routeChanged && JSON.stringify(latest.revokedDevices) === JSON.stringify(revokedDevices)) return { store, appended: false, latest }
  const sequence = latest ? latest.sequence + 1 : 1
  const issuedAt = new Date().toISOString()
  const devices = (latest?.devices || []).filter(item => !revokedDevices.includes(item.deviceFingerprint))
  let certificate = devices.find(item => item.deviceFingerprint === identityFingerprint && item.devicePublicKey === identityPublicKey)
  if (!certificate) {
    const core = {
      version: 1,
      deviceFingerprint: identityFingerprint,
      devicePublicKey: identityPublicKey,
      algorithm: String(signedIdentity.algorithm || 'ML-DSA-65').slice(0, 64),
      label: String(input?.deviceLabel || 'Primary device').slice(0, 64),
      issuedAt,
      authorizationSequence: sequence,
      issuerFingerprint: identityFingerprint
    }
    const signable = protocolSignatureBytes('identity_device_certificate_core', core, { sequence: core.authorizationSequence, createdAt: core.issuedAt, replayId: core.deviceFingerprint.slice(0, 32) })
    const signed = await signer(signable)
    signable.fill(0)
    certificate = { ...core, authorizationSignature: String(signed.signature || '') }
    devices.push(certificate)
  }
  const core = {
    protocol,
    identityFingerprint,
    identityPublicKey,
    sequence,
    previousRecordHash: latest?.recordHash || '',
    issuedAt,
    devices: devices.slice(0, maximumDevices),
    revokedDevices,
    routes
  }
  const signable = protocolSignatureBytes('identity_record_core', core, { sequence: core.sequence, createdAt: core.issuedAt, replayId: core.previousRecordHash || core.identityFingerprint.slice(0, 32) })
  const signed = await signer(signable)
  signable.fill(0)
  const signature = String(signed.signature || '')
  if (!signature) throw new Error('The native identity signer returned an empty signature')
  const record = { ...core, signature, recordHash: signedRecordHash(core, signature) }
  store.local.records = [...existing, record].slice(-maximumRecords)
  return { store, appended: true, latest: record }
}

export async function appendLocalTransparencyCheckpoint(storeValue, input, signer) {
  const store = sanitizeTransparencyStore(storeValue)
  if (!store.local.records.length) throw new Error('The local signed identity history is unavailable')
  const checkpoint = await createTransparencyCheckpoint({
    records: store.local.records,
    checkpoints: store.local.checkpoints,
    blindingSecret: input?.blindingSecret,
    lookup: input?.lookup,
    lookupEpoch: input?.lookupEpoch,
    expiresMs: input?.expiresMs,
    now: input?.now
  }, signer)
  store.local.checkpoints = sanitizeCheckpointList([...store.local.checkpoints, checkpoint], checkpoint.identityFingerprint)
  return { store, checkpoint }
}

export async function attachLocalTransparencyWitnesses(storeValue, attestations, verifier) {
  const store = sanitizeTransparencyStore(storeValue)
  const latest = store.local.checkpoints.at(-1)
  if (!latest) throw new Error('The local transparency checkpoint is unavailable')
  const witnessed = await attachVerifiedWitnesses(latest, attestations, verifier)
  store.local.checkpoints = [...store.local.checkpoints.slice(0, -1), witnessed]
  return { store, checkpoint: witnessed, assessment: witnessAssessment(witnessed, { witnessesReachable: true }) }
}

async function verifyRecord(record, verifier) {
  const additions = []
  if (publicKeyFingerprint(record.identityPublicKey) !== record.identityFingerprint) throw new Error('The identity-log public key fingerprint is invalid')
  if (signedRecordHash(recordCore(record), record.signature) !== record.recordHash) throw new Error('The identity-log record hash is invalid')
  const valid = await verifier({ publicKey: record.identityPublicKey, message: protocolSignatureBytes('identity_record_core', recordCore(record), { sequence: record.sequence, createdAt: record.issuedAt, replayId: record.previousRecordHash || record.identityFingerprint.slice(0, 32) }), signature: record.signature, fingerprint: record.identityFingerprint })
  if (!valid) throw new Error('The identity-log ML-DSA signature is invalid')
  const seenDevices = new Set()
  for (const certificate of record.devices) {
    if (seenDevices.has(certificate.deviceFingerprint)) {
      additions.push(warning('unauthorized_device', 'A device appears more than once in the signed identity record.', { sequence: record.sequence, deviceFingerprint: certificate.deviceFingerprint }))
      continue
    }
    seenDevices.add(certificate.deviceFingerprint)
    const fingerprintValid = publicKeyFingerprint(certificate.devicePublicKey) === certificate.deviceFingerprint
    const issuerValid = certificate.issuerFingerprint === record.identityFingerprint
    const sequenceValid = certificate.authorizationSequence <= record.sequence
    const revoked = record.revokedDevices.includes(certificate.deviceFingerprint)
    const signatureValid = fingerprintValid && issuerValid && sequenceValid && !revoked && await verifier({ publicKey: record.identityPublicKey, message: protocolSignatureBytes('identity_device_certificate_core', certificateCore(certificate), { sequence: certificate.authorizationSequence, createdAt: certificate.issuedAt, replayId: certificate.deviceFingerprint.slice(0, 32) }), signature: certificate.authorizationSignature, fingerprint: record.identityFingerprint })
    if (!signatureValid) additions.push(warning('unauthorized_device', revoked ? 'A revoked device remains in the active device-certificate set.' : 'A device was added without a recognized identity authorization.', { sequence: record.sequence, deviceFingerprint: certificate.deviceFingerprint }))
  }
  return additions
}

function keyReappearanceWarnings(records) {
  const additions = []
  const routeFields = ['onionKeyIds', 'nostrMailboxKeyHashes', 'dhtCapabilityHashes']
  for (let index = 1; index < records.length; index += 1) {
    const current = records[index]
    const previous = records[index - 1]
    if (current.routes.routeVersion > previous.routes.routeVersion + 1) additions.push(warning('route_sequence_gap', 'A route change skipped one or more advertised route versions.', { previousRouteVersion: previous.routes.routeVersion, routeVersion: current.routes.routeVersion, sequence: current.sequence }))
    for (const field of routeFields) {
      const historical = new Set(records.slice(0, index - 1).flatMap(record => record.routes[field] || []))
      const prior = new Set(previous.routes[field] || [])
      for (const key of current.routes[field] || []) if (!prior.has(key) && historical.has(key)) additions.push(warning('old_key_reappeared', 'A previously retired route key reappeared in the identity history.', { routeType: field, key, sequence: current.sequence }))
    }
  }
  return additions
}

function presentedRouteWarnings(latest, presentedRoutes = {}) {
  if (!latest) return []
  const additions = []
  const onion = String(presentedRoutes.onion || '').trim().toLowerCase()
  const nostrPubkey = String(presentedRoutes.nostrPubkey || '').trim().toLowerCase()
  const magnetDht = String(presentedRoutes.magnetDht || '').trim()
  if (onion && (!onionPattern.test(onion) || !latest.routes.onionKeyIds.includes(onion))) additions.push(warning('uncommitted_route', 'The peer presented an onion key that is not committed by its latest signed identity record.', { routeType: 'onion', sequence: latest.sequence }))
  if (nostrPubkey && (!nostrPattern.test(nostrPubkey) || !latest.routes.nostrMailboxKeyHashes.includes(sha256Hex(Buffer.from(nostrPubkey, 'utf8'))))) additions.push(warning('uncommitted_route', 'The peer presented a Nostr mailbox key that is not committed by its latest signed identity record.', { routeType: 'nostr', sequence: latest.sequence }))
  if (magnetDht && !latest.routes.dhtCapabilityHashes.includes(sha256Hex(Buffer.from(magnetDht, 'utf8')))) additions.push(warning('uncommitted_route', 'The peer presented a DHT capability that is not committed by its latest signed identity record.', { routeType: 'dht', sequence: latest.sequence }))
  return additions
}

function addObservation(peer, reporterFingerprint, sequence, recordHash) {
  const observation = { reporterFingerprint, sequence, recordHash, observedAt: new Date().toISOString() }
  peer.gossipObservations = [...peer.gossipObservations.filter(item => !(item.reporterFingerprint === reporterFingerprint && item.sequence === sequence)), observation].slice(-512)
  const matching = peer.gossipObservations.filter(item => item.sequence === sequence)
  const hashes = new Set(matching.map(item => item.recordHash))
  const local = peer.records.find(record => record.sequence === sequence)
  if (local) hashes.add(local.recordHash)
  if (hashes.size > 1) peer.warnings = mergeWarnings(peer.warnings, [warning('history_conflict', 'Two contacts reported different signed identity histories for the same identity and sequence.', { sequence, hashes: [...hashes].sort() })])
}

export async function ingestIdentityTransparency(storeValue, input, verifier) {
  const store = sanitizeTransparencyStore(storeValue)
  const reporterFingerprint = normalizedFingerprint(input?.reporterFingerprint)
  const expectedFingerprint = normalizedFingerprint(input?.expectedFingerprint)
  const incoming = (Array.isArray(input?.historyTail) ? input.historyTail : []).map(sanitizeRecord).filter(Boolean).sort((left, right) => left.sequence - right.sequence).slice(-32)
  if (!reporterFingerprint || !incoming.length) throw new Error('A verified reporter and signed identity history are required')
  const incomingFingerprint = incoming[0].identityFingerprint
  if (incoming.some(record => record.identityFingerprint !== incomingFingerprint)) throw new Error('The identity-log bundle mixes different identities')
  if (incomingFingerprint !== reporterFingerprint || (expectedFingerprint && incomingFingerprint !== expectedFingerprint)) {
    const target = expectedFingerprint || reporterFingerprint
    const state = store.peers[target] || sanitizePeerState({}, target)
    state.warnings = mergeWarnings(state.warnings, [warning('identity_reset', 'The peer presented a completely different persistent identity than the saved connection expected.', { expectedFingerprint: target, observedFingerprint: incomingFingerprint })])
    state.status = 'danger'
    store.peers[target] = state
    return { store, peer: state, changedFingerprints: [target], rejected: true }
  }
  const state = store.peers[incomingFingerprint] || sanitizePeerState({}, incomingFingerprint)
  const additions = []
  for (const record of incoming) additions.push(...await verifyRecord(record, verifier))
  for (let index = 1; index < incoming.length; index += 1) {
    const previous = incoming[index - 1]
    const current = incoming[index]
    if (current.sequence !== previous.sequence + 1 || current.previousRecordHash !== previous.recordHash) additions.push(warning('sequence_gap', 'The received identity history skipped a sequence or broke its previous-record hash link.', { previousSequence: previous.sequence, sequence: current.sequence }))
  }
  const bySequence = new Map(state.records.map(record => [record.sequence, record]))
  for (const record of incoming) {
    const existing = bySequence.get(record.sequence)
    if (existing && existing.recordHash !== record.recordHash) additions.push(warning('history_conflict', 'The peer supplied a different signed record for an already observed identity sequence.', { sequence: record.sequence, knownHash: existing.recordHash, observedHash: record.recordHash }))
    else if (!existing) bySequence.set(record.sequence, record)
  }
  const merged = [...bySequence.values()].sort((left, right) => left.sequence - right.sequence).slice(-maximumRecords)
  const previousLatest = state.records.at(-1)
  const firstNew = incoming.find(record => !state.records.some(existing => existing.sequence === record.sequence))
  if (previousLatest && firstNew && firstNew.sequence > previousLatest.sequence + 1) additions.push(warning('sequence_gap', 'A route or identity update skipped one or more signed identity-log sequences.', { previousSequence: previousLatest.sequence, sequence: firstNew.sequence }))
  if (!previousLatest && incoming[0].sequence > 1) additions.push(warning('sequence_gap', 'The first observed identity record does not begin at sequence one.', { sequence: incoming[0].sequence }))
  for (let index = 1; index < merged.length; index += 1) if (merged[index].sequence === merged[index - 1].sequence + 1 && merged[index].previousRecordHash !== merged[index - 1].recordHash) additions.push(warning('history_conflict', 'The signed identity chain contains incompatible previous-record hashes.', { sequence: merged[index].sequence }))
  additions.push(...keyReappearanceWarnings(merged))
  additions.push(...presentedRouteWarnings(merged.at(-1), input?.presentedRoutes))
  state.records = merged
  // A presented-route mismatch describes the current connection state, not permanent
  // cryptographic evidence. Re-evaluate it on every verified gossip exchange so a
  // route that is later committed by the signed identity history clears the stale alert.
  state.warnings = deactivateWarningsByCode(state.warnings, ['uncommitted_route'])
  state.warnings = mergeWarnings(state.warnings, additions)
  state.lastVerifiedAt = new Date().toISOString()
  state.status = state.warnings.some(item => item.active && item.severity === 'danger') ? 'danger' : state.warnings.some(item => item.active && item.severity === 'warning') ? 'warning' : 'verified'
  store.peers[incomingFingerprint] = state
  const changed = new Set([incomingFingerprint])
  for (const claim of Array.isArray(input?.claims) ? input.claims.slice(0, maximumClaims) : []) {
    const fingerprint = normalizedFingerprint(claim?.identityFingerprint)
    const sequence = boundedInteger(claim?.sequence, 1, 1_000_000_000, 1)
    const recordHash = normalizedHash(claim?.recordHash)
    if (!fingerprint || !recordHash || fingerprint === reporterFingerprint) continue
    const target = store.peers[fingerprint] || sanitizePeerState({}, fingerprint)
    addObservation(target, reporterFingerprint, sequence, recordHash)
    target.status = target.warnings.some(item => item.active && item.severity === 'danger') ? 'danger' : target.warnings.some(item => item.active && item.severity === 'warning') ? 'warning' : target.records.length ? 'verified' : 'unknown'
    store.peers[fingerprint] = target
    changed.add(fingerprint)
  }
  const witnessBundle = input?.witnessBundle
  if (witnessBundle?.checkpoint) {
    let checkpoint = await verifyTransparencyCheckpoint(witnessBundle.checkpoint, verifier, merged)
    checkpoint = await attachVerifiedWitnesses({ ...checkpoint, witnesses: [] }, checkpoint.witnesses, verifier)
    const latest = state.checkpoints.at(-1)
    const existing = state.checkpoints.find(item => item.sequence === checkpoint.sequence)
    const extendsTrusted = !latest || (checkpoint.sequence > latest.sequence && (
      (checkpoint.sequence === latest.sequence + 1 && checkpoint.previousCheckpointHash === latest.checkpointHash) ||
      verifyConsistencyProof(witnessBundle.consistencyProof, latest, checkpoint)
    ))
    if (existing && existing.checkpointHash !== checkpoint.checkpointHash) {
      state.warnings = mergeWarnings(state.warnings, [warning('checkpoint_equivocation', 'Different signed transparency checkpoints were observed for the same identity and checkpoint sequence.', { sequence: checkpoint.sequence, hashes: [existing.checkpointHash, checkpoint.checkpointHash].sort() })])
    } else if (!existing && !extendsTrusted) {
      state.warnings = mergeWarnings(state.warnings, [warning('checkpoint_consistency_failure', 'The peer did not provide a valid consistency proof from the previously trusted checkpoint.', {
        previousSequence: latest.sequence, observedSequence: checkpoint.sequence, observedHash: checkpoint.checkpointHash
      })])
    } else {
      if (existing) checkpoint = await attachVerifiedWitnesses(existing, checkpoint.witnesses, verifier)
      state.checkpoints = sanitizeCheckpointList([...state.checkpoints.filter(item => item.checkpointHash !== checkpoint.checkpointHash), checkpoint], incomingFingerprint)
      // Resolve an old false alert only when the repeated hash or signed chain
      // proves the exact checkpoint transition that raised it.
      state.warnings = state.warnings.map(item => {
        if (item.code !== 'checkpoint_consistency_failure' || !item.active || !item.details) return item
        const { previousSequence, observedSequence, observedHash } = item.details
        const anchors = state.checkpoints.filter(known => known.sequence === previousSequence)
        const observed = state.checkpoints.filter(known => known.sequence === observedSequence)
        if (anchors.length !== 1 || observed.length !== 1) return item
        const [anchor] = anchors
        const [confirmed] = observed
        if (observedHash && observedHash !== confirmed.checkpointHash) return item
        const matches = confirmed.checkpointHash === anchor.checkpointHash ||
          (confirmed.sequence === anchor.sequence + 1 && confirmed.previousCheckpointHash === anchor.checkpointHash) ||
          (confirmed.checkpointHash === checkpoint.checkpointHash && confirmed.sequence > anchor.sequence &&
            verifyConsistencyProof(witnessBundle.consistencyProof, anchor, confirmed))
        if (!matches) return item
        if (state.witnessObservations.some(({ checkpoint: observedCheckpoint }) =>
          observedCheckpoint.sequence === confirmed.sequence && observedCheckpoint.checkpointHash !== confirmed.checkpointHash)) return item
        return { ...item, active: false, lastSeenAt: new Date().toISOString() }
      })
    }
    state.witnessObservations = [...state.witnessObservations.filter(item => !(item.reporterFingerprint === reporterFingerprint && item.checkpoint.sequence === checkpoint.sequence)), { reporterFingerprint, observedAt: new Date().toISOString(), checkpoint }].slice(-maximumWitnessObservations)
    const equivocations = detectCheckpointEquivocation(state.checkpoints, state.witnessObservations)
    if (equivocations.length) state.warnings = mergeWarnings(state.warnings, equivocations.map(item => warning('checkpoint_equivocation', 'Independent observations prove a split-view transparency checkpoint for the same identity and sequence.', item)))
    const assessment = witnessAssessment(state.checkpoints.at(-1), { witnessesReachable: input?.witnessesReachable === true, provenEquivocation: equivocations.length > 0 })
    // Witness availability is dynamic.  Resolve the previous witness-status finding before
    // recording the current one so a stale under-quorum warning cannot remain active forever.
    state.warnings = deactivateWarningsByCode(state.warnings, ['witnesses_unavailable', 'insufficient_witnesses'])
    if (assessment.level === 'notice') state.warnings = mergeWarnings(state.warnings, [warning('witnesses_unavailable', 'Independent transparency witnesses were not queried or were unavailable for this exchange; no equivocation was proven.', assessment, 'notice')])
    if (assessment.level === 'warning') state.warnings = mergeWarnings(state.warnings, [warning('insufficient_witnesses', 'The independent witness network was reached, but the checkpoint has fewer signatures than the configured threshold.', assessment, 'warning')])
    state.status = state.warnings.some(item => item.active && item.severity === 'danger') ? 'danger' : state.warnings.some(item => item.active && item.severity === 'warning') ? 'warning' : 'verified'
  }
  const crossDeviceReappearances = detectCrossDeviceRouteReappearance(store.peers)
  for (const finding of crossDeviceReappearances) {
    const target = store.peers[finding.observedIdentityFingerprint]
    if (!target) continue
    target.warnings = mergeWarnings(target.warnings, [warning('cross_device_route_reappearance', 'A retired route key reappeared under a different device or identity.', finding)])
    target.status = 'danger'
    changed.add(finding.observedIdentityFingerprint)
  }
  return { store, peer: state, changedFingerprints: [...changed], rejected: false }
}

export function createIdentityTransparencyBundle(storeValue, presentedRoutes = {}) {
  const store = sanitizeTransparencyStore(storeValue)
  const historyTail = store.local.records.slice(-16)
  if (!historyTail.length) throw new Error('The local signed identity history is unavailable')
  const claims = Object.values(store.peers).map(peer => peer.records.at(-1)).filter(Boolean).sort((left, right) => right.sequence - left.sequence).slice(0, maximumClaims).map(record => ({ identityFingerprint: record.identityFingerprint, sequence: record.sequence, recordHash: record.recordHash }))
  const checkpointClaims = Object.values(store.peers).map(peer => peer.checkpoints.at(-1)).filter(Boolean).sort((left, right) => right.sequence - left.sequence).slice(0, maximumClaims).map(checkpoint => ({ identityFingerprint: checkpoint.identityFingerprint, sequence: checkpoint.sequence, checkpointHash: checkpoint.checkpointHash, witnessCount: checkpoint.witnesses.length }))
  const witnessBundle = store.local.checkpoints.length ? createWitnessGossipBundle(store.local.checkpoints, checkpointClaims) : null
  return { protocol, historyTail, presentedRoutes, claims, witnessBundle }
}

export function transparencySummaries(storeValue) {
  const store = sanitizeTransparencyStore(storeValue)
  const peers = {}
  for (const [fingerprint, state] of Object.entries(store.peers)) {
    const latest = state.records.at(-1)
    peers[fingerprint] = {
      identityFingerprint: fingerprint,
      status: state.status,
      sequence: latest?.sequence || 0,
      latestRecordHash: latest?.recordHash || '',
      previousRecordHash: latest?.previousRecordHash || '',
      lastVerifiedAt: state.lastVerifiedAt,
      warnings: state.warnings,
      deviceCertificates: latest?.devices || [],
      revokedDevices: latest?.revokedDevices || [],
      routeHistory: state.records.slice(-12).map(record => ({ sequence: record.sequence, recordHash: record.recordHash, previousRecordHash: record.previousRecordHash, issuedAt: record.issuedAt, routes: record.routes })),
      transparencyCheckpoint: state.checkpoints.at(-1) || null,
      witnessAssessment: state.checkpoints.length ? witnessAssessment(state.checkpoints.at(-1), { witnessesReachable: witnessReachabilityWasConfirmed(state), provenEquivocation: state.warnings.some(item => item.active && item.code === 'checkpoint_equivocation') }) : null
    }
  }
  const localLatest = store.local.records.at(-1)
  return {
    protocol,
    local: localLatest ? { sequence: localLatest.sequence, recordHash: localLatest.recordHash, issuedAt: localLatest.issuedAt, routes: localLatest.routes, transparencyCheckpoint: store.local.checkpoints.at(-1) || null, witnessAssessment: store.local.checkpoints.length ? witnessAssessment(store.local.checkpoints.at(-1)) : null } : null,
    peers
  }
}

export function forgetIdentityTransparencyPeer(storeValue, fingerprintValue) {
  const store = sanitizeTransparencyStore(storeValue)
  const fingerprint = normalizedFingerprint(fingerprintValue)
  if (fingerprint) delete store.peers[fingerprint]
  return store
}

export const identityTransparencyConstants = Object.freeze({ protocol, maximumRecords, maximumClaims, maximumWitnessObservations })
