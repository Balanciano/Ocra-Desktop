import { app, BrowserWindow, clipboard, desktopCapturer, dialog, ipcMain, nativeImage, safeStorage, screen, session, shell } from 'electron'
app.commandLine.appendSwitch('enable-zero-copy')
app.commandLine.appendSwitch('enable-gpu-rasterization')
import { spawn } from 'node:child_process'
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID, scrypt } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import net from 'node:net'
import { fileURLToPath } from 'node:url'
import { startupTarget } from './startupTarget.mjs'
import { createGithubUpdater } from './githubUpdates.mjs'
import { createLocalMessagingApi } from './localMessagingApi.mjs'
import { nativeEnvironment } from './nativeEnvironment.mjs'
import { startupReporter } from './startupDiagnostics.mjs'
import { createTransferEventObserver, summarizeTransferTrace } from './transferDiagnostics.mjs'
import { deflateRawSync, inflateRawSync } from 'node:zlib'
import { deleteOnionService, listDetachedOnions, testTorControl } from './torControl.mjs'
import { SavedRendezvousHost } from './savedRendezvousHost.mjs'
import { deriveRendezvousCapability, schnorrVerify, signNostrEvent, signNostrEventWithSigner, verifyNostrEvent } from './nostrCrypto.mjs'
import { VolatileHistoryVault } from './volatileHistory.mjs'
import { bestEffortEraseFile, bestEffortEraseTree } from './secureErase.mjs'
import { createDhtIdentity, createDhtIdentityFromPublicKey, lookupDhtValue, parseDhtMagnet, publishDhtValue, testDhtBootstrap } from './dhtRendezvous.mjs'
import { DeletionLedger, readLegacyDeletionRecords } from './deletionLedger.mjs'
import { createMailboxEvent, deriveDirectMailboxIdentity, lookupMailboxDht, lookupMailboxNostr, publishMailboxDht, publishMailboxNostr } from './mailboxTransport.mjs'
import { chromiumProxyConfiguration, createPolicyWebSocket, normalizeNetworkPolicy, validateNostrRelay } from './torNetwork.mjs'
import { OnionSessionGateway, decodeMultiplexOnionInvite } from './onionSessionGateway.mjs'
import { NativeSessionPool } from './nativeSessionPool.mjs'
import { ManagedTorRuntime } from './torRuntime.mjs'
import { fetchDhtFrames, fetchDhtObject, fetchNostrFrames, fetchNostrObject, publishDhtFrame, publishDhtObject, publishNostrFrame, publishNostrObject } from './fullDataTransport.mjs'
import { SealedOfflineOutbox, createOfflineAcknowledgement, createOfflineTombstone, openOfflineBundle, sealOfflineBundle, verifyOfflineControl } from './sealedOfflineDelivery.mjs'
import { BondedPieceAssembler, BondedTransferScheduler, createBondedTransferKey, createBondedTransferManifest, readEncryptedPiece } from './bondedFileTransfer.mjs'
import { applyGovernanceCommitWithKeyOpener, canonicalHash, createGovernanceCommitWithSigner, createGovernanceProposalWithSigner, createGovernanceVoteWithSigner, ensureAutonomousGroupState, governanceThreshold, multicastTopology, sanitizeMediaRelays, verifyGovernanceCommit, verifyGovernanceProposal, verifyGovernanceVote } from './groupAutonomy.mjs'
import { createGroupBootstrapInviteWithPublicKey, normalizeBootstrapKemPrivateKey, normalizeBootstrapKemPublicKey, parseGroupBootstrapInvite, publishGroupAdmissionNotice, publishGroupJoinRequest, syncGroupAdmissionNotices, syncGroupJoinRequests } from './groupBootstrap.mjs'
import { BootstrapAbuseGuard, sanitizeBootstrapAbusePolicy, sanitizeBootstrapAbuseStats } from './bootstrapAbuseGuard.mjs'
import { createRecoveryKit, formatPrintableRecoveryCodes, inspectRecoveryKit, openRecoveryKit, recoveryKitConstants } from './recoveryKit.mjs'
import { MediaRelayPool } from './mediaRelayPool.mjs'
import { appendLocalIdentityRecord, appendLocalTransparencyCheckpoint, attachLocalTransparencyWitnesses, createIdentityTransparencyBundle, forgetIdentityTransparencyPeer, identityTransparencyConstants, ingestIdentityTransparency, sanitizeTransparencyStore, transparencySummaries } from './identityTransparency.mjs'
import { checkpointDue, createWitnessAttestation, verifyTransparencyCheckpoint, witnessAssessment } from './transparencyWitness.mjs'
import { lookupWitnessDht, lookupWitnessNostr, publishWitnessDht, publishWitnessNostr } from './transparencyWitnessTransport.mjs'
import { decodeProtocolMessage, encodeProtocolMessage } from './protocolSerialization.mjs'
import { NetworkPrivacyMonitor } from './networkPrivacyMonitor.mjs'
import { CURRENT_SECURITY_PROTOCOL_VERSION, evaluateConversationPolicy, groupEffectiveConversationPolicy, sanitizeConversationPolicy, strictestConversationPolicy } from './conversationPolicy.mjs'
import { CompromiseModeController } from './compromiseMode.mjs'
import { sanitizeLocalLinkCapabilityProfile, validateLocalLinkCapabilityProfile } from './localLinkCapability.mjs'
import { TransactionalEncryptedStateStore } from './transactionalStateStore.mjs'
import { createMigrationRecord, migrationCollectionManifest, removeLegacyArtifacts, stateStoreMigrationConstants, verifyMigrationRecord, verifyMigrationRecordIntegrity } from './stateStoreMigration.mjs'
import { parseLegacyJsonText } from './legacyJsonText.mjs'
import { FileCapabilityBroker } from './ipc/FileCapabilityBroker.mjs'
import { ipcEventByName } from './ipc/registry.mjs'
import { createPersistenceOperations, createRecoveryOperations, createRendezvousOperations, createIdentityTransparencyOperations, createNativeProcessOperations, createMediaRelayOperations, createNetworkPolicyOperations } from './app/services/index.mjs'
import { installRuntimeIpc } from './app/IpcRuntimeComposition.mjs'
import { createRuntimeContext } from './app/runtime/createRuntimeContext.mjs'
import { destructiveConfirmationText } from './ipc/operationAuthorization.mjs'
import { UserPresenceCapabilityBroker } from './ipc/UserPresenceCapabilityBroker.mjs'
import { configureTestSandbox, initializeTestSandboxProfile, testSandboxWindowBounds } from './testSandbox.mjs'
import { recordTestSandboxExerciseActivation, recordTestSandboxExerciseBootStage, runTestSandboxClientExercise, testSandboxExerciseEnabled } from './testSandboxClientExercise.mjs'
import { requestSandboxWitnessAttestations, runSandboxWitnessAgent, sandboxWitnessAgentEnabled } from './testSandboxWitnessPool.mjs'
const currentDir = path.dirname(fileURLToPath(import.meta.url))
app.setName('Ocra')
const testSandbox = configureTestSandbox({ app, fs, path })
const testSandboxExerciseActive = testSandboxExerciseEnabled(testSandbox)
const testSandboxWitnessAgentActive = sandboxWitnessAgentEnabled(testSandbox)
const startupSmokeActive = Boolean(testSandbox && process.argv.includes('--ocra-smoke-test'))
if (testSandboxExerciseActive) recordTestSandboxExerciseActivation(testSandbox)
const appIcon = path.resolve(currentDir, '..', 'build', process.platform === 'win32' ? 'icon.ico' : 'icon.png')
const imageInputLimit = 12 * 1024 * 1024
const imageOutputLimit = 4 * 1024 * 1024
const imageMaxSide = 4096
const imageMaxPixels = 16_777_216
const voiceClipLimit = 64 * 1024 * 1024
const voiceClipDurationLimit = 10 * 60 * 1000
let mainWindow = null
let startupWindow = null
let startupWatchdog = null
let fatalExitCode = 0
let startupFailureHandled = false
let backend = null
let backendBuffer = ''
let backendReady = false
let quitting = false
let rendererReady = false
let testSandboxExerciseStarted = false
let stopSandboxWitnessAgent = null
const pending = new Map()
const queuedEvents = []
const maxQueuedRendererEvents = 2000
const maxBackendRequestBytes = 1024 * 1024
const diagnosticBuffer = []
const transferDiagnosticBuffer = []
let backendRestartTimer = null
let backendRestartAttempts = 0
let defenderCache = null
let contentProtectionEnabled = true
let contentProtectionLastAppliedAt = 0
let contentProtectionLastReason = ''
let contentProtectionLastError = ''
let recoveryOperationActive = false
let networkPrivacyMonitor = null
let compromiseModeController = null
let compromiseModeLocked = false
let transactionalStateStore = null
let transactionalMigration = null
let transactionalStateRecovery = null
const bootstrapAbuseGuard = new BootstrapAbuseGuard()
const fileCapabilities = new FileCapabilityBroker({
  auditSink: record => { void appendDiagnostic('filesystem_capability', record) }
})
const userPresenceCapabilities = new UserPresenceCapabilityBroker({
  confirmOperation: async ({ purpose }) => {
    if (!mainWindow || mainWindow.isDestroyed() || !mainWindow.isFocused()) return false
    const text = destructiveConfirmationText(purpose)
    const result = await dialog.showMessageBox(mainWindow, {
      type: 'warning',
      title: text.title,
      message: text.title,
      detail: text.detail,
      buttons: [text.cancelLabel, text.confirmLabel],
      cancelId: 0,
      defaultId: 0,
      noLink: true
    })
    return result.response === 1
  },
  auditSink: record => { void appendDiagnostic('user_presence_capability', record) }
})
const verifiedNativeSessions = new Map()
const locallyVerifiedSessions = new Map()
let localMessagingApi = null
let typedIpcRouter = null
const volatileHistoryVault = new VolatileHistoryVault()
let durableDeletionLedger = null
const mailboxOutboxes = new Map()
const mailboxMaximumOutboxEvents = 96
const mailboxLegacyMaximumFileBytes = 256 * 1024
const fullDataSeedJobs = new Map()
const sealedOfflineOutbox = new SealedOfflineOutbox(512)
const sealedOfflineReplayCache = new Set()
const bondedTransferSessions = new Map()
const bondedReceiveSessions = new Map()
let fullDataSeedTimer = null
const networkBackendCommands = new Set([
  'createOffer', 'createOnionOffer', 'joinOnion', 'createAnswer', 'applyAnswer', 'verifySafety', 'getMediaKeys', 'sendChat', 'editMessage',
  'reactMessage', 'typing', 'markRead', 'sendCollaborationEvent', 'sendFile', 'acceptIncoming', 'rejectIncoming', 'setTransferPaused',
  'sendMediaSignal', 'sendOnionMediaChunk', 'setCallActive', 'shareLocalPort', 'acceptLocalLink', 'rejectLocalLink', 'revokeLocalLink', 'approveLocalLinkConnection', 'denyLocalLinkConnection',
  'trustCurrentPeer', 'proposeKeyRotation', 'voteKeyRotation', 'connectionTest'
])
const torBlockedBackendCommands = new Set(['createOffer', 'createAnswer', 'applyAnswer'])
let activeNetworkMode = 'paused'
const networkQuiescenceRequests = new Map()
let nativeSessionPool = null
let savedRendezvousHost = null
let managedTorRuntime = null
const gatewayRoutesByNativeSession = new Map()
const onionGateway = new OnionSessionGateway({
  maximumRoutes: 24,
  maximumConnections: 48,
  onEvent: (kind, details) => void appendDiagnostic(kind, details)
})
const mediaRelayPool = new MediaRelayPool({
  policyProvider: () => networkPolicy('media-relay'),
  onPacket: packet => sendRendererEvent('mediaRelayPacket', { packet }),
  onStatus: status => {
    sendRendererEvent('mediaRelayStatus', status)
    const connected = new Set(Array.isArray(status?.connected) ? status.connected : [])
    for (const relay of Array.isArray(status?.configured) ? status.configured : []) networkPrivacyMonitor?.noteRelay({ relay, kind: 'media', reachable: connected.has(relay), throughTor: activeNetworkMode === 'tor', detail: connected.has(relay) ? 'Connected to the encrypted media relay.' : status?.lastError || 'Configured but not connected.' })
    if (status?.state === 'connected' && status?.primary) networkPrivacyMonitor?.noteRoute({ channel: 'media', transport: 'media-relay', relay: status.primary, throughTor: activeNetworkMode === 'tor', success: true, failoverReason: Number(status.failovers || 0) > 0 ? `Automatic media-relay failover count: ${Number(status.failovers)}` : '' })
  }
})
function appendMailboxOutbox(key, event) {
  const id = String(key || '').slice(0, 768)
  const current = mailboxOutboxes.get(id) || []
  const now = Date.now()
  const next = [...current.filter(item => item.id !== event.id && Number(item.expiresAt || 0) > now), event].sort((left, right) => Number(left.sentAt || 0) - Number(right.sentAt || 0)).slice(-mailboxMaximumOutboxEvents)
  mailboxOutboxes.set(id, next)
  return next
}
function clearMailboxOutboxes() {
  for (const values of mailboxOutboxes.values()) {
    for (const event of values) {
      if (typeof event?.data === 'string') {
        const bytes = Buffer.from(event.data, 'base64url')
        bytes.fill(0)
      }
    }
  }
  mailboxOutboxes.clear()
}
function removeFullDataSeedJob(id) {
  const job = fullDataSeedJobs.get(String(id || ''))
  if (!job) return
  job.privateSeed?.fill(0)
  fullDataSeedJobs.delete(String(id || ''))
}
function clearFullDataSeedJobs() {
  for (const id of [...fullDataSeedJobs.keys()]) removeFullDataSeedJob(id)
  if (fullDataSeedTimer) clearInterval(fullDataSeedTimer)
  fullDataSeedTimer = null
}
function registerFullDataSeedJob(value = {}) {
  const id = String(value.objectId || '')
  const dhtSignerHandle = String(value.dhtSignerHandle || '')
  const privateSeed = Buffer.isBuffer(value.privateSeed) && value.privateSeed.length === 32 ? Buffer.from(value.privateSeed) : null
  if (!id || !value.magnet || (!secureVaultHandlePattern.test(dhtSignerHandle) && !privateSeed)) {
    privateSeed?.fill(0)
    return
  }
  removeFullDataSeedJob(id)
  fullDataSeedJobs.set(id, {
    objectId: id,
    magnet: String(value.magnet),
    dhtSignerHandle: secureVaultHandlePattern.test(dhtSignerHandle) ? dhtSignerHandle : '',
    privateSeed,
    encryptionCapability: String(value.encryptionCapability || ''),
    groupId: String(value.groupId || '').toLowerCase(),
    keyVersion: Math.max(1, Number(value.keyVersion || 1)),
    scope: String(value.scope || ''),
    sourcePath: String(value.sourcePath || ''),
    name: String(value.name || ''),
    mime: String(value.mime || 'application/octet-stream'),
    metadata: value.metadata && typeof value.metadata === 'object' ? structuredClone(value.metadata) : {},
    sha256: String(value.sha256 || '').toLowerCase(),
    expiresAt: Number(value.expiresAt || 0),
    dhtOptions: value.dhtOptions && typeof value.dhtOptions === 'object' ? structuredClone(value.dhtOptions) : {},
    nextAt: Date.now() + 50 * 60 * 1000,
    running: false
  })
}
async function maintainFullDataSeeds() {
  const now = Date.now()
  await Promise.allSettled([...fullDataSeedJobs.values()].map(async job => {
    if (job.running || job.nextAt > now) return
    if (job.expiresAt <= now) {
      removeFullDataSeedJob(job.objectId)
      return
    }
    const stat = await fs.promises.stat(job.sourcePath).catch(() => null)
    if (!stat?.isFile() || await sha256File(job.sourcePath).catch(() => '') !== job.sha256) {
      removeFullDataSeedJob(job.objectId)
      return
    }
    job.running = true
    job.nextAt = now + 50 * 60 * 1000
    try {
      await publishDhtObject({
        magnet: job.magnet,
        dhtSignerHandle: job.dhtSignerHandle || undefined,
        signMutableRecord: job.dhtSignerHandle ? nativeVaultCrypto.dhtSign : undefined,
        privateSeed: job.privateSeed,
        encryptionCapability: job.encryptionCapability || undefined,
        crypto: secureVaultHandlePattern.test(job.encryptionCapability) ? nativeVaultCrypto : undefined,
        groupId: job.groupId || undefined,
        keyVersion: job.keyVersion,
        scope: job.scope,
        objectId: job.objectId,
        sourcePath: job.sourcePath,
        name: job.name,
        mime: job.mime,
        metadata: job.metadata,
        options: job.dhtOptions
      })
    } catch (error) {
      job.nextAt = Date.now() + 10 * 60 * 1000
      await appendDiagnostic('full-data-dht-republish-failed', { objectId: job.objectId, detail: sanitizeDiagnosticText(error.message) })
    } finally {
      job.running = false
    }
  }))
}

function startFullDataSeedMaintenance() {
  if (fullDataSeedTimer) return
  fullDataSeedTimer = setInterval(() => void maintainFullDataSeeds(), 10 * 60 * 1000)
  fullDataSeedTimer.unref?.()
}

function validateLoopbackHost(value) {
  const host = String(value || '127.0.0.1').trim().toLowerCase()
  if (!['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(host)) throw new Error('The Tor SOCKS proxy must listen on loopback')
  return host
}

function userDataFile(name) {
  return path.join(app.getPath('userData'), name)
}

const managedOnionCredentialFile = () => userDataFile('tor-onion-service.credential')
const nostrRendezvousIdentityFile = () => userDataFile('nostr-rendezvous-identity.credential')

function base64UrlBuffer(value) {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) return null
  try {
    const buffer = Buffer.from(text, 'base64url')
    if (buffer.length !== 32 || buffer.toString('base64url') !== text) {
      buffer.fill(0)
      return null
    }
    return buffer
  } catch {
    return null
  }
}

function normalizeDeviceFingerprint(value) {
  return String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256)
}

function validRendezvousSecret(value) {
  const text = String(value || '').trim()
  const buffer = base64UrlBuffer(text)
  if (!buffer) return ''
  buffer.fill(0)
  return text
}

const secureVaultHandlePattern = /^gpqvault:v1:[0-9a-f]{64}$/

function validStoredGroupSecret(value) {
  const text = String(value || '').trim()
  return secureVaultHandlePattern.test(text) ? text : validRendezvousSecret(text)
}

function validGroupSecret(value) {
  const text = String(value || '').trim()
  return secureVaultHandlePattern.test(text) ? text : ''
}

async function migrateOrCreateGroupHandle(value, purpose, label) {
  const text = String(value || '').trim()
  if (secureVaultHandlePattern.test(text)) return text
  if (text) {
    const legacy = base64UrlBuffer(text)
    if (!legacy || legacy.length !== 32) throw new Error(`The legacy ${purpose} secret is invalid`)
    try { return await nativeVaultCrypto.migrate(purpose, legacy, { persistent: true, label }) } finally { legacy.fill(0) }
  }
  return await nativeVaultCrypto.generate(purpose, 32, { persistent: true, label })
}

function groupBootstrapKemWrapAad(groupId, capabilityId) {
  const normalizedGroupId = String(groupId || '').toLowerCase()
  const normalizedCapabilityId = String(capabilityId || '')
  if (!/^[0-9a-f-]{36}$/.test(normalizedGroupId) || !/^[A-Za-z0-9_-]{22}$/.test(normalizedCapabilityId)) throw new Error('The group-bootstrap wrapping context is invalid')
  return Buffer.from(`GooglePQShare/GroupBootstrapKemWrap/v1\0${normalizedGroupId}\0${normalizedCapabilityId}`, 'utf8').toString('base64url')
}

function groupBootstrapKemMetadata(groupId, capabilityId, eventId = '') {
  const normalizedGroupId = String(groupId || '').toLowerCase()
  const normalizedCapabilityId = String(capabilityId || '')
  const normalizedEventId = String(eventId || '').toLowerCase()
  if (!/^[0-9a-f-]{36}$/.test(normalizedGroupId) || !/^[A-Za-z0-9_-]{22}$/.test(normalizedCapabilityId) || (normalizedEventId && !/^[0-9a-f-]{36}$/.test(normalizedEventId))) throw new Error('The group-bootstrap wrapping context is invalid')
  return {
    domain: 'bootstrap',
    groupId: normalizedGroupId,
    scope: `group-bootstrap-kem:${normalizedCapabilityId}`,
    keyVersion: 1,
    ...(normalizedEventId ? { eventId: normalizedEventId } : {})
  }
}

async function wrapGroupBootstrapKemPrivateKey(handle, groupSecret, groupId, capabilityId) {
  if (!secureVaultHandlePattern.test(String(handle || ''))) throw new Error('The group-bootstrap private key is not a native secure-key handle')
  if (!secureVaultHandlePattern.test(String(groupSecret || ''))) throw new Error('The group-bootstrap wrapping key is not an opaque native handle')
  return await nativeVaultCrypto.sealHandleForGroup(groupSecret, handle, groupBootstrapKemMetadata(groupId, capabilityId))
}

async function importGroupBootstrapKemPrivateKey(value, groupSecret, groupId, capabilityId, eventId, senderFingerprint = '') {
  const wrapped = value && typeof value === 'object' && !Array.isArray(value) ? value : null
  if (!wrapped || Number(wrapped.version) !== 1) throw new Error('The wrapped group-bootstrap private key is invalid')
  const normalizedEventId = String(eventId || '').toLowerCase()
  if (!/^[0-9a-f-]{36}$/.test(normalizedEventId)) throw new Error('The wrapped group-bootstrap event identifier is invalid')
  const label = `group-bootstrap:${normalizedEventId}`
  const existing = await backendRequest('secureVaultFind', { purpose: 'kem-private', label })
  if (secureVaultHandlePattern.test(String(existing?.handle || ''))) return existing.handle
  if (!secureVaultHandlePattern.test(String(groupSecret || '')) || wrapped.suite !== 'AES-256-GCM') throw new Error('The native wrapped group-bootstrap private key is invalid')
  const handle = await nativeVaultCrypto.openHandleFromGroup(groupSecret, wrapped, groupBootstrapKemMetadata(groupId, capabilityId), { persistent: true, label })
  if (!secureVaultHandlePattern.test(handle)) throw new Error(`The native vault did not import the group-bootstrap key from ${String(senderFingerprint || '').slice(0, 12)}`)
  return handle
}

async function migrateLegacyGroupBootstrapKemPrivateKey(value, groupId, senderFingerprint = '') {
  const legacy = normalizeBootstrapKemPrivateKey(value)
  if (!legacy || secureVaultHandlePattern.test(legacy)) return legacy
  const migrated = await backendRequest('secureVaultMigrateLegacy', {
    purpose: 'kem-private',
    secret: legacy,
    persistent: true,
    label: `legacy-group-bootstrap:${String(groupId || '').slice(0, 36)}:${String(senderFingerprint || '').slice(0, 95)}`
  })
  if (!secureVaultHandlePattern.test(String(migrated?.handle || ''))) throw new Error('The native vault did not return a valid migrated group-bootstrap key handle')
  return migrated.handle
}

function validDhtMagnet(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  try {
    const parsed = parseDhtMagnet(text)
    parsed.publicKey.fill(0)
    parsed.baseSalt.fill(0)
    parsed.capability.fill(0)
    parsed.target.fill(0)
    return parsed.magnet
  } catch {
    return ''
  }
}

function boundedWebSocketText(value, maximum = 256 * 1024) {
  const text = typeof value === 'string' ? value : String(value || '')
  if (Buffer.byteLength(text, 'utf8') > maximum) throw new Error('The Nostr relay response exceeded the allowed size')
  return text
}

function atomicBinaryWrite(target, value) {
  const temporary = `${target}.${randomUUID()}.tmp`
  return fs.promises.mkdir(path.dirname(target), { recursive: true })
    .then(() => fs.promises.writeFile(temporary, value, { mode: 0o600, flag: 'wx' }))
    .then(() => fs.promises.rename(temporary, target))
    .catch(async error => {
      try { await fs.promises.rm(temporary, { force: true }) } catch {}
      throw error
    })
}

async function loadProtectedJson(target) {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Protected storage requires Windows DPAPI, macOS Keychain, or a Linux secret service')
  const encrypted = await fs.promises.readFile(target)
  const clear = safeStorage.decryptString(encrypted)
  try {
    return JSON.parse(clear)
  } finally {
    const temporary = Buffer.from(clear, 'utf8')
    temporary.fill(0)
  }
}

async function loadManagedOnionCredentialLegacy() {
  const value = await loadProtectedJson(managedOnionCredentialFile())
    const serviceId = String(value?.serviceId || '').toLowerCase()
    if (!/^[a-z2-7]{56}$/.test(serviceId)) throw new Error('The stored onion credential is invalid')
    let handle = String(value?.handle || '')
    if (!secureVaultHandlePattern.test(handle)) {
      const privateKey = String(value?.privateKey || '')
      if (!/^ED25519-V3:[A-Za-z0-9+/=]+$/.test(privateKey) || privateKey.length > 4096) throw new Error('The stored onion credential is invalid')
      const legacy = Buffer.from(privateKey, 'utf8')
      try {
        handle = await nativeVaultCrypto.migrate('onion-credential', legacy, { persistent: true, label: `onion:${serviceId}` })
      } finally {
        legacy.fill(0)
      }
      if (!secureVaultHandlePattern.test(handle)) throw new Error('The legacy onion credential could not be migrated into the native vault')
    }
  return {
    version: 2,
    serviceId,
    onionAddress: `${serviceId}.onion`,
    handle,
    virtualPort: Math.max(1, Math.min(65535, Number(value.virtualPort || 443))),
    localPort: Math.max(1, Math.min(65535, Number(value.localPort || 17654))),
    createdAt: Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString()
  }
}

async function loadManagedOnionCredential() {
  await ensureTransactionalStateMigrated()
  const state = await getTransactionalStateStore().readCollection('torCredentials', {})
  const value = state?.managedOnionCredential
  if (!value) return null
  const serviceId = String(value.serviceId || '').toLowerCase()
  const handle = String(value.handle || '')
  if (!/^[a-z2-7]{56}$/.test(serviceId) || !secureVaultHandlePattern.test(handle)) throw new Error('The transactional onion credential is invalid')
  return {
    version: 2,
    serviceId,
    onionAddress: `${serviceId}.onion`,
    handle,
    virtualPort: Math.max(1, Math.min(65535, Number(value.virtualPort || 443))),
    localPort: Math.max(1, Math.min(65535, Number(value.localPort || 17654))),
    createdAt: Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString()
  }
}

async function saveManagedOnionCredential(value) {
  await ensureTransactionalStateMigrated()
  const credential = value ? normalizeRecoveryOnionCredential(value) : null
  await getTransactionalStateStore().transaction(state => {
    state.torCredentials = { ...(state.torCredentials || {}) }
    if (credential) state.torCredentials.managedOnionCredential = credential
    else delete state.torCredentials.managedOnionCredential
  }, credential ? 'tor-onion-credential-update' : 'tor-onion-credential-delete')
  return credential
}

async function loadNostrRendezvousIdentityLegacy() {
  const value = await loadProtectedJson(nostrRendezvousIdentityFile())
    const rendezvousSecret = String(value?.rendezvousSecret || '')
    const secret = base64UrlBuffer(rendezvousSecret)
    if (!secret || secret.length !== 32) throw new Error('The stored rendezvous capability is invalid')
    secret.fill(0)
    let nostrHandle = String(value?.nostrHandle || '')
    if (!secureVaultHandlePattern.test(nostrHandle)) {
      const privateKey = String(value?.privateKey || '').toLowerCase()
      if (!/^[0-9a-f]{64}$/.test(privateKey)) throw new Error('The stored Nostr rendezvous identity is invalid')
      const legacy = Buffer.from(privateKey, 'hex')
      try {
        nostrHandle = await nativeVaultCrypto.migrate('nostr-private', legacy, { persistent: true, label: 'nostr-rendezvous-root' })
      } finally {
        legacy.fill(0)
      }
      if (!secureVaultHandlePattern.test(nostrHandle)) throw new Error('The legacy Nostr identity could not be migrated into the native vault')
    }
  return { version: 2, nostrHandle, rendezvousSecret, createdAt: value.createdAt || new Date().toISOString() }
}

async function nativeTransportIdentityFromHandle(rootHandle, capability, target, label) {
  const nostrContext = Buffer.from(`GooglePQShare/Transport/Nostr/v2\0${target}`, 'utf8')
  const dhtContext = Buffer.from(`GooglePQShare/Transport/DHT/v2\0${target}`, 'utf8')
  let nostrHandle = ''
  let dhtHandle = ''
  try {
    nostrHandle = await nativeVaultCrypto.derive(rootHandle, 'nostr-private', nostrContext, 32, { persistent: true, label: `${label}:nostr` })
    dhtHandle = await nativeVaultCrypto.derive(rootHandle, 'dht-private', dhtContext, 32, { persistent: true, label: `${label}:dht` })
  } finally {
    nostrContext.fill(0)
    dhtContext.fill(0)
  }
  const nostrPubkey = await nativeVaultCrypto.nostrPublicKey(nostrHandle)
  const dhtPublic = await nativeVaultCrypto.dhtPublicKey(dhtHandle)
  const dhtIdentity = createDhtIdentityFromPublicKey(dhtPublic.publicKey, capability, target)
  dhtIdentity.publicKey.fill(0)
  dhtIdentity.baseSalt.fill(0)
  dhtIdentity.target.fill(0)
  return { nostrHandle, nostrPubkey, dhtHandle, magnetDht: dhtIdentity.magnet }
}

async function nativeDirectMailboxIdentity(identity, targetFingerprint) {
  const target = normalizeDeviceFingerprint(targetFingerprint)
  if (!target) throw new Error('A verified target fingerprint is required for a direct mailbox')
  const publicIdentity = await rendezvousPublicIdentity(identity, target)
  return { signerHandle: publicIdentity.nostrHandle, nostrPubkey: publicIdentity.nostrPubkey, rendezvousSecret: publicIdentity.rendezvousSecret, magnetDht: publicIdentity.magnetDht, dhtSignerHandle: publicIdentity.dhtHandle }
}

async function nativeGroupMailboxIdentity(identity, groupIdValue, groupRoutingSecret, localFingerprintValue) {
  const groupId = String(groupIdValue || '').toLowerCase()
  const localFingerprint = normalizeDeviceFingerprint(localFingerprintValue)
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(groupId) || !localFingerprint) throw new Error('A valid group and local fingerprint are required')
  if (!secureVaultHandlePattern.test(String(groupRoutingSecret || ''))) throw new Error('The group mailbox routing key is not an opaque native handle')
  const scope = `GROUP:${groupId}:${localFingerprint}`
  const capability = await nativeVaultCrypto.hmac(groupRoutingSecret, Buffer.from(`GooglePQShare/GroupMailbox/capability/v2\0${groupId}`, 'utf8'))
  const shortFingerprint = localFingerprint.length > 72 ? createHash('sha256').update(localFingerprint).digest('hex') : localFingerprint
  const transport = await nativeTransportIdentityFromHandle(identity.nostrHandle, capability, scope, `group-mailbox:${groupId}:${shortFingerprint}`)
  const topicDigest = await nativeVaultCrypto.hmac(groupRoutingSecret, Buffer.from(`GooglePQShare/Mailbox/topic/v2\0group:${groupId}`, 'utf8'))
  return { signerHandle: transport.nostrHandle, nostrPubkey: transport.nostrPubkey, dhtSignerHandle: transport.dhtHandle, magnetDht: transport.magnetDht, capability, topic: Buffer.from(topicDigest, 'base64url').toString('hex') }
}

async function nativeSharedGroupTransportIdentity(groupIdValue, groupRoutingSecret) {
  const groupId = String(groupIdValue || '').toLowerCase()
  if (!secureVaultHandlePattern.test(String(groupRoutingSecret || ''))) throw new Error('The shared group transport key is not an opaque native handle')
  const capability = await nativeVaultCrypto.hmac(groupRoutingSecret, Buffer.from(`GooglePQShare/GroupMulticast/Capability/v2\0${groupId}`, 'utf8'))
  const nostrContext = Buffer.from(`GooglePQShare/GroupMulticast/Nostr/v2\0${groupId}`, 'utf8')
  const dhtContext = Buffer.from(`GooglePQShare/GroupMulticast/DHT/v2\0${groupId}`, 'utf8')
  let nostrHandle = ''
  let dhtHandle = ''
  try {
    nostrHandle = await nativeVaultCrypto.derive(groupRoutingSecret, 'nostr-private', nostrContext, 32, { persistent: true, label: `group-shared:${groupId}:nostr` })
    dhtHandle = await nativeVaultCrypto.derive(groupRoutingSecret, 'dht-private', dhtContext, 32, { persistent: true, label: `group-shared:${groupId}:dht` })
  } finally {
    nostrContext.fill(0)
    dhtContext.fill(0)
  }
  const nostrPubkey = await nativeVaultCrypto.nostrPublicKey(nostrHandle)
  const dhtPublic = await nativeVaultCrypto.dhtPublicKey(dhtHandle)
  const dhtIdentity = createDhtIdentityFromPublicKey(dhtPublic.publicKey, capability, `GROUP:${groupId}`)
  dhtIdentity.publicKey.fill(0)
  dhtIdentity.baseSalt.fill(0)
  dhtIdentity.target.fill(0)
  return { signerHandle: nostrHandle, nostrPubkey, capability, dhtSignerHandle: dhtHandle, magnetDht: dhtIdentity.magnet }
}

function sanitizeNostrRelays(value, policy = { mode: 'direct' }) {
  const entries = sanitizeContactEndpointList(value)
  const result = []
  for (const entry of entries) {
    try { result.push(validateNostrRelay(entry, policy)) } catch {}
  }
  return [...new Set(result)].slice(0, 8)
}

function rendezvousKey(secretValue) {
  const secret = base64UrlBuffer(secretValue)
  if (!secret || secret.length !== 32) throw new Error('The saved rendezvous capability is invalid')
  const key = createHash('sha256').update('GooglePQShare/Nostr/envelope/v1').update(secret).digest()
  const topic = createHash('sha256').update('GooglePQShare/Nostr/topic/v1').update(secret).digest('hex')
  secret.fill(0)
  return { key, topic }
}

function encodeRendezvousCiphertext(record, compression) {
  const nonce = Buffer.from(String(record?.nonce || ''), 'base64')
  const ciphertext = Buffer.from(String(record?.ciphertext || ''), 'base64')
  const tag = Buffer.from(String(record?.tag || ''), 'base64')
  try {
    return encodeProtocolMessage('onion_rendezvous_ciphertext', { version: 1, compression, nonce, ciphertext, tag })
  } finally {
    nonce.fill(0)
    ciphertext.fill(0)
    tag.fill(0)
  }
}

function decodeRendezvousCiphertext(value, expectedCompression) {
  const body = decodeProtocolMessage('onion_rendezvous_ciphertext', value, { rejectExpired: false, maximumClockSkewMs: false }).body
  if (body.compression !== expectedCompression) throw new Error('The rendezvous compression mode is unsupported')
  return { nonce: Buffer.from(body.nonce).toString('base64'), ciphertext: Buffer.from(body.ciphertext).toString('base64'), tag: Buffer.from(body.tag).toString('base64') }
}

async function publishNostrEvent(relayValue, event, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: 512 * 1024 })
    let settled = false
    const finish = (ok, detail) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.close() } catch {}
      if (ok) resolve({ relay, accepted: true, detail: String(detail || '').slice(0, 512) })
      else reject(new Error(String(detail || 'The Nostr relay rejected the rendezvous event').slice(0, 512)))
    }
    const timer = setTimeout(() => finish(false, 'Timed out while publishing to the Nostr relay'), policy.mode === 'tor' ? 45000 : 10000)
    socket.onopen = () => socket.send(JSON.stringify(['EVENT', event]))
    socket.onerror = error => finish(false, `The Nostr relay connection failed: ${error?.message || error?.error?.message || 'connection closed'}`)
    socket.onmessage = message => {
      try {
        const value = JSON.parse(boundedWebSocketText(message.data))
        if (Array.isArray(value) && value[0] === 'OK' && value[1] === event.id) finish(Boolean(value[2]), value[3])
        else if (Array.isArray(value) && value[0] === 'NOTICE') finish(false, value[1])
      } catch (error) {
        finish(false, error.message)
      }
    }
  })
}

async function queryNostrRelay(relayValue, topic, expectedPubkey, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: 512 * 1024 })
    const subscription = randomBytes(8).toString('hex')
    const events = []
    const timer = setTimeout(() => finish(), policy.mode === 'tor' ? 45000 : 8000)
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.send(JSON.stringify(['CLOSE', subscription])); socket.close() } catch {}
      if (error) reject(error)
      else resolve({ relay, events })
    }
    socket.onopen = () => socket.send(JSON.stringify(['REQ', subscription, { kinds: [30078], authors: expectedPubkey ? [expectedPubkey] : undefined, '#d': [topic], limit: 8 }]))
    socket.onerror = error => finish(new Error(`The Nostr relay query failed: ${error?.message || error?.error?.message || 'connection closed'}`))
    socket.onmessage = message => {
      try {
        const value = JSON.parse(boundedWebSocketText(message.data))
        if (!Array.isArray(value)) return
        if (value[0] === 'EVENT' && value[1] === subscription && value[2] && events.length < 8 && JSON.stringify(value[2]).length <= 256 * 1024) events.push(value[2])
        if (value[0] === 'EOSE' && value[1] === subscription) finish()
        if (value[0] === 'CLOSED' && value[1] === subscription) finish(new Error(String(value[2] || 'The Nostr relay closed the subscription')))
      } catch {}
    }
  })
}

function dhtEnvelopeKey(magnetValue) {
  const parsed = parseDhtMagnet(magnetValue)
  const key = createHash('sha256').update('GooglePQShare/DHT/envelope/v1').update(parsed.capability).digest()
  const target = parsed.target.toString('hex')
  parsed.capability.fill(0)
  parsed.publicKey.fill(0)
  parsed.baseSalt.fill(0)
  parsed.target.fill(0)
  return { key, target }
}

function getTransactionalStateStore() {
  if (transactionalStateStore) return transactionalStateStore
  transactionalStateStore = new TransactionalEncryptedStateStore({
    rootDir: userDataFile('transactional-state-store.v1'),
    crypto: {
      async findHandle(purpose, label) {
        const result = await backendRequest('secureVaultFind', { purpose, label })
        return String(result?.handle || '')
      },
      async generateHandle(purpose, label) {
        const result = await backendRequest('secureVaultGenerate', { purpose, bytes: 32, persistent: true, label })
        return String(result?.handle || '')
      },
      async seal(handle, plaintext, aad) {
        return await backendRequest('secureVaultSeal', { handle, plaintext: Buffer.from(plaintext).toString('base64url'), aad: Buffer.from(aad).toString('base64url') })
      },
      async open(handle, sealed, aad) {
        const result = await backendRequest('secureVaultOpen', {
          handle,
          nonce: String(sealed?.nonce || ''),
          ciphertext: String(sealed?.ciphertext || ''),
          tag: String(sealed?.tag || ''),
          aad: Buffer.from(aad).toString('base64url')
        })
        const clear = Buffer.from(String(result?.plaintext || ''), 'base64url')
        if (!clear.length) throw new Error('The native vault returned an empty decrypted state payload; secureVaultOpen did not produce usable plaintext. The encrypted state was preserved for investigation.')
        return clear
      },
      async getAntiRollback() {
        return await backendRequest('secureVaultAntiRollbackGet', { name: 'application-state' })
      },
      async advanceAntiRollback(expectedSequence, expectedCommitHash, nextSequence, nextCommitHash) {
        const result = await backendRequest('secureVaultAntiRollbackAdvance', {
          name: 'application-state',
          expectedSequence: String(expectedSequence),
          expectedCommitHash,
          nextSequence: String(nextSequence),
          nextCommitHash
        })
        return result?.advanced === true
      }
    }
  })
  return transactionalStateStore
}

function governanceEpochRecords(groups) {
  return groups.map(group => ({
    groupId: group.id,
    epoch: Number(group.governanceEpoch || 0),
    stateHash: String(group.governanceStateHash || ''),
    commits: Array.isArray(group.governanceCommits) ? group.governanceCommits.slice(-64) : [],
    updatedAt: new Date().toISOString()
  })).slice(0, 256)
}

async function pathExists(target) {
  return await fs.promises.lstat(target).then(() => true).catch(() => false)
}

function legacyStateArtifactSet() {
  return {
    files: [
      identityTransparencyVaultFile(),
      identityTransparencyMasterFile(),
      contactVaultFile(),
      contactMasterFile(),
      groupVaultFile(),
      transferQueueVaultFile(),
      userDataFile('transfer-queue.json'),
      userDataFile('ui-preferences.json'),
      managedOnionCredentialFile(),
      nostrRendezvousIdentityFile(),
      userDataFile('compromise-mode.v1.json'),
      userDataFile('deletion-ledger.v1.json')
    ],
    directories: [
      contactKeyDirectory(),
      groupKeyDirectory(),
      transferQueueKeyDirectory(),
      userDataFile('deletion-ledger-keys')
    ]
  }
}

async function anyLegacyArtifact(targets) {
  for (const target of targets) if (await pathExists(target)) return true
  return false
}

async function readLegacyJsonStrict(target, fallback = {}) {
  if (!await pathExists(target)) return structuredClone(fallback)
  const bytes = await fs.promises.readFile(target)
  if (!bytes.length || bytes.length > 32 * 1024 * 1024) throw new Error(`Legacy state file ${path.basename(target)} has an invalid size`)
  return parseLegacyJsonText(bytes.toString('utf8'))
}

async function loadDeletionRecordsLegacy() {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Legacy deletion records require an operating-system credential store')
  return await readLegacyDeletionRecords({
    rootDir: app.getPath('userData'),
    unprotect: value => safeStorage.decryptString(value),
    maximumRecords: 8192
  })
}

async function loadLegacyCollection(name, targets, loader, fallback) {
  if (!await anyLegacyArtifact(targets)) return structuredClone(fallback)
  try {
    return await loader()
  } catch (error) {
    await appendDiagnostic('transactional-legacy-migration-source-failed', { collection: name, detail: sanitizeDiagnosticText(error.message) })
    throw new Error(`Legacy ${name} migration failed: ${error.message}`)
  }
}

async function cleanupLegacyStateArtifacts(store, record) {
  const artifacts = legacyStateArtifactSet()
  const cleanup = await removeLegacyArtifacts({ ...artifacts, eraseFile: bestEffortEraseFile, eraseTree: bestEffortEraseTree })
  if (!cleanup.completed) {
    await store.enterReadOnlyRecovery(`Legacy state cleanup left ${cleanup.residualArtifacts.length} residual artifacts`)
    return cleanup
  }
  const status = await store.status()
  if (!status.readOnly) {
    await store.transaction(state => {
      state.migrationState = { ...record, cleanup }
    }, 'transactional-cutover-complete')
  }
  return cleanup
}

async function ensureTransactionalStateMigrated() {
  if (transactionalMigration) return await transactionalMigration
  transactionalMigration = (async () => {
    const store = getTransactionalStateStore()
    const status = await store.initialize()
    const current = await store.snapshot()
    const existingRecord = current.migrationState
    if (Number(existingRecord?.version) === stateStoreMigrationConstants.migrationVersion) {
      verifyMigrationRecordIntegrity(existingRecord)
      const artifacts = legacyStateArtifactSet()
      const reappeared = await anyLegacyArtifact([...artifacts.files, ...artifacts.directories])
      if (!existingRecord.cleanup?.completed || reappeared) await cleanupLegacyStateArtifacts(store, existingRecord)
      return await store.status()
    }
    if (status.readOnly) throw new Error(`Transactional state migration is unavailable in read-only recovery mode: ${status.recoveryReason}`)
    const transactionalAuthority = status.sequence > 1
    const contacts = transactionalAuthority ? current.contacts : await loadLegacyCollection('contacts', [contactVaultFile(), contactMasterFile(), contactKeyDirectory()], loadContactsLegacy, [])
    const groups = transactionalAuthority ? current.permanentGroups : await loadLegacyCollection('groups', [groupVaultFile(), groupKeyDirectory()], loadGroupsLegacy, [])
    const transparency = transactionalAuthority && current.transparencyHistory.length ? current.transparencyHistory[0] : await loadLegacyCollection('identity transparency', [identityTransparencyVaultFile(), identityTransparencyMasterFile()], loadIdentityTransparencyStoreLegacy, sanitizeTransparencyStore({}))
    const transfers = transactionalAuthority ? current.transferCheckpoints : await loadLegacyCollection('transfer checkpoints', [transferQueueVaultFile(), transferQueueKeyDirectory(), userDataFile('transfer-queue.json')], loadTransferQueueLegacy, [])
    const deletions = transactionalAuthority ? current.deletionRecords : await loadLegacyCollection('deletion records', [userDataFile('deletion-ledger.v1.json'), userDataFile('deletion-ledger-keys')], loadDeletionRecordsLegacy, [])
    const legacyPreferences = await loadLegacyCollection('UI preferences', [userDataFile('ui-preferences.json')], loadUiPreferencesLegacy, {})
    const onionCredential = await loadLegacyCollection('Tor credentials', [managedOnionCredentialFile()], loadManagedOnionCredentialLegacy, null)
    const rendezvousIdentity = await loadLegacyCollection('recovery metadata', [nostrRendezvousIdentityFile()], loadNostrRendezvousIdentityLegacy, null)
    const compromiseLegacy = await loadLegacyCollection('compromise state', [userDataFile('compromise-mode.v1.json')], () => readLegacyJsonStrict(userDataFile('compromise-mode.v1.json'), {}), {})
    const compromiseModeState = Object.keys(current.compromiseModeState || {}).length ? current.compromiseModeState : compromiseLegacy
    const next = {
      ...current,
      contacts,
      permanentGroups: groups,
      governanceEpochs: governanceEpochRecords(groups),
      transparencyHistory: [sanitizeTransparencyStore(transparency)],
      deletionRecords: deletions,
      transferCheckpoints: transfers,
      compromiseModeState: compromiseModeState && typeof compromiseModeState === 'object' && !Array.isArray(compromiseModeState) ? compromiseModeState : {},
      uiPreferences: sanitizeUiPreferences({ ...legacyPreferences, ...(current.uiPreferences || {}) }),
      torCredentials: { ...(current.torCredentials || {}), ...(onionCredential ? { managedOnionCredential: normalizeRecoveryOnionCredential(onionCredential) } : {}) },
      recoveryMetadata: { ...(current.recoveryMetadata || {}), ...(rendezvousIdentity ? { rendezvousIdentity: normalizeRecoveryRendezvousIdentity(rendezvousIdentity) } : {}) }
    }
    const record = createMigrationRecord(next, { source: transactionalAuthority ? 'transactional-v1-plus-legacy-supplement' : 'legacy-encrypted-stores' })
    await store.transaction(state => {
      for (const name of stateStoreMigrationConstants.collectionNames) state[name] = structuredClone(next[name])
      state.migrationState = record
    }, 'transactional-state-cutover-v2')
    const verified = await store.snapshot()
    verifyMigrationRecord(verified, verified.migrationState)
    const expectedManifest = migrationCollectionManifest(next)
    const actualManifest = migrationCollectionManifest(verified)
    if (JSON.stringify(expectedManifest) !== JSON.stringify(actualManifest)) {
      await store.enterReadOnlyRecovery('The migrated collection manifest did not match the verified transaction')
      throw new Error('The transactional cutover verification failed')
    }
    const cleanup = await cleanupLegacyStateArtifacts(store, verified.migrationState)
    const finalStatus = await store.status()
    await appendDiagnostic(finalStatus.readOnly ? 'transactional-state-cutover-recovery-required' : 'transactional-state-cutover-complete', { version: stateStoreMigrationConstants.migrationVersion, collections: stateStoreMigrationConstants.collectionNames.length, residualArtifacts: cleanup.residualArtifacts.length })
    return finalStatus
  })()
  try { return await transactionalMigration } catch (error) { transactionalMigration = null; throw error }
}

const identityTransparencyVaultFile = () => userDataFile('identity-transparency.v1.json')
const identityTransparencyMasterFile = () => userDataFile('identity-transparency.master')
let identityTransparencyWriteChain = Promise.resolve()

async function loadIdentityTransparencyKeyLegacy() {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Identity transparency migration requires an operating-system credential store')
  const wrapped = await fs.promises.readFile(identityTransparencyMasterFile())
  const key = Buffer.from(safeStorage.decryptString(wrapped), 'base64')
  if (key.length !== 32) {
    key.fill(0)
    throw new Error('The identity-transparency key is invalid')
  }
  return key
}

function openIdentityTransparencyEnvelope(key, envelope) {
  const nonce = Buffer.from(String(envelope?.nonce || ''), 'base64')
  const ciphertext = Buffer.from(String(envelope?.ciphertext || ''), 'base64')
  const tag = Buffer.from(String(envelope?.tag || ''), 'base64')
  if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > 32 * 1024 * 1024) throw new Error('The encrypted identity-transparency vault is invalid')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from('GooglePQShare/identity-transparency/v1', 'utf8'))
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

async function loadIdentityTransparencyStoreLegacy() {
  let key = null
  let clear = null
  try {
    key = await loadIdentityTransparencyKeyLegacy()
    const envelope = JSON.parse(await fs.promises.readFile(identityTransparencyVaultFile(), 'utf8'))
    if (envelope?.version !== 1) throw new Error('The identity-transparency vault version is unsupported')
    clear = openIdentityTransparencyEnvelope(key, envelope.sealed)
    return sanitizeTransparencyStore(JSON.parse(clear.toString('utf8')))
  } finally {
    wipeBuffer(key)
    wipeBuffer(clear)
  }
}

function identityTransparencyTransaction(operation) {
  const task = identityTransparencyWriteChain.then(operation)
  identityTransparencyWriteChain = task.catch(() => {})
  return task
}

async function signIdentityTransparencyMessage(message) {
  return await backendRequest('signIdentityTransparency', { message: Buffer.from(message).toString('base64url') })
}

async function verifyIdentityTransparencyMessage(value) {
  try {
    const result = await backendRequest('verifyIdentityTransparency', {
      publicKey: String(value.publicKey || ''),
      message: Buffer.from(value.message).toString('base64url'),
      signature: String(value.signature || '')
    })
    return result?.valid === true
  } catch {
    return false
  }
}

async function collectSandboxWitnessAttestations(bundle) {
  if (!testSandbox || testSandboxWitnessAgentActive) return []
  const subjectFingerprint = String(bundle?.witnessBundle?.checkpoint?.identityFingerprint || '')
  try {
    await appendDiagnostic('sandbox_witness_quorum_request_started', { subjectFingerprint })
    const attestations = await requestSandboxWitnessAttestations(testSandbox, bundle, { timeoutMs: 5000, readyTimeoutMs: 2500 })
    if (attestations.length) {
      await appendDiagnostic('sandbox_witness_quorum_collected', { count: attestations.length, subjectFingerprint })
    } else {
      await appendDiagnostic('sandbox_witness_quorum_empty', { subjectFingerprint })
    }
    return attestations
  } catch (error) {
    await appendDiagnostic('sandbox_witness_quorum_failed', { subjectFingerprint, message: sanitizeDiagnosticText(error?.message || error) })
    return []
  }
}

async function processSandboxWitnessRequest(request) {
  const bundle = request?.bundle
  const checkpoint = bundle?.witnessBundle?.checkpoint
  const subjectFingerprint = normalizeDeviceFingerprint(request?.subjectFingerprint || checkpoint?.identityFingerprint)
  if (!subjectFingerprint || subjectFingerprint !== normalizeDeviceFingerprint(checkpoint?.identityFingerprint)) throw new Error('The sandbox witness request subject is invalid')
  const result = await ingestIdentityTransparency({}, {
    reporterFingerprint: subjectFingerprint,
    expectedFingerprint: subjectFingerprint,
    historyTail: Array.isArray(bundle?.historyTail) ? bundle.historyTail : [],
    presentedRoutes: bundle?.presentedRoutes && typeof bundle.presentedRoutes === 'object' ? bundle.presentedRoutes : {},
    claims: Array.isArray(bundle?.claims) ? bundle.claims : [],
    witnessBundle: bundle?.witnessBundle && typeof bundle.witnessBundle === 'object' ? bundle.witnessBundle : null,
    witnessesReachable: false
  }, verifyIdentityTransparencyMessage)
  if (result?.rejected || result?.peer?.status === 'danger' || (result?.peer?.warnings || []).some(item => item?.active !== false && item?.severity === 'danger')) throw new Error('The sandbox witness refused an invalid or dangerous identity history')
  await verifyTransparencyCheckpoint(checkpoint, verifyIdentityTransparencyMessage, result?.peer?.records || [])
  return await createWitnessAttestation(checkpoint, signIdentityTransparencyMessage)
}

async function transparencyBlindedLookup(identityFingerprint, epochValue = '') {
  const epoch = String(epochValue || new Date().toISOString().slice(0, 10))
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2})?$/.test(epoch)) throw new Error('The transparency witness epoch is invalid')
  let found = await backendRequest('secureVaultFind', { purpose: 'transparency-blinding', label: 'identity-transparency-witness' })
  let handle = String(found?.handle || '')
  if (!handle) {
    const generated = await backendRequest('secureVaultGenerate', { purpose: 'transparency-blinding', bytes: 32, persistent: true, expiresAt: '0', maxUses: '0', label: 'identity-transparency-witness' })
    handle = String(generated?.handle || '')
  }
  if (!handle) throw new Error('The transparency blinding capability is unavailable')
  const message = Buffer.from(`GooglePQShare/Transparency/blinded-fingerprint/v1\0${epoch}\0${String(identityFingerprint || '').toLowerCase()}`, 'utf8')
  const result = await backendRequest('secureVaultHmac', { handle, message: message.toString('base64url') })
  message.fill(0)
  const digest = Buffer.from(String(result?.digest || ''), 'base64url')
  if (digest.length !== 32) {
    digest.fill(0)
    throw new Error('The vault returned an invalid transparency lookup tag')
  }
  const tag = digest.toString('hex')
  digest.fill(0)
  return { epoch, tag }
}

async function requireSavedWitnessContact(fingerprintValue) {
  const fingerprint = normalizeDeviceFingerprint(fingerprintValue).toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(fingerprint)) throw new Error('A verified contact fingerprint is required for witnessed transparency')
  const contact = (await loadContacts()).find(item => item.fingerprint === fingerprint && item.permanent && item.mutualConsent)
  if (!contact) throw new Error('Witnessed transparency is limited to mutually saved verified contacts')
  return contact
}

const contactVaultFile = () => userDataFile('contact-vault.v1.json')
const contactMasterFile = () => userDataFile('contact-vault.master')
const contactKeyDirectory = () => userDataFile('contact-vault-keys')
const contactItemKeyFile = id => path.join(contactKeyDirectory(), `${id}.key`)

function wipeBuffer(value) {
  if (Buffer.isBuffer(value)) value.fill(0)
}

function encryptedCredentialStorageAvailable() {
  if (!safeStorage.isEncryptionAvailable()) return false
  if (process.platform === 'linux' && typeof safeStorage.getSelectedStorageBackend === 'function' && safeStorage.getSelectedStorageBackend() === 'basic_text') return false
  return true
}

function normalizeUsername(value) {
  return String(value || '').replace(/[^A-Za-z0-9._]/g, '').slice(0, 20)
}

function sanitizeContactEndpointList(value) {
  return Array.isArray(value) ? value.filter(item => typeof item === 'string').map(item => item.trim()).filter(Boolean).slice(0, 8).map(item => item.slice(0, 512)) : []
}

function sanitizeRouteHealth(value = {}) {
  const result = {}
  const count = input => {
    const number = Number(input)
    return Number.isFinite(number) ? Math.max(0, Math.min(1000000, Math.floor(number))) : 0
  }
  for (const route of ['onion', 'nostr', 'dht', 'stun']) {
    const source = value?.[route] || {}
    result[route] = {
      successes: count(source.successes),
      failures: count(source.failures),
      lastSuccessAt: Number.isFinite(Date.parse(source.lastSuccessAt)) ? new Date(source.lastSuccessAt).toISOString() : '',
      lastFailureAt: Number.isFinite(Date.parse(source.lastFailureAt)) ? new Date(source.lastFailureAt).toISOString() : '',
      lastError: String(source.lastError || '').slice(0, 240)
    }
  }
  return result
}

function sanitizeContactRecord(value = {}) {
  const username = normalizeUsername(value.username)
  const nickname = String(value.nickname || '').trim().slice(0, 64)
  const onion = String(value?.endpoints?.onion || '').trim().toLowerCase().slice(0, 128)
  const magnet = validDhtMagnet(value?.endpoints?.magnetDht)
  return {
    id: typeof value.id === 'string' && /^[0-9a-f-]{36}$/i.test(value.id) ? value.id : randomUUID(),
    fingerprint: normalizeDeviceFingerprint(value.fingerprint),
    username,
    nickname,
    dateAdded: Number.isFinite(Date.parse(value.dateAdded)) ? new Date(value.dateAdded).toISOString() : new Date().toISOString(),
    lastSeen: Number.isFinite(Date.parse(value.lastSeen)) ? new Date(value.lastSeen).toISOString() : '',
    localUsernameSharedAt: Number.isFinite(Date.parse(value.localUsernameSharedAt)) ? new Date(value.localUsernameSharedAt).toISOString() : '',
    peerUsernameReceivedAt: Number.isFinite(Date.parse(value.peerUsernameReceivedAt)) ? new Date(value.peerUsernameReceivedAt).toISOString() : '',
    routeVersion: Number.isFinite(Number(value.routeVersion)) ? Math.max(0, Math.min(1000000000, Math.floor(Number(value.routeVersion)))) : 0,
    routeUpdatedAt: Number.isFinite(Date.parse(value.routeUpdatedAt)) ? new Date(value.routeUpdatedAt).toISOString() : '',
    routeHealth: sanitizeRouteHealth(value.routeHealth),
    groupConsentIds: [...new Set((Array.isArray(value.groupConsentIds) ? value.groupConsentIds : []).filter(item => /^[0-9a-f-]{36}$/i.test(String(item || ''))).map(String))].slice(0, 32),
    permanent: Boolean(value.permanent),
    mutualConsent: Boolean(value.mutualConsent),
    endpoints: {
      onion: /^[a-z2-7]{56}\.onion$/.test(onion) ? onion : '',
      nostrRelays: sanitizeContactEndpointList(value?.endpoints?.nostrRelays).filter(item => /^wss?:\/\//i.test(item)),
      nostrPubkey: /^[0-9a-f]{64}$/.test(String(value?.endpoints?.nostrPubkey || '').toLowerCase()) ? String(value.endpoints.nostrPubkey).toLowerCase() : '',
      rendezvousSecret: validRendezvousSecret(value?.endpoints?.rendezvousSecret),
      nostrTopic: /^[0-9a-f]{64}$/.test(String(value?.endpoints?.nostrTopic || '').toLowerCase()) ? String(value.endpoints.nostrTopic).toLowerCase() : '',
      magnetDht: magnet,
      googleStun: Boolean(value?.endpoints?.googleStun)
    },
    notes: String(value.notes || '').slice(0, 512),
    securityPolicy: sanitizeConversationPolicy(value.securityPolicy || {}),
    peerSecurityPolicy: sanitizeConversationPolicy(value.peerSecurityPolicy || {}),
    peerProtocolVersion: Number.isFinite(Number(value.peerProtocolVersion)) ? Math.max(0, Math.min(999999, Math.floor(Number(value.peerProtocolVersion)))) : 0,
    peerPolicyReceivedAt: Number.isFinite(Date.parse(value.peerPolicyReceivedAt)) ? new Date(value.peerPolicyReceivedAt).toISOString() : ''
  }
}

function aesSeal(key, plaintext, aad) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return { nonce: nonce.toString('base64'), ciphertext: ciphertext.toString('base64'), tag: tag.toString('base64') }
}

function aesOpen(key, record, aad) {
  const nonce = Buffer.from(String(record?.nonce || ''), 'base64')
  const ciphertext = Buffer.from(String(record?.ciphertext || ''), 'base64')
  const tag = Buffer.from(String(record?.tag || ''), 'base64')
  if (nonce.length !== 12 || tag.length !== 16 || ciphertext.length > 1024 * 1024) throw new Error('The encrypted contact record is invalid')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(Buffer.from(aad, 'utf8'))
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

async function loadContactMasterKeyLegacy() {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Contact migration requires an operating-system credential store')
  const encrypted = await fs.promises.readFile(contactMasterFile())
  const decoded = Buffer.from(safeStorage.decryptString(encrypted), 'base64')
  if (decoded.length !== 32) {
    decoded.fill(0)
    throw new Error('Invalid contact-vault master key')
  }
  return decoded
}

async function loadContactVaultEnvelope() {
  const parsed = JSON.parse(await fs.promises.readFile(contactVaultFile(), 'utf8'))
  if (parsed?.version !== 1 || !Array.isArray(parsed.items) || parsed.items.length > 2048) throw new Error('The legacy contact vault index is invalid')
  return parsed
}

async function loadContactsLegacy() {
  const vault = await loadContactVaultEnvelope()
  const contacts = []
  const ids = new Set()
  let legacyMaster = null
  try {
    for (const item of vault.items) {
      if (!/^[0-9a-f-]{36}$/i.test(String(item?.id || '')) || ids.has(item.id)) throw new Error('The legacy contact vault contains an invalid or duplicate identifier')
      ids.add(item.id)
      let itemKey = null
      let clear = null
      try {
        const keyRef = /^[0-9a-f-]{36}$/i.test(String(item.keyRef || '')) ? item.keyRef : item.id
        try {
          const protectedKey = await fs.promises.readFile(contactItemKeyFile(keyRef))
          itemKey = Buffer.from(safeStorage.decryptString(protectedKey), 'base64')
        } catch (error) {
          if (!item.wrappedKey) throw error
          legacyMaster ||= await loadContactMasterKeyLegacy()
          itemKey = aesOpen(legacyMaster, item.wrappedKey, `GooglePQShare/contact-key/${item.id}`)
        }
        if (itemKey.length !== 32) throw new Error('Invalid per-item contact key')
        clear = aesOpen(itemKey, item.sealed, `GooglePQShare/contact/${item.id}`)
        const parsed = JSON.parse(clear.toString('utf8'))
        if (String(parsed?.id || '') !== item.id) throw new Error('The legacy contact record identifier does not match its index entry')
        contacts.push(sanitizeContactRecord(parsed))
      } finally {
        wipeBuffer(itemKey)
        wipeBuffer(clear)
      }
    }
    if (contacts.length !== vault.items.length) throw new Error('The legacy contact collection did not migrate completely')
    return contacts
  } finally {
    wipeBuffer(legacyMaster)
  }
}

const groupVaultFile = () => userDataFile('group-vault.v1.json')
const groupKeyDirectory = () => userDataFile('group-vault-keys')
const groupItemKeyFile = id => path.join(groupKeyDirectory(), `${id}.key`)

function sanitizeGroupMember(value = {}) {
  return {
    username: normalizeUsername(value.username),
    fingerprint: normalizeDeviceFingerprint(value.fingerprint),
    approved: Boolean(value.approved),
    endpoints: sanitizeContactRecord({ endpoints: value.endpoints || {} }).endpoints,
    mailboxNostrPubkey: /^[0-9a-f]{64}$/.test(String(value.mailboxNostrPubkey || '').toLowerCase()) ? String(value.mailboxNostrPubkey).toLowerCase() : '',
    mailboxMagnetDht: validDhtMagnet(value.mailboxMagnetDht),
    addedAt: Number.isFinite(Date.parse(value.addedAt)) ? new Date(value.addedAt).toISOString() : new Date().toISOString(),
    securityPolicy: sanitizeConversationPolicy(value.securityPolicy || {})
  }
}

function sanitizeGroupGovernanceRecords(value, maximum = 64) {
  const result = []
  for (const item of Array.isArray(value) ? value.slice(-maximum) : []) {
    try {
      const serialized = JSON.stringify(item && typeof item === 'object' && !Array.isArray(item) ? item : {})
      if (Buffer.byteLength(serialized, 'utf8') > 192 * 1024) continue
      result.push(JSON.parse(serialized))
    } catch {}
  }
  return result
}

function sanitizeGroupRecord(value = {}) {
  const members = Array.isArray(value.members) ? value.members.slice(0, 32).map(sanitizeGroupMember) : []
  const mailboxSecret = validStoredGroupSecret(value.mailboxSecret)
  const explicitRoutingSecret = validStoredGroupSecret(value.mailboxRoutingSecret)
  const mailboxRoutingSecret = explicitRoutingSecret || (mailboxSecret && !secureVaultHandlePattern.test(mailboxSecret) ? mailboxSecret : '')
  const unique = []
  const seen = new Set()
  for (const member of members) {
    const key = member.fingerprint || member.username
    if (!key || seen.has(key)) continue
    seen.add(key)
    unique.push(member)
  }
  return {
    id: typeof value.id === 'string' && /^[0-9a-f-]{36}$/i.test(value.id) ? value.id : randomUUID(),
    name: String(value.name || '').trim().slice(0, 64) || 'Encrypted group',
    createdAt: Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString(),
    ownerFingerprint: normalizeDeviceFingerprint(value.ownerFingerprint),
    permanent: Boolean(value.permanent),
    mailboxSecret,
    mailboxRoutingSecret,
    mailboxTopic: /^[0-9a-f]{64}$/.test(String(value.mailboxTopic || '').toLowerCase()) ? String(value.mailboxTopic).toLowerCase() : '',
    mailboxKeyVersion: Number.isFinite(Number(value.mailboxKeyVersion)) ? Math.max(1, Math.min(1000000, Math.floor(Number(value.mailboxKeyVersion)))) : 1,
    rotationPendingFingerprints: [...new Set((Array.isArray(value.rotationPendingFingerprints) ? value.rotationPendingFingerprints : []).map(normalizeDeviceFingerprint).filter(Boolean))].slice(0, 32),
    removalPendingFingerprints: [...new Set((Array.isArray(value.removalPendingFingerprints) ? value.removalPendingFingerprints : []).map(normalizeDeviceFingerprint).filter(Boolean))].slice(0, 32),
    mailboxRotationId: typeof value.mailboxRotationId === 'string' && /^[0-9a-f-]{36}$/i.test(value.mailboxRotationId) ? value.mailboxRotationId.toLowerCase() : '',
    rotationLastPublishedAt: Number.isFinite(Date.parse(value.rotationLastPublishedAt)) ? new Date(value.rotationLastPublishedAt).toISOString() : '',
    lastKeyRotationAt: Number.isFinite(Date.parse(value.lastKeyRotationAt)) ? new Date(value.lastKeyRotationAt).toISOString() : '',
    mailboxRouteVersion: Number.isFinite(Number(value.mailboxRouteVersion)) ? Math.max(1, Math.min(1000000, Math.floor(Number(value.mailboxRouteVersion)))) : 1,
    mailboxRouteBundleId: typeof value.mailboxRouteBundleId === 'string' && /^[0-9a-f-]{36}$/i.test(value.mailboxRouteBundleId) ? value.mailboxRouteBundleId.toLowerCase() : '',
    routePendingFingerprints: [...new Set((Array.isArray(value.routePendingFingerprints) ? value.routePendingFingerprints : []).map(normalizeDeviceFingerprint).filter(Boolean))].slice(0, 32),
    routeLastPublishedAt: Number.isFinite(Date.parse(value.routeLastPublishedAt)) ? new Date(value.routeLastPublishedAt).toISOString() : '',
    governanceVersion: Number(value.governanceVersion) === 1 ? 1 : 1,
    governanceMode: value.governanceMode === 'quorum' ? 'quorum' : 'quorum',
    governancePolicy: value.governancePolicy === 'two-thirds' ? 'two-thirds' : 'two-thirds',
    governanceEpoch: Number.isFinite(Number(value.governanceEpoch)) ? Math.max(0, Math.min(1000000, Math.floor(Number(value.governanceEpoch)))) : 0,
    governanceStateHash: /^[0-9a-f]{64}$/.test(String(value.governanceStateHash || '').toLowerCase()) ? String(value.governanceStateHash).toLowerCase() : '',
    governanceProposals: sanitizeGroupGovernanceRecords(value.governanceProposals, 64),
    governanceVotes: sanitizeGroupGovernanceRecords(value.governanceVotes, 256),
    governanceCommits: sanitizeGroupGovernanceRecords(value.governanceCommits, 64),
    bootstrapEnabled: Boolean(value.bootstrapEnabled),
    bootstrapSecret: validRendezvousSecret(value.bootstrapSecret),
    bootstrapKemPublicKey: normalizeBootstrapKemPublicKey(value.bootstrapKemPublicKey),
    bootstrapKemPrivateKey: normalizeBootstrapKemPrivateKey(value.bootstrapKemPrivateKey),
    bootstrapReplyKemPublicKey: normalizeBootstrapKemPublicKey(value.bootstrapReplyKemPublicKey),
    bootstrapReplyKemPrivateKey: normalizeBootstrapKemPrivateKey(value.bootstrapReplyKemPrivateKey),
    bootstrapCapability: /^[A-Za-z0-9_-]{43}$/.test(String(value.bootstrapCapability || '')) ? String(value.bootstrapCapability) : '',
    bootstrapCapabilityId: /^[A-Za-z0-9_-]{22}$/.test(String(value.bootstrapCapabilityId || '')) ? String(value.bootstrapCapabilityId) : '',
    bootstrapAbusePolicy: sanitizeBootstrapAbusePolicy(value.bootstrapAbusePolicy || {}),
    bootstrapAbuseStats: sanitizeBootstrapAbuseStats(value.bootstrapAbuseStats || {}),
    bootstrapConsumedCapabilityId: /^[A-Za-z0-9_-]{22}$/.test(String(value.bootstrapConsumedCapabilityId || '')) ? String(value.bootstrapConsumedCapabilityId) : '',
    bootstrapConsumedRequestId: typeof value.bootstrapConsumedRequestId === 'string' && /^[0-9a-f-]{36}$/i.test(value.bootstrapConsumedRequestId) ? value.bootstrapConsumedRequestId.toLowerCase() : '',
    bootstrapPendingRequestIds: [...new Set((Array.isArray(value.bootstrapPendingRequestIds) ? value.bootstrapPendingRequestIds : []).map(item => String(item || '').toLowerCase()).filter(item => /^[0-9a-f-]{36}$/.test(item)))].slice(-128),
    bootstrapRelays: [...new Set((Array.isArray(value.bootstrapRelays) ? value.bootstrapRelays : []).map(item => String(item || '').trim()).filter(Boolean))].slice(0, 8),
    bootstrapInviteCreatedAt: Number.isFinite(Number(value.bootstrapInviteCreatedAt)) ? Math.max(0, Number(value.bootstrapInviteCreatedAt)) : 0,
    bootstrapInviteExpiresAt: Number.isFinite(Number(value.bootstrapInviteExpiresAt)) ? Math.max(0, Number(value.bootstrapInviteExpiresAt)) : 0,
    bootstrapProcessedRequestIds: [...new Set((Array.isArray(value.bootstrapProcessedRequestIds) ? value.bootstrapProcessedRequestIds : []).map(item => String(item || '').toLowerCase()).filter(item => /^[0-9a-f-]{36}$/.test(item)))].slice(-256),
    bootstrapPending: Boolean(value.bootstrapPending),
    bootstrapInviteCode: String(value.bootstrapInviteCode || '').startsWith('GPQG4:') ? String(value.bootstrapInviteCode).slice(0, 16384) : '',
    bootstrapPendingRequestId: typeof value.bootstrapPendingRequestId === 'string' && /^[0-9a-f-]{36}$/i.test(value.bootstrapPendingRequestId) ? value.bootstrapPendingRequestId.toLowerCase() : '',
    bootstrapRequestedAt: Number.isFinite(Number(value.bootstrapRequestedAt)) ? Math.max(0, Number(value.bootstrapRequestedAt)) : 0,
    multicastFanout: Number.isFinite(Number(value.multicastFanout)) ? Math.max(2, Math.min(6, Math.floor(Number(value.multicastFanout)))) : 3,
    mediaRelays: sanitizeMediaRelays(value.mediaRelays),
    securityPolicy: sanitizeConversationPolicy(value.securityPolicy || {}),
    multicastNostrPubkey: /^[0-9a-f]{64}$/.test(String(value.multicastNostrPubkey || '').toLowerCase()) ? String(value.multicastNostrPubkey).toLowerCase() : '',
    multicastMagnetDht: validDhtMagnet(value.multicastMagnetDht),
    members: unique
  }
}

function completeAutonomousGroupRecord(value = {}) {
  let group = sanitizeGroupRecord(value)
  try {
    group = sanitizeGroupRecord(ensureAutonomousGroupState({
      ...group,
      ownerFingerprint: '',
      rotationPendingFingerprints: [],
      removalPendingFingerprints: [],
      mailboxRotationId: '',
      rotationLastPublishedAt: '',
      routePendingFingerprints: [],
      mailboxRouteBundleId: '',
      routeLastPublishedAt: ''
    }))
  } catch {}
  return group
}

async function migrateGroupSecretReferences(value = {}, { reuseStoredRoutes = false } = {}) {
  let group = completeAutonomousGroupRecord(value)
  if (!group.mailboxSecret) return group
  const originalContent = group.mailboxSecret
  const originalRouting = group.mailboxRoutingSecret
  const contentHandle = await migrateOrCreateGroupHandle(originalContent, 'group-content', `group:${group.id}:content`)
  let routingHandle = ''
  if (originalRouting && originalRouting !== contentHandle) routingHandle = await migrateOrCreateGroupHandle(originalRouting, 'group-routing', `group:${group.id}:routing`)
  else if (originalRouting && !secureVaultHandlePattern.test(originalRouting)) routingHandle = await migrateOrCreateGroupHandle(originalRouting, 'group-routing', `group:${group.id}:routing`)
  else {
    const context = Buffer.from(`GooglePQShare/GroupRoutingMigration/v1\0${group.id}`, 'utf8')
    try { routingHandle = await nativeVaultCrypto.derive(contentHandle, 'group-routing', context, 32, { persistent: true, label: `group:${group.id}:routing` }) } finally { context.fill(0) }
  }
  if (!secureVaultHandlePattern.test(contentHandle) || !secureVaultHandlePattern.test(routingHandle)) throw new Error('The native vault did not migrate the group secret references')
  if (reuseStoredRoutes && contentHandle === originalContent && routingHandle === originalRouting &&
      /^[a-f0-9]{64}$/i.test(group.multicastNostrPubkey) && group.multicastMagnetDht.startsWith('magnet:?')) {
    return group
  }
  const shared = await nativeSharedGroupTransportIdentity(group.id, routingHandle)
  group = completeAutonomousGroupRecord({ ...group, mailboxSecret: contentHandle, mailboxRoutingSecret: routingHandle, multicastNostrPubkey: shared.nostrPubkey, multicastMagnetDht: shared.magnetDht })
  return group
}

async function loadGroupVaultEnvelope() {
  const parsed = JSON.parse(await fs.promises.readFile(groupVaultFile(), 'utf8'))
  if (parsed?.version !== 1 || !Array.isArray(parsed.items) || parsed.items.length > 256) throw new Error('The legacy group vault index is invalid')
  return parsed
}

async function loadGroupsLegacy() {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Group migration requires an operating-system credential store')
  const vault = await loadGroupVaultEnvelope()
  const groups = []
  const ids = new Set()
  for (const item of vault.items) {
    if (!/^[0-9a-f-]{36}$/i.test(String(item?.id || '')) || ids.has(item.id)) throw new Error('The legacy group vault contains an invalid or duplicate identifier')
    ids.add(item.id)
    let key = null
    let clear = null
    try {
      const keyRef = /^[0-9a-f-]{36}$/i.test(String(item.keyRef || '')) ? item.keyRef : item.id
      key = Buffer.from(safeStorage.decryptString(await fs.promises.readFile(groupItemKeyFile(keyRef))), 'base64')
      if (key.length !== 32) throw new Error('Invalid group item key')
      clear = aesOpen(key, item.sealed, `GooglePQShare/group/${item.id}`)
      const parsed = JSON.parse(clear.toString('utf8'))
      if (String(parsed?.id || '') !== item.id) throw new Error('The legacy group record identifier does not match its index entry')
      groups.push(completeAutonomousGroupRecord(parsed))
    } finally {
      wipeBuffer(key)
      wipeBuffer(clear)
    }
  }
  if (groups.length !== vault.items.length) throw new Error('The legacy group collection did not migrate completely')
  return groups
}

async function networkPolicy(feature = 'network') {
  if (transactionalStateRecovery) throw new Error(`Networking is paused because the encrypted state store is in read-only recovery mode: ${transactionalStateRecovery.recoveryReason}`)
  const preferences = await loadUiPreferences()
  const mode = networkMode(preferences)
  if (mode === 'paused') throw new Error('Networking is paused. Enable Tor or explicitly enable “Use with my own VPN/without TOR” in Settings.')
  if (mode === 'tor' && feature === 'udp') throw new Error('This feature requires UDP, which Tor cannot carry. Enable “Use with my own VPN/without TOR” to use it.')
  return normalizeNetworkPolicy({ mode: mode === 'tor' ? 'tor' : 'direct', host: preferences.torSocksHost, port: preferences.torSocksPort })
}

function assertCompromiseModeUnlocked() {
  if (compromiseModeLocked) throw new Error('Compromise mode is active. Local authentication is required before the encrypted vault can be reopened.')
}

function policyContextFromPayload(payload = {}) {
  const source = payload?.securityContext && typeof payload.securityContext === 'object' ? payload.securityContext : payload
  return {
    action: String(source.action || ''),
    transport: String(source.transport || ''),
    networkMode: activeNetworkMode,
    identityVerified: Boolean(source.identityVerified),
    captureProtectionEnabled: contentProtectionEnabled,
    protocolVersion: Number(source.protocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION),
    fileSize: Number(source.fileSize || payload?.size || 0)
  }
}

function enforceConversationPolicy(policyValue, payload = {}) {
  const result = evaluateConversationPolicy(policyValue, policyContextFromPayload(payload))
  if (!result.ok) throw new Error(result.violations.join('. '))
  return result.policy
}

async function authorizeLocalLinkCapability(profileValue = {}, securityContext = null) {
  const candidate = sanitizeLocalLinkCapabilityProfile(profileValue)
  const decision = validateLocalLinkCapabilityProfile(candidate, { networkMode: activeNetworkMode })
  if (!decision.ok) throw new Error(decision.errors.join('. '))
  const fingerprint = normalizeDeviceFingerprint(decision.profile.sourceFingerprint)
  if (!fingerprint) throw new Error('A permission-scoped Local Link must be bound to a verified source fingerprint')
  if (decision.profile.sourceKind === 'group') {
    const group = (await loadGroups()).find(item => item.id === decision.profile.sourceGroupId)
    if (!group) throw new Error('The selected Local Link source group does not exist')
    const approved = new Set((group.members || []).filter(member => member?.approved).map(member => normalizeDeviceFingerprint(member.fingerprint)).filter(Boolean))
    if (!approved.has(fingerprint)) throw new Error('The selected peer is not an approved member of the Local Link source group')
    if (securityContext?.groupId && securityContext.groupId !== group.id) throw new Error('The Local Link security context does not match the selected source group')
  } else {
    const contactId = String(securityContext?.contactId || '')
    const contact = contactId ? (await loadContacts()).find(item => item.id === contactId) : null
    if (!contact || normalizeDeviceFingerprint(contact.fingerprint) !== fingerprint) throw new Error('The Local Link capability must be bound to the currently saved contact')
  }
  return decision.profile
}

function requireBackendNetworkCommand(command, payload = {}) {
  assertCompromiseModeUnlocked()
  if (!networkBackendCommands.has(command)) return
  if (activeNetworkMode === 'paused') throw new Error('Networking is paused. Enable Tor or explicitly enable “Use with my own VPN/without TOR” in Settings.')
  if (activeNetworkMode === 'tor' && torBlockedBackendCommands.has(command)) throw new Error('Tor mode blocks Google STUN and direct WebRTC. Use an onion connection.')
  if (activeNetworkMode === 'tor' && command === 'shareLocalPort') {
    const target = String(payload?.profile?.targetAddress || '').trim().toLowerCase()
    if (!['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(target)) throw new Error('Tor mode permits Local Links only to loopback services so the client cannot create a clearnet LAN connection.')
  }
}

async function disconnectAllNativeSessions() {
  try { if (backend && backend.stdin.writable) await backendRequest('disconnect') } catch {}
  await mediaRelayPool.disconnect().catch(() => {})
  if (nativeSessionPool) await nativeSessionPool.closeAll()
  for (const route of gatewayRoutesByNativeSession.values()) onionGateway.unregister(route)
  gatewayRoutesByNativeSession.clear()
}

async function quiesceRendererNetworking() {
  if (!mainWindow || mainWindow.isDestroyed() || !rendererReady) return
  const token = randomUUID()
  const acknowledged = await new Promise(resolve => {
    const timer = setTimeout(() => {
      networkQuiescenceRequests.delete(token)
      resolve(false)
    }, 3000)
    networkQuiescenceRequests.set(token, () => {
      clearTimeout(timer)
      networkQuiescenceRequests.delete(token)
      resolve(true)
    })
    sendRendererEvent('networkModeChanging', { networkMode: 'paused', token })
  })
  if (!acknowledged && mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.reload()
    await new Promise(resolve => setTimeout(resolve, 250))
  }
}

function mailboxScopeDirect(senderFingerprint, receiverFingerprint) {
  const sender = normalizeDeviceFingerprint(senderFingerprint)
  const receiver = normalizeDeviceFingerprint(receiverFingerprint)
  if (!sender || !receiver) throw new Error('Both verified fingerprints are required for a direct mailbox')
  return `direct:${sender}:${receiver}`
}

function mailboxScopeGroup(groupId) {
  const id = String(groupId || '').toLowerCase()
  if (!/^[0-9a-f-]{36}$/.test(id)) throw new Error('The group mailbox identifier is invalid')
  return `group:${id}`
}

async function buildMailboxEvent(value = {}) {
  const kind = String(value.kind || 'message')
  if (kind !== 'file') return createMailboxEvent(value)
  const resolved = path.resolve(String(value.filePath || ''))
  const stat = await fs.promises.stat(resolved)
  if (!stat.isFile() || stat.size < 1 || !Number.isSafeInteger(stat.size)) throw new Error('The selected full-data object must be a non-empty regular file')
  const event = createMailboxEvent({
    ...value,
    kind: 'file',
    name: path.basename(resolved),
    mime: String(value.mime || 'application/octet-stream').slice(0, 128),
    size: stat.size,
    sha256: await sha256File(resolved),
    objectId: value.id || randomUUID(),
    dataTransports: { nostr: true }
  })
  return { ...event, sourcePath: resolved, dataTransports: {} }
}

async function publishMailboxFullData(value = {}) {
  const event = { ...value.event }
  const sourcePath = String(event.sourcePath || '')
  delete event.sourcePath
  if (event.kind !== 'file') return { event, nostr: null, dht: null, errors: [] }
  const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht'])
  const result = { event, nostr: null, dht: null, errors: [] }
  const metadata = { mailboxEventId: event.id, senderFingerprint: event.senderFingerprint, groupId: event.groupId || '', payloadType: 'file' }
  if (transports.has('nostr')) {
    try {
      result.nostr = await publishNostrObject({
        relays: value.relays,
        signerHandle: value.signerHandle,
        signer: value.signer,
        privateKey: value.privateKey,
        capability: value.capability,
        encryptionCapability: value.encryptionCapability,
        crypto: value.crypto,
        groupId: value.groupId,
        keyVersion: value.keyVersion,
        scope: value.scope,
        objectId: event.objectId || event.id,
        sourcePath,
        name: event.name,
        mime: event.mime,
        metadata,
        expiresSeconds: Math.max(60, Math.floor((event.expiresAt - Date.now()) / 1000)),
        networkPolicy: value.networkPolicy,
        onProgress: progress => sendRendererEvent('fullDataProgress', { ...progress, direction: 'outgoing', name: event.name })
      })
    } catch (error) {
      result.errors.push(`Nostr full data: ${error.message}`)
    }
  }
  if (transports.has('dht') && value.networkPolicy?.mode !== 'tor') {
    try {
      result.dht = await publishDhtObject({
        magnet: value.magnet,
        dhtSignerHandle: value.dhtSignerHandle,
        signMutableRecord: value.signMutableRecord,
        privateSeed: value.privateSeed,
        encryptionCapability: value.encryptionCapability,
        crypto: value.crypto,
        groupId: value.groupId,
        keyVersion: value.keyVersion,
        scope: value.scope,
        objectId: event.objectId || event.id,
        sourcePath,
        name: event.name,
        mime: event.mime,
        metadata,
        options: value.dhtOptions || {},
        onProgress: progress => sendRendererEvent('fullDataProgress', { ...progress, direction: 'outgoing', name: event.name })
      })
      registerFullDataSeedJob({
        objectId: event.objectId || event.id,
        magnet: value.magnet,
        dhtSignerHandle: value.dhtSignerHandle,
        privateSeed: value.privateSeed,
        encryptionCapability: value.encryptionCapability,
        groupId: value.groupId,
        keyVersion: value.keyVersion,
        scope: value.scope,
        sourcePath,
        name: event.name,
        mime: event.mime,
        metadata,
        sha256: event.sha256,
        expiresAt: event.expiresAt,
        dhtOptions: value.dhtOptions || {}
      })
    } catch (error) {
      result.errors.push(`DHT full data: ${error.message}`)
    }
  } else if (transports.has('dht')) {
    result.errors.push('DHT full data: disabled because Tor cannot carry Mainline DHT UDP')
  }
  if (!result.nostr && !result.dht) throw new Error(result.errors.join('; ') || 'No full-data transport accepted the file')
  result.event = createMailboxEvent({
    ...event,
    objectId: event.objectId || event.id,
    dataTransports: { nostr: result.nostr ? { version: 1 } : false, dht: result.dht ? { version: 1 } : false }
  })
  return result
}

async function materializeMailboxEvents(events = [], context = {}) {
  const directory = path.join(app.getPath('temp'), 'Ocra', 'mailbox-files')
  await fs.promises.mkdir(directory, { recursive: true, mode: 0o700 })
  const result = []
  for (const value of Array.isArray(events) ? events.slice(0, 512) : []) {
    const event = { ...value }
    if (event.kind === 'file' && typeof event.data === 'string') {
      const bytes = Buffer.from(event.data, 'base64url')
      try {
        if (!bytes.length || bytes.length > mailboxLegacyMaximumFileBytes || createHash('sha256').update(bytes).digest('hex') !== event.sha256) continue
        const safeName = String(event.name || 'mailbox-file').replace(/[\\/:*?"<>|\0-\x1f]/g, '_').slice(0, 180) || 'mailbox-file'
        const target = path.join(directory, `${event.id}-${safeName}`)
        try {
          await fs.promises.writeFile(target, bytes, { mode: 0o600, flag: 'wx' })
        } catch (error) {
          if (error?.code !== 'EEXIST') throw error
          const existing = await fs.promises.readFile(target)
          const matches = existing.length === bytes.length && createHash('sha256').update(existing).digest('hex') === event.sha256
          existing.fill(0)
          if (!matches) {
            await bestEffortEraseFile(target, { passes: 10, maximumOverwriteBytes: mailboxLegacyMaximumFileBytes })
            await fs.promises.writeFile(target, bytes, { mode: 0o600, flag: 'wx' })
          }
        }
        event.path = target
        delete event.data
      } finally {
        bytes.fill(0)
      }
    } else if (event.kind === 'file' && event.objectId && event.dataTransports) {
      const route = typeof context.resolveRoute === 'function' ? context.resolveRoute(event) : context
      const errors = []
      if (event.dataTransports.nostr && route?.relays?.length && route?.authors?.length && route?.capability) {
        try {
          const downloaded = await fetchNostrObject({
            relays: route.relays,
            authors: route.authors,
            capability: route.capability,
            encryptionCapability: route.encryptionCapability,
            crypto: route.crypto,
            groupId: route.groupId,
            keyVersion: route.keyVersion,
            scope: context.scope,
            objectId: event.objectId,
            outputDirectory: directory,
            networkPolicy: context.networkPolicy,
            onProgress: progress => sendRendererEvent('fullDataProgress', { ...progress, direction: 'incoming', name: event.name })
          })
          event.path = downloaded.path
        } catch (error) {
          errors.push(`Nostr: ${error.message}`)
        }
      }
      if (!event.path && event.dataTransports.dht && route?.magnet && context.networkPolicy?.mode !== 'tor') {
        try {
          const downloaded = await fetchDhtObject({
            magnet: route.magnet,
            encryptionCapability: route.encryptionCapability,
            crypto: route.crypto,
            groupId: route.groupId,
            keyVersion: route.keyVersion,
            scope: context.scope,
            objectId: event.objectId,
            outputDirectory: directory,
            options: route.dhtOptions || {},
            onProgress: progress => sendRendererEvent('fullDataProgress', { ...progress, direction: 'incoming', name: event.name })
          })
          event.path = downloaded.path
        } catch (error) {
          errors.push(`DHT: ${error.message}`)
        }
      }
      if (event.path && route?.reseedDht && route?.magnet && (secureVaultHandlePattern.test(String(route.dhtSignerHandle || '')) || (Buffer.isBuffer(route.privateSeed) && route.privateSeed.length === 32)) && context.networkPolicy?.mode !== 'tor') {
        registerFullDataSeedJob({
          objectId: event.objectId,
          magnet: route.magnet,
          dhtSignerHandle: route.dhtSignerHandle,
          privateSeed: route.privateSeed,
          encryptionCapability: route.encryptionCapability,
          groupId: route.groupId,
          keyVersion: route.keyVersion,
          scope: context.scope,
          sourcePath: event.path,
          name: event.name,
          mime: event.mime,
          metadata: { senderFingerprint: event.senderFingerprint, groupId: event.groupId, multicast: true },
          sha256: event.sha256,
          expiresAt: event.expiresAt,
          dhtOptions: route.dhtOptions || {}
        })
      }
      if (!event.path && errors.length) event.downloadError = errors.join('; ').slice(0, 500)
    }
    result.push(event)
  }
  return result
}

async function sharedGroupTransport(groupId, groupRoutingSecret) {
  const shared = await nativeSharedGroupTransportIdentity(groupId, groupRoutingSecret)
  if (!secureVaultHandlePattern.test(String(shared.signerHandle || '')) || !secureVaultHandlePattern.test(String(shared.dhtSignerHandle || ''))) throw new Error('The shared group transport did not return opaque native signer handles')
  return { signerHandle: shared.signerHandle, nostrPubkey: shared.nostrPubkey, capability: shared.capability, magnetDht: shared.magnetDht, dhtSignerHandle: shared.dhtSignerHandle }
}

function groupFrameProofCore(value = {}) {
  const payload = Buffer.from(String(value.payloadBase64 || ''), 'base64url')
  const payloadHash = createHash('sha256').update(payload).digest('hex')
  payload.fill(0)
  return {
    version: 1,
    groupId: String(value.groupId || '').toLowerCase(),
    channelId: String(value.channelId || ''),
    sequence: Number(value.sequence),
    senderFingerprint: normalizeDeviceFingerprint(value.senderFingerprint),
    payloadHash,
    final: Boolean(value.final)
  }
}

async function signGroupFrameProofWithHandle(core, signerHandle, expectedPubkey) {
  if (!secureVaultHandlePattern.test(String(signerHandle || ''))) throw new Error('The group frame signer is not an opaque native handle')
  const digest = Buffer.from(canonicalHash(core), 'hex')
  try {
    const signed = await nativeVaultCrypto.nostrSign(signerHandle, digest)
    const signerPubkey = String(signed?.publicKey || '').toLowerCase()
    const signature = String(signed?.signature || '').toLowerCase()
    if (signerPubkey !== String(expectedPubkey || '').toLowerCase() || !/^[0-9a-f]{128}$/.test(signature)) throw new Error('The native group frame signature is invalid')
    return { ...core, signerPubkey, signature }
  } finally {
    digest.fill(0)
  }
}

function verifyGroupFrameProof(frame, groupId, senderFingerprint, memberPubkey) {
  try {
    const proof = frame?.metadata?.gpqMulticast
    if (!proof || proof.version !== 1 || proof.groupId !== String(groupId || '').toLowerCase() || proof.channelId !== frame.channelId || Number(proof.sequence) !== Number(frame.sequence) || proof.senderFingerprint !== senderFingerprint || proof.signerPubkey !== memberPubkey) return false
    const payload = Buffer.from(String(frame.payloadBase64 || ''), 'base64url')
    const payloadHash = createHash('sha256').update(payload).digest('hex')
    payload.fill(0)
    if (payloadHash !== proof.payloadHash || Boolean(proof.final) !== Boolean(frame.final)) return false
    const core = { version: 1, groupId: proof.groupId, channelId: proof.channelId, sequence: Number(proof.sequence), senderFingerprint: proof.senderFingerprint, payloadHash: proof.payloadHash, final: Boolean(proof.final) }
    const digest = Buffer.from(canonicalHash(core), 'hex')
    try { return schnorrVerify(proof.signature, digest, memberPubkey) } finally { digest.fill(0) }
  } catch { return false }
}

async function localGroupGovernanceIdentity(groupValue, localFingerprintValue) {
  let group = completeAutonomousGroupRecord(groupValue || {})
  const localFingerprint = normalizeDeviceFingerprint(localFingerprintValue)
  if (!group.id || !group.mailboxSecret || !group.mailboxRoutingSecret || !localFingerprint) throw new Error('The local autonomous group identity is incomplete')
  const contentHandle = await migrateOrCreateGroupHandle(group.mailboxSecret, 'group-content', `group:${group.id}:content`)
  const routingHandle = await migrateOrCreateGroupHandle(group.mailboxRoutingSecret, 'group-routing', `group:${group.id}:routing`)
  group = completeAutonomousGroupRecord({ ...group, mailboxSecret: contentHandle, mailboxRoutingSecret: routingHandle })
  const identity = await loadOrCreateNostrRendezvousIdentity()
  const local = await nativeGroupMailboxIdentity(identity, group.id, routingHandle, localFingerprint)
  if (!secureVaultHandlePattern.test(String(local.signerHandle || ''))) throw new Error('The native governance signer handle is unavailable')
  return { group, localFingerprint, local }
}

function governanceSigner(local) {
  return { publicKey: nativeVaultCrypto.nostrPublicKey, signDigest: nativeVaultCrypto.nostrSign, handle: local.signerHandle }
}

async function nativeGovernanceRotation(group, proposalId, keyVersion, members) {
  const memberSet = members.map(member => ({ fingerprint: member.fingerprint, publicKey: member.publicKey, aad: Buffer.from(member.aad, 'utf8').toString('base64url') }))
  let result = null
  try {
    result = await nativeVaultCrypto.rotateGroupKey(group.mailboxSecret, group.mailboxRoutingSecret, memberSet, keyVersion, { persistent: true, label: `group:${group.id}:rotation:${proposalId}` })
    if (!secureVaultHandlePattern.test(String(result?.newHandle || ''))) throw new Error('The native vault did not stage the rotated group key')
    return { keyDigest: result.keyDigest, memberSetHash: result.memberSetHash, keyPackages: result.keyPackages }
  } finally {
    if (secureVaultHandlePattern.test(String(result?.newHandle || ''))) await nativeVaultCrypto.destroy(result.newHandle).catch(() => {})
  }
}

function clampNumber(value, minimum, maximum, fallback) {
  const number = Number(value)
  return Number.isFinite(number) ? Math.max(minimum, Math.min(maximum, number)) : fallback
}

function atomicJsonWrite(target, value) {
  const temporary = `${target}.${randomUUID()}.tmp`
  return fs.promises.mkdir(path.dirname(target), { recursive: true })
    .then(() => fs.promises.writeFile(temporary, JSON.stringify(value, null, 2), { mode: 0o600 }))
    .then(() => fs.promises.rename(temporary, target))
    .catch(async error => {
      try { await fs.promises.rm(temporary, { force: true }) } catch {}
      throw error
    })
}

function sanitizeDiagnosticText(value) {
  return String(value ?? '')
    .replace(/[A-Za-z]:\\[^\r\n\t"']+/g, '[local-path]')
    .replace(/\/(?:home|Users|var|tmp)\/[^\r\n\t"']+/g, '[local-path]')
    .replace(/\b[a-z2-7]{56}\.onion\b/gi, '[onion-address]')
    .replace(/\b(?:Incoming file offer:|Offered |Declined incoming file:)[^\r\n]*(?=\([^)]*bytes\)| with GPQSeed|$)/gi, '[file-transfer-name-redacted] ')
    .replace(/[A-Za-z0-9+/_=-]{80,}/g, '[large-token]')
    .slice(0, 1000)
}

function normalizeDiagnosticValue(value, depth = 0) {
  if (value === null || value === undefined) return null
  if (typeof value === 'string') return sanitizeDiagnosticText(value)
  if (typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : null
  if (typeof value === 'bigint') return value.toString()
  if (depth >= 6) return '[truncated]'
  if (Array.isArray(value)) return value.slice(0, 256).map(item => normalizeDiagnosticValue(item, depth + 1))
  if (ArrayBuffer.isView(value)) return `[binary ${value.byteLength} bytes]`
  if (value instanceof ArrayBuffer) return `[binary ${value.byteLength} bytes]`
  if (typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).slice(0, 64).map(([key, item]) => [
      String(key).slice(0, 80),
      normalizeDiagnosticValue(item, depth + 1)
    ]))
  }
  return sanitizeDiagnosticText(String(value))
}

async function appendDiagnostic(kind, details = {}) {
  if (kind === 'filesystem_capability' && details?.operation === 'issue' && details?.outcome === 'allowed') return
  if (kind === 'operation_authorization' && details?.outcome === 'allowed' && ['system:rendererReady', 'history:replace', 'transfer-queue:save', 'diagnostics:summary'].includes(details?.channel)) return
  const entry = {
    timestamp: new Date().toISOString(),
    kind: String(kind || 'event').slice(0, 80),
    details: normalizeDiagnosticValue(details)
  }
  diagnosticBuffer.push(entry)
  if (diagnosticBuffer.length > 1000) diagnosticBuffer.splice(0, diagnosticBuffer.length - 1000)
  if (entry.kind.startsWith('file_transfer_')) {
    transferDiagnosticBuffer.push(entry)
    if (transferDiagnosticBuffer.length > 512) transferDiagnosticBuffer.splice(0, transferDiagnosticBuffer.length - 512)
  }
  try {
    const directory = userDataFile('diagnostics')
    await fs.promises.mkdir(directory, { recursive: true })
    const file = path.join(directory, `${new Date().toISOString().slice(0, 10)}.jsonl`)
    const stat = await fs.promises.stat(file).catch(() => null)
    if (stat?.size > 5 * 1024 * 1024) {
      await fs.promises.rename(file, `${file}.${Date.now()}.old`).catch(() => {})
    }
    await fs.promises.appendFile(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 })
  } catch {}
}

const transferObserver = createTransferEventObserver((kind, details) => { void appendDiagnostic(kind, details) })

async function exportDiagnostics() {
  const result = await dialog.showSaveDialog(mainWindow, {
    title: 'Export Ocra diagnostics',
    defaultPath: path.join(app.getPath('documents'), `Ocra-diagnostics-${new Date().toISOString().replace(/[:.]/g, '-')}.gpqdiag.json`),
    filters: [{ name: 'Ocra diagnostics', extensions: ['json'] }]
  })
  if (result.canceled || !result.filePath) return null
  const bundle = {
    format: 'Ocra diagnostics v1',
    createdAt: new Date().toISOString(),
    appVersion: app.getVersion(),
    platform: process.platform,
    architecture: process.arch,
    osRelease: os.release(),
    backendReady,
    note: 'This export excludes chat text, file contents, cryptographic keys, connection codes, peer addresses, relay endpoints, onion addresses, and full local paths.',
    networkPrivacy: networkPrivacyMonitor?.diagnosticState() || null,
    transactionalState: transactionalStateStore ? await transactionalStateStore.status() : null,
    transferTraces: summarizeTransferTrace(transferDiagnosticBuffer),
    events: diagnosticBuffer.filter(entry => entry.kind !== 'filesystem_capability' || entry.details?.outcome !== 'allowed').slice(-1000)
  }
  const safeBundle = normalizeDiagnosticValue(bundle)
  safeBundle.events = bundle.events.map(entry => normalizeDiagnosticValue(entry))
  await atomicJsonWrite(result.filePath, safeBundle)
  return result.filePath
}

function normalizeExtension(fileName) {
  return path.extname(String(fileName || '')).toLowerCase().replace(/^\./, '').slice(0, 20)
}

function detectFileType(header, extension) {
  const ascii = header.toString('ascii', 0, Math.min(header.length, 16))
  const hex = header.subarray(0, Math.min(header.length, 16)).toString('hex')
  const match = (offset, bytes) => header.length >= offset + bytes.length && header.subarray(offset, offset + bytes.length).equals(Buffer.from(bytes))
  let result = { mime: 'application/octet-stream', detectedType: 'Binary data', extensions: [], risk: 'unknown', activeContent: false }
  if (match(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) result = { mime: 'image/png', detectedType: 'PNG image', extensions: ['png'], risk: 'low', activeContent: false }
  else if (match(0, [0xff, 0xd8, 0xff])) result = { mime: 'image/jpeg', detectedType: 'JPEG image', extensions: ['jpg', 'jpeg'], risk: 'low', activeContent: false }
  else if (ascii.startsWith('RIFF') && header.toString('ascii', 8, 12) === 'WEBP') result = { mime: 'image/webp', detectedType: 'WebP image', extensions: ['webp'], risk: 'low', activeContent: false }
  else if (ascii.startsWith('%PDF-')) result = { mime: 'application/pdf', detectedType: 'PDF document', extensions: ['pdf'], risk: 'medium', activeContent: true }
  else if (match(0, [0x50, 0x4b, 0x03, 0x04]) || match(0, [0x50, 0x4b, 0x05, 0x06]) || match(0, [0x50, 0x4b, 0x07, 0x08])) result = { mime: 'application/zip', detectedType: 'ZIP-compatible archive', extensions: ['zip', 'jar', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp', 'apk'], risk: 'medium', activeContent: extension === 'jar' || extension === 'apk' }
  else if (match(0, [0x1f, 0x8b])) result = { mime: 'application/gzip', detectedType: 'Gzip archive', extensions: ['gz', 'tgz'], risk: 'low', activeContent: false }
  else if (match(0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) result = { mime: 'application/x-7z-compressed', detectedType: '7-Zip archive', extensions: ['7z'], risk: 'medium', activeContent: false }
  else if (ascii.startsWith('Rar!')) result = { mime: 'application/vnd.rar', detectedType: 'RAR archive', extensions: ['rar'], risk: 'medium', activeContent: false }
  else if (ascii.startsWith('OggS')) result = { mime: extension === 'opus' ? 'audio/ogg' : 'application/ogg', detectedType: 'Ogg media', extensions: ['ogg', 'oga', 'ogv', 'opus'], risk: 'low', activeContent: false }
  else if (match(0, [0x1a, 0x45, 0xdf, 0xa3])) result = { mime: extension === 'webm' ? 'video/webm' : 'application/x-matroska', detectedType: 'WebM/Matroska media', extensions: ['webm', 'mkv'], risk: 'low', activeContent: false }
  else if (header.length >= 12 && header.toString('ascii', 4, 8) === 'ftyp') result = { mime: 'video/mp4', detectedType: 'ISO Base Media', extensions: ['mp4', 'm4a', 'm4v', 'mov', 'heic', 'heif'], risk: 'low', activeContent: false }
  else if (ascii.startsWith('MZ')) result = { mime: 'application/vnd.microsoft.portable-executable', detectedType: 'Windows executable', extensions: ['exe', 'dll', 'scr', 'com', 'cpl', 'sys'], risk: 'high', activeContent: true }
  else if (match(0, [0x7f, 0x45, 0x4c, 0x46])) result = { mime: 'application/x-elf', detectedType: 'ELF executable', extensions: ['elf', 'so', 'bin'], risk: 'high', activeContent: true }
  else if (['2321', '232f', '4065'].includes(hex.slice(0, 4))) result = { mime: 'text/plain', detectedType: 'Script or text', extensions: ['sh', 'py', 'pl', 'rb', 'js', 'mjs', 'cjs', 'ps1', 'cmd', 'bat'], risk: 'high', activeContent: true }
  const activeExtensions = new Set(['exe', 'dll', 'scr', 'com', 'cpl', 'sys', 'msi', 'msp', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'mjs', 'cjs', 'wsf', 'wsh', 'hta', 'reg', 'lnk', 'url', 'jar', 'apk', 'appimage', 'deb', 'rpm', 'dmg', 'pkg'])
  if (activeExtensions.has(extension)) result = { ...result, risk: 'high', activeContent: true }
  return result
}

async function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = fs.createReadStream(filePath, { highWaterMark: 4 * 1024 * 1024 })
    stream.on('data', chunk => hash.update(chunk))
    stream.on('error', reject)
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

async function inspectFile(filePath) {
  const resolved = path.resolve(String(filePath || ''))
  const stat = await fs.promises.stat(resolved)
  if (!stat.isFile()) throw new Error('The selected path is not a regular file')
  const handle = await fs.promises.open(resolved, 'r')
  const header = Buffer.alloc(Math.min(8192, Math.max(1, stat.size)))
  try { await handle.read(header, 0, header.length, 0) } finally { await handle.close() }
  const extension = normalizeExtension(resolved)
  const detected = detectFileType(header, extension)
  const extensionMismatch = detected.extensions.length > 0 && extension.length > 0 && !detected.extensions.includes(extension)
  const sha256 = await sha256File(resolved)
  return {
    path: resolved,
    fileName: path.basename(resolved).slice(0, 220),
    size: String(stat.size),
    modifiedAt: String(Math.trunc(stat.mtimeMs)),
    sha256,
    extension,
    mime: detected.mime,
    detectedType: detected.detectedType,
    extensionMismatch,
    risk: detected.risk,
    activeContent: detected.activeContent,
    warning: extensionMismatch ? `The .${extension || '(none)'} extension does not match the detected ${detected.detectedType} format.` : detected.activeContent ? 'This file type can contain executable or active content. It will never be opened automatically.' : ''
  }
}

function sanitizeQueueEntry(value) {
  const id = typeof value?.id === 'string' && /^[0-9a-f-]{36}$/i.test(value.id) ? value.id : randomUUID()
  const statusAllowed = new Set(['queued', 'hashing', 'offering', 'offered', 'waiting', 'active', 'transferring', 'paused', 'complete', 'failed', 'declined', 'peer-mismatch'])
  return {
    id,
    path: typeof value?.path === 'string' && value.path.trim() ? path.resolve(value.path).slice(0, 32768) : '',
    fileName: typeof value?.fileName === 'string' ? path.basename(value.fileName).slice(0, 220) : 'file',
    size: /^\d+$/.test(String(value?.size || '')) ? String(value.size) : '0',
    modifiedAt: /^\d+$/.test(String(value?.modifiedAt || '')) ? String(value.modifiedAt) : '0',
    sha256: /^[0-9a-f]{64}$/i.test(String(value?.sha256 || '')) ? String(value.sha256).toLowerCase() : '',
    mime: typeof value?.mime === 'string' ? value.mime.slice(0, 120) : 'application/octet-stream',
    detectedType: typeof value?.detectedType === 'string' ? value.detectedType.slice(0, 120) : 'Binary data',
    extension: typeof value?.extension === 'string' ? value.extension.slice(0, 20) : '',
    extensionMismatch: Boolean(value?.extensionMismatch),
    risk: ['low', 'medium', 'high', 'unknown'].includes(value?.risk) ? value.risk : 'unknown',
    activeContent: Boolean(value?.activeContent),
    kind: ['file', 'voice'].includes(value?.kind) ? value.kind : 'file',
    status: statusAllowed.has(value?.status) ? value.status : 'queued',
    completed: /^\d+$/.test(String(value?.completed || '')) ? String(value.completed) : '0',
    peerFingerprint: typeof value?.peerFingerprint === 'string' ? value.peerFingerprint.slice(0, 128) : '',
    createdAt: typeof value?.createdAt === 'string' ? value.createdAt.slice(0, 64) : new Date().toISOString(),
    error: typeof value?.error === 'string' ? sanitizeDiagnosticText(value.error).slice(0, 300) : '',
    groupId: typeof value?.groupId === 'string' && /^[0-9a-f-]{36}$/i.test(value.groupId) ? value.groupId.toLowerCase() : '',
    groupName: typeof value?.groupName === 'string' ? value.groupName.slice(0, 64) : '',
    fanoutId: typeof value?.fanoutId === 'string' && /^[0-9a-f-]{36}$/i.test(value.fanoutId) ? value.fanoutId.toLowerCase() : '',
    fanoutRecipientCount: Number.isSafeInteger(Number(value?.fanoutRecipientCount)) ? Math.max(0, Math.min(32, Number(value.fanoutRecipientCount))) : 0,
    sending: value?.sending !== false
  }
}

const transferQueueVaultFile = () => userDataFile('transfer-queue.v2.json')
const transferQueueKeyDirectory = () => userDataFile('transfer-queue-keys')
const transferQueueKeyFile = keyRef => path.join(transferQueueKeyDirectory(), `${keyRef}.key`)

async function loadTransferQueueLegacy() {
  const encryptedExists = await pathExists(transferQueueVaultFile()) || await pathExists(transferQueueKeyDirectory())
  if (encryptedExists) {
    if (!encryptedCredentialStorageAvailable()) throw new Error('Transfer migration requires an operating-system credential store')
    const parsed = JSON.parse(await fs.promises.readFile(transferQueueVaultFile(), 'utf8'))
    if (parsed?.version !== 2 || !Array.isArray(parsed.items) || parsed.items.length > 256) throw new Error('Invalid encrypted transfer queue')
    const queue = []
    const ids = new Set()
    for (const item of parsed.items) {
      if (!/^[0-9a-f-]{36}$/i.test(String(item?.id || '')) || !/^[0-9a-f-]{36}$/i.test(String(item?.keyRef || '')) || ids.has(item.id)) throw new Error('The legacy transfer queue contains an invalid or duplicate entry')
      ids.add(item.id)
      let key = null
      let clear = null
      try {
        key = Buffer.from(safeStorage.decryptString(await fs.promises.readFile(transferQueueKeyFile(item.keyRef))), 'base64')
        if (key.length !== 32) throw new Error('Invalid transfer queue key')
        clear = aesOpen(key, item.sealed, `GooglePQShare/transfer-queue/${item.id}`)
        const parsedEntry = JSON.parse(clear.toString('utf8'))
        if (String(parsedEntry?.id || '') !== item.id) throw new Error('The legacy transfer record identifier does not match its index entry')
        const entry = sanitizeQueueEntry(parsedEntry)
        if (!entry.path || !entry.sha256) throw new Error('The legacy transfer record is incomplete')
        queue.push(entry)
      } finally {
        key?.fill(0)
        clear?.fill(0)
      }
    }
    if (queue.length !== parsed.items.length) throw new Error('The legacy transfer collection did not migrate completely')
    return queue
  }
  if (!await pathExists(userDataFile('transfer-queue.json'))) return []
  const legacy = JSON.parse(await fs.promises.readFile(userDataFile('transfer-queue.json'), 'utf8'))
  if (!Array.isArray(legacy) || legacy.length > 256) throw new Error('The plaintext legacy transfer queue is invalid')
  const queue = legacy.map(sanitizeQueueEntry)
  if (queue.some(item => !item.path || !item.sha256)) throw new Error('The plaintext legacy transfer queue contains an incomplete entry')
  return queue
}

async function saveIdentityTransparencyStore(value) {
  const normalized = sanitizeTransparencyStore(value)
  await ensureTransactionalStateMigrated()
  await getTransactionalStateStore().replaceCollection('transparencyHistory', [normalized], 'identity-transparency-update')
  return normalized
}

function runProcess(executable, args, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      try { child.kill() } catch {}
      reject(new Error('The system command timed out'))
    }, timeoutMs)
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => { stdout = `${stdout}${chunk}`.slice(-65536) })
    child.stderr.on('data', chunk => { stderr = `${stderr}${chunk}`.slice(-65536) })
    child.on('error', error => { clearTimeout(timer); reject(error) })
    child.on('exit', code => {
      clearTimeout(timer)
      if (code === 0) resolve({ stdout: stdout.trim(), stderr: stderr.trim() })
      else reject(new Error(stderr.trim() || stdout.trim() || `The command exited with code ${code}`))
    })
  })
}

async function defenderStatus(force = false) {
  if (process.platform !== 'win32') return { available: false, reason: 'Windows Defender scanning is available only on Windows.' }
  if (!force && defenderCache && Date.now() - defenderCache.checkedAt < 60000) return defenderCache
  try {
    const command = "$s=Get-MpComputerStatus -ErrorAction Stop; if($s.AntivirusEnabled -and $s.AMServiceEnabled){Write-Output 'AVAILABLE'} else {Write-Output 'DISABLED'}"
    const result = await runProcess('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], 15000)
    defenderCache = { available: result.stdout.includes('AVAILABLE'), reason: result.stdout.includes('AVAILABLE') ? '' : 'Windows Defender is installed but disabled.', checkedAt: Date.now() }
  } catch (error) {
    defenderCache = { available: false, reason: sanitizeDiagnosticText(error.message), checkedAt: Date.now() }
  }
  return defenderCache
}

async function defenderScan(filePath) {
  const status = await defenderStatus(true)
  if (!status.available) throw new Error(status.reason || 'Windows Defender is unavailable')
  const resolved = path.resolve(String(filePath || ''))
  const stat = await fs.promises.stat(resolved)
  if (!stat.isFile()) throw new Error('Only completed files can be scanned')
  const escaped = resolved.replace(/'/g, "''")
  const command = `$p='${escaped}'; Start-MpScan -ScanType CustomScan -ScanPath $p -ErrorAction Stop; $pattern=[regex]::Escape($p); $matches=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { (($_.Resources | Out-String) -match $pattern) }); if($matches.Count -gt 0){Write-Output 'THREAT'}else{Write-Output 'CLEAN'}`
  await appendDiagnostic('defender_scan_started', { size: String(stat.size) })
  const result = await runProcess('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command], 10 * 60 * 1000)
  const threat = result.stdout.includes('THREAT')
  const clean = !threat && result.stdout.includes('CLEAN')
  if (!threat && !clean) throw new Error('Windows Defender completed without a readable verdict')
  await appendDiagnostic('defender_scan_finished', { size: String(stat.size), verdict: clean ? 'clean' : 'threat' })
  return { scanned: true, clean, threat }
}

function backendExecutableName() {
  return process.platform === 'win32' ? 'OcraBackend.exe' : 'OcraBackend'
}

function backendCandidates() {
  const executable = backendExecutableName()
  const appRoot = app.getAppPath()
  return [
    process.env.GPQ_BACKEND_PATH,
    app.isPackaged ? path.join(process.resourcesPath, 'backend', executable) : null,
    path.join(appRoot, 'backend-runtime', executable),
    path.join(appRoot, 'build', 'backend-windows', 'Release', executable),
    path.join(appRoot, 'build', 'backend-linux', executable),
    path.resolve(currentDir, '..', 'backend-runtime', executable),
    path.resolve(currentDir, '..', 'build', 'backend-windows', 'Release', executable),
    path.resolve(currentDir, '..', 'build', 'backend-linux', executable)
  ].filter(Boolean)
}

function resolveBackendPath() {
  const found = backendCandidates().find(candidate => fs.existsSync(candidate))
  if (!found) throw new Error(`OcraBackend was not found. Checked:\n${backendCandidates().join('\n')}`)
  return found
}

function queueRendererEvent(message) {
  queuedEvents.push(message)
  if (queuedEvents.length > maxQueuedRendererEvents) {
    queuedEvents.splice(0, queuedEvents.length - maxQueuedRendererEvents)
    void appendDiagnostic('renderer_event_queue_trimmed')
  }
}
function sendRendererEvent(event, payload = {}) {
  const name = String(event || '').slice(0, 120), sessionKey = String(payload?.nativeSessionId || 'primary')
  if (name === 'secureEstablished') verifiedNativeSessions.set(sessionKey, Boolean(payload?.peerVerified))
  else if (name === 'peerSafetyVerification') verifiedNativeSessions.set(sessionKey, Boolean(payload?.verified ?? payload?.peerVerified))
  else if (name === 'nativeSessionClosed') verifiedNativeSessions.delete(sessionKey)
  else if (name === 'disconnected' && sessionKey === 'primary') verifiedNativeSessions.delete('primary')
  if (name === 'secureEstablished') locallyVerifiedSessions.set(sessionKey, Boolean(payload?.localVerified))
  if (name === 'safetyVerification') locallyVerifiedSessions.set(sessionKey, Boolean(payload?.localVerified ?? payload?.verified))
  if (['safetyVerification', 'peerSafetyVerification'].includes(name)) {
    if (typeof payload?.localVerified === 'boolean') locallyVerifiedSessions.set(sessionKey, payload.localVerified)
    if (typeof payload?.peerVerified === 'boolean') verifiedNativeSessions.set(sessionKey, payload.peerVerified)
  }
  if (['nativeSessionClosed', 'disconnected'].includes(name)) {
    locallyVerifiedSessions.delete(sessionKey)
    verifiedNativeSessions.delete(sessionKey)
  }
  if (compromiseModeLocked || transactionalStateRecovery || activeNetworkMode === 'paused') localMessagingApi?.disconnectSubscribers()
  const definition = ipcEventByName.get(name)
  if (!definition) { void appendDiagnostic('renderer_event_rejected', { event: name }); return false }
  if (name !== 'groupInviteLink' && !compromiseModeLocked && !transactionalStateRecovery && activeNetworkMode !== 'paused' && (name !== 'chatEvent' || (verifiedNativeSessions.get(sessionKey) === true && locallyVerifiedSessions.get(sessionKey) === true))) localMessagingApi?.publish(name, payload)
  if (['incomingFile', 'transferProgress', 'transferState', 'transferFinished'].includes(name)) transferObserver.observe(name, payload)
  const rawPayload = payload && typeof payload === 'object' ? fileCapabilities.clone(payload) : {}; if (name === 'transferFinished' && payload?.transferId) fileCapabilities.revokeTag(`transfer:${payload.transferId}`)
  try {
    if (rendererReady && mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isLoading()) {
      const context = { channel: definition.channel, rendererId: Number(mainWindow.webContents.id || 0) }; typedIpcRouter.emit(mainWindow.webContents, definition.channel, fileCapabilities.expose(rawPayload, { context }))
    } else queueRendererEvent({ channel: definition.channel, payload: rawPayload })
    return true
  } catch (error) {
    const detail = sanitizeDiagnosticText(error?.message || String(error || 'Unknown renderer event delivery failure')); void appendDiagnostic('renderer_event_delivery_failed', { event: name, detail, nativeSessionId: String(rawPayload?.nativeSessionId || '') }); if (['incomingFile', 'transferProgress', 'transferState', 'transferFinished'].includes(name)) transferObserver.mark('renderer_delivery_failed', { transferId: rawPayload?.transferId, sending: rawPayload?.sending, stage: name, detail })
    if (name !== 'protocolError' && rendererReady && mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isLoading()) {
      const nativeSessionId = String(rawPayload?.nativeSessionId || ''), protocolPayload = { message: `Renderer event ${name} failed strict IPC validation: ${detail}`.slice(0, 4096) }
      if (/^[0-9a-fA-F-]{36}$/.test(nativeSessionId)) protocolPayload.nativeSessionId = nativeSessionId; try { typedIpcRouter.emit(mainWindow.webContents, ipcEventByName.get('protocolError').channel, protocolPayload) }
      catch (protocolError) { void appendDiagnostic('renderer_protocol_error_delivery_failed', { event: name, detail: sanitizeDiagnosticText(protocolError?.message || String(protocolError || 'Unknown protocol error delivery failure')) }) }
    }
    return false
  }
}

function handleBackendLine(line) {
  if (!line.trim()) return
  let message
  try {
    message = JSON.parse(line)
  } catch {
    void appendDiagnostic('backend_protocol_error', { preview: line.slice(0, 120) })
    sendRendererEvent('protocolError', { message: 'The native backend returned malformed JSON. The line was excluded from diagnostics.' })
    return
  }
  if (message.type === 'response') {
    const request = pending.get(message.id)
    if (!request) return
    clearTimeout(request.timer)
    pending.delete(message.id)
    if (message.ok) request.resolve(message.data ?? {})
    else {
      const command = String(request.command || 'unknown').slice(0, 120)
      const detail = sanitizeDiagnosticText(message.error || `The native backend rejected ${command} without an error detail`)
      void appendDiagnostic('backend_request_failed', { command, detail })
      request.reject(new Error(`${command}: ${detail}`))
    }
    return
  }
  if (message.type === 'event') {
    if (message.event === 'ready') {
      backendReady = true
      backendRestartAttempts = 0
      void appendDiagnostic('backend_ready')
      void compromiseModeController?.syncState().catch(error => appendDiagnostic('compromise-state-sync-failed', { detail: sanitizeDiagnosticText(error.message) }))
    } else if (['log', 'status', 'disconnected', 'transferFinished', 'localLinkState', 'keyRotationState'].includes(message.event)) {
      const payload = message.payload ?? {}
      void appendDiagnostic(`backend_${message.event}`, {
        status: sanitizeDiagnosticText(payload.status || payload.detail || payload.message || ''),
        verified: typeof payload.verified === 'boolean' ? payload.verified : undefined,
        sending: typeof payload.sending === 'boolean' ? payload.sending : undefined
      })
    }
    sendRendererEvent(message.event, message.payload ?? {})
  }
}

function scheduleBackendRestart(reason) {
  if (quitting || compromiseModeLocked || backendRestartTimer) return
  backendRestartAttempts += 1
  if (backendRestartAttempts > 5) {
    sendRendererEvent('backendRecoveryFailed', { message: 'The native backend could not be restarted automatically. Use Restart backend in Diagnostics.' })
    return
  }
  const delay = Math.min(10000, 500 * 2 ** (backendRestartAttempts - 1))
  sendRendererEvent('backendRecovering', { attempt: backendRestartAttempts, delayMs: delay, reason: sanitizeDiagnosticText(reason) })
  void appendDiagnostic('backend_restart_scheduled', { attempt: backendRestartAttempts, delayMs: delay, reason })
  backendRestartTimer = setTimeout(() => {
    backendRestartTimer = null
    try {
      startBackend()
      sendRendererEvent('backendRecovered', { attempt: backendRestartAttempts })
    } catch (error) {
      scheduleBackendRestart(error.message)
    }
  }, delay)
}

function startBackend() {
  if (backend && !backend.killed) return
  if (backendRestartTimer) {
    clearTimeout(backendRestartTimer)
    backendRestartTimer = null
  }
  backendBuffer = ''
  const executable = resolveBackendPath()
  backend = spawn(executable, [], { cwd: app.getPath('userData'), env: nativeEnvironment(executable), windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] })
  void appendDiagnostic('backend_started')
  backend.stdout.setEncoding('utf8')
  backend.stdout.on('data', chunk => {
    backendBuffer += chunk
    if (backendBuffer.length > 4 * 1024 * 1024) {
      backendBuffer = ''
      void appendDiagnostic('backend_stdout_overflow')
      sendRendererEvent('protocolError', { message: 'The native backend output buffer was reset after exceeding its safety limit.' })
      return
    }
    while (true) {
      const index = backendBuffer.indexOf('\n')
      if (index < 0) break
      const line = backendBuffer.slice(0, index).replace(/\r$/, '')
      backendBuffer = backendBuffer.slice(index + 1)
      handleBackendLine(line)
    }
  })
  backend.stderr.setEncoding('utf8')
  backend.stderr.on('data', chunk => {
    const message = sanitizeDiagnosticText(chunk.trim())
    if (message) {
      void appendDiagnostic('backend_stderr', { message })
      sendRendererEvent('backendLog', { message })
    }
  })
  backend.on('error', error => {
    void appendDiagnostic('backend_spawn_error', { message: error.message })
    sendRendererEvent('backendCrash', { message: sanitizeDiagnosticText(error.message) })
  })
  backend.on('exit', (code, signal) => {
    verifiedNativeSessions.delete('primary')
    locallyVerifiedSessions.delete('primary')
    backendReady = false
    backend = null
    for (const request of pending.values()) {
      clearTimeout(request.timer)
      request.reject(new Error('The secure C++ backend stopped'))
    }
    pending.clear()
    const message = `The secure C++ backend exited with code ${code ?? 'unknown'}${signal ? ` (${signal})` : ''}`
    void appendDiagnostic('backend_exit', { code, signal: signal || '' })
    if (!quitting) {
      sendRendererEvent('backendCrash', { message })
      scheduleBackendRestart(message)
    }
  })
}

const nativeVaultCrypto = {
  async generate(purpose, bytes, options = {}) {
    const result = await backendRequest('secureVaultGenerate', { purpose, bytes, persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
    return String(result?.handle || '')
  },
  async migrate(purpose, secret, options = {}) {
    const bytes = Buffer.from(secret)
    try {
      const result = await backendRequest('secureVaultMigrateLegacy', { purpose, secret: bytes.toString('base64url'), persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
      return String(result?.handle || '')
    } finally {
      bytes.fill(0)
    }
  },
  async derive(handle, purpose, context, bytes = 32, options = {}) {
    const result = await backendRequest('secureVaultDerive', { handle, purpose, context: Buffer.from(context).toString('base64url'), bytes, persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
    return String(result?.handle || '')
  },
  async destroy(handle) {
    await backendRequest('secureVaultDestroy', { handle })
  },
  async seal(handle, plaintext, aad) {
    return await backendRequest('secureVaultSeal', { handle, plaintext: Buffer.from(plaintext).toString('base64url'), aad: Buffer.from(aad).toString('base64url') })
  },
  async open(handle, nonce, ciphertext, tag, aad) {
    const result = await backendRequest('secureVaultOpen', {
      handle,
      nonce: Buffer.from(nonce).toString('base64url'),
      ciphertext: Buffer.from(ciphertext).toString('base64url'),
      tag: Buffer.from(tag).toString('base64url'),
      aad: Buffer.from(aad).toString('base64url')
    })
    return Buffer.from(String(result?.plaintext || ''), 'base64url')
  },
  async hmac(handle, message) {
    const result = await backendRequest('secureVaultHmac', { handle, message: Buffer.from(message).toString('base64url') })
    return String(result?.digest || '')
  },
  async nostrPublicKey(handle) {
    const result = await backendRequest('secureVaultNostrPublicKey', { handle })
    return String(result?.publicKey || '')
  },
  async nostrSign(handle, eventDigest) {
    return await backendRequest('secureVaultNostrSign', { handle, eventDigest: Buffer.from(eventDigest).toString('base64url') })
  },
  async deriveNostrSigner(parentHandle, context, options = {}) {
    return await backendRequest('secureVaultDeriveNostrSigner', { parentHandle, context: Buffer.from(context).toString('base64url'), persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
  },
  async nip44Encrypt(handle, recipientPublicKey, plaintext) {
    return await backendRequest('secureVaultNip44Encrypt', { handle, recipientPublicKey, plaintext: Buffer.from(plaintext).toString('base64url') })
  },
  async nip44Decrypt(handle, senderPublicKey, payload) {
    const result = await backendRequest('secureVaultNip44Decrypt', { handle, senderPublicKey, payload: String(payload || '') })
    return Buffer.from(String(result?.plaintext || ''), 'base64url')
  },
  async dhtPublicKey(handle, salt = Buffer.alloc(0)) {
    return await backendRequest('secureVaultDhtPublicKey', { handle, salt: Buffer.from(salt).toString('base64url') })
  },
  async dhtSign(handle, mutableRecord, sequence, salt = Buffer.alloc(0)) {
    return await backendRequest('secureVaultDhtSign', { handle, mutableRecord: Buffer.from(mutableRecord).toString('base64url'), sequence: String(sequence), salt: Buffer.from(salt).toString('base64url') })
  },
  async deriveGroupTransport(contentParentHandle, routingParentHandle, context, options = {}) {
    return await backendRequest('secureVaultDeriveGroupTransport', { contentParentHandle, routingParentHandle, context: Buffer.from(context).toString('base64url'), persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
  },
  async sealGroupPayload(handle, plaintext, metadata) {
    return await backendRequest('secureVaultSealGroupPayload', { handle, plaintext: Buffer.from(plaintext).toString('base64url'), metadata })
  },
  async openGroupPayload(handle, record, metadata) {
    const result = await backendRequest('secureVaultOpenGroupPayload', { handle, nonce: String(record.nonce || ''), ciphertext: String(record.ciphertext || ''), tag: String(record.tag || ''), metadata })
    return Buffer.from(String(result?.plaintext || ''), 'base64url')
  },
  async sealHandleForGroup(groupHandle, secretHandle, metadata) {
    return await backendRequest('secureVaultSealHandleForGroup', { groupHandle, secretHandle, metadata })
  },
  async openHandleFromGroup(groupHandle, record, metadata, options = {}) {
    const result = await backendRequest('secureVaultOpenHandleFromGroup', { groupHandle, purpose: 'kem-private', nonce: String(record.nonce || ''), ciphertext: String(record.ciphertext || ''), tag: String(record.tag || ''), metadata, persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
    return String(result?.handle || '')
  },
  async wrapHandleForRecovery(recoveryHandle, secretHandle, metadata) {
    return await backendRequest('secureVaultWrapHandleForRecovery', { recoveryHandle, secretHandle, metadata })
  },
  async openHandleFromRecovery(recoveryHandle, purpose, wrapped, metadata, options = {}) {
    const result = await backendRequest('secureVaultOpenHandleFromRecovery', { recoveryHandle, purpose, wrapped, metadata, persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
    return String(result?.handle || '')
  },
  async wrapRecoveryRecord(handle, record, metadata) {
    return await backendRequest('secureVaultWrapRecoveryRecord', { handle, record: Buffer.from(record).toString('base64url'), metadata })
  },
  async openRecoveryRecord(handle, record, metadata) {
    const result = await backendRequest('secureVaultOpenRecoveryRecord', { handle, nonce: String(record.nonce || ''), ciphertext: String(record.ciphertext || ''), tag: String(record.tag || ''), metadata })
    return Buffer.from(String(result?.record || ''), 'base64url')
  },
  async rotateGroupKey(oldHandle, routingHandle, memberSet, governanceEpoch, options = {}) {
    return await backendRequest('secureVaultRotateGroupKey', { oldHandle, routingHandle, memberSet, governanceEpoch: String(governanceEpoch), persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
  },
  async openGroupKeyPackage(recipientHandle, packageValue, aad, expectedKeyVersion, options = {}) {
    return await backendRequest('secureVaultOpenGroupKeyPackage', { recipientHandle, package: packageValue, aad: Buffer.from(aad).toString('base64url'), expectedKeyVersion: String(expectedKeyVersion), persistent: Boolean(options.persistent), expiresAt: Number(options.expiresAt || 0), maxUses: Number(options.maxUses || 0), label: String(options.label || '') })
  },
  async createOnionService(control, options = {}) {
    return await backendRequest('secureVaultCreateOnionService', { controlHost: control.host, controlPort: control.port, cookiePath: control.cookiePath, password: control.password, virtualPort: options.virtualPort, localHost: options.localHost || '127.0.0.1', localPort: options.localPort, timeoutMs: control.timeoutMs, handle: options.handle || undefined })
  }
}

const nativeBootstrapNostrOperations = Object.freeze({
  publicKey: async handle => await nativeVaultCrypto.nostrPublicKey(handle),
  signDigest: async (handle, digest) => await nativeVaultCrypto.nostrSign(handle, digest),
  nip44Encrypt: async (handle, recipientPublicKey, plaintext) => await nativeVaultCrypto.nip44Encrypt(handle, recipientPublicKey, plaintext),
  nip44Decrypt: async (handle, senderPublicKey, payload) => await nativeVaultCrypto.nip44Decrypt(handle, senderPublicKey, payload),
  createEphemeralSigner: async expiresAt => await nativeVaultCrypto.generate('nostr-private', 32, { persistent: false, expiresAt: Number(expiresAt || Date.now() + 60 * 60 * 1000), maxUses: 8, label: `nip59:${randomUUID()}` }),
  destroySigner: async handle => await nativeVaultCrypto.destroy(handle)
})

async function findOrDeriveNostrSigner(parentHandle, context, label, persistent = true) {
  if (!secureVaultHandlePattern.test(String(parentHandle || ''))) throw new Error('A native parent key handle is required for Nostr signer derivation')
  const normalizedLabel = String(label || '').slice(0, 96)
  const existing = await backendRequest('secureVaultFind', { purpose: 'nostr-private', label: normalizedLabel })
  const existingHandle = String(existing?.handle || '')
  if (secureVaultHandlePattern.test(existingHandle)) return { handle: existingHandle, publicKey: await nativeVaultCrypto.nostrPublicKey(existingHandle) }
  const result = await nativeVaultCrypto.deriveNostrSigner(parentHandle, Buffer.from(String(context || ''), 'utf8'), { persistent, label: normalizedLabel })
  if (!secureVaultHandlePattern.test(String(result?.handle || '')) || !/^[0-9a-f]{64}$/.test(String(result?.publicKey || ''))) throw new Error('The native vault did not derive a valid Nostr signer')
  return { handle: result.handle, publicKey: result.publicKey }
}

async function groupBootstrapSigner(group) {
  const groupId = String(group?.id || '').toLowerCase()
  const keyVersion = Math.max(1, Number(group?.mailboxKeyVersion || 1))
  const contentHandle = await migrateOrCreateGroupHandle(group?.mailboxSecret || group?.bootstrapSecret, 'group-content', `group:${groupId}:content`)
  return await findOrDeriveNostrSigner(contentHandle, `GPQ-GROUP-BOOTSTRAP:${groupId}`, `group-bootstrap:${groupId}:${keyVersion}`)
}

async function groupBootstrapReplySigner(rootIdentity, groupId) {
  const normalizedGroupId = String(groupId || '').toLowerCase()
  return await findOrDeriveNostrSigner(rootIdentity.nostrHandle, `GROUP-BOOTSTRAP-REPLY:${normalizedGroupId}`, `bootstrap-reply:${normalizedGroupId}`)
}

async function createMultiplexedOnionOffer(requester, payload = {}, nativeSessionId = 'primary') {
  const preferences = await loadUiPreferences()
  const virtualPort = Math.max(1, Math.min(65535, Number(payload.virtualPort || preferences.onionVirtualPort || 443)))
  const gatewayPort = Math.max(1, Math.min(65535, Number(payload.localPort || onionGateway.status().port || preferences.onionLocalPort || 17654)))

  // An invitation is only useful when its hidden service is actually registered in
  // the currently-running Tor process. Preferences can retain an old onion address
  // across a Tor restart, so never trust payload.onionAddress by itself.
  const managed = await createManagedOnion({
    ...torControlOptions(preferences),
    virtualPort,
    localPort: gatewayPort,
    rotate: false
  })
  const managedAddress = String(managed?.onionAddress || '').trim().toLowerCase()
  if (!managed?.active || !/^[a-z2-7]{56}\.onion$/.test(managedAddress))
    throw new Error('The managed Tor onion service could not be restored before creating the invitation')

  await onionGateway.listen(Number(managed.localPort || gatewayPort))
  const result = await requester('createOnionOffer', {
    ...payload,
    onionAddress: managedAddress,
    virtualPort: Number(managed.virtualPort || virtualPort),
    localPort: 0,
    multiplexGateway: true
  })
  if (!result?.multiplexGateway || !String(result.inviteCode || '').startsWith('GPQO2:')) throw new Error('The native backend did not create a multiplexed onion invitation')
  const route = onionGateway.register(result.inviteCode, Number(result.localListenPort), Date.now() + 60 * 60 * 1000)
  const previous = gatewayRoutesByNativeSession.get(nativeSessionId)
  if (previous && previous !== route.sessionId) onionGateway.unregister(previous)
  gatewayRoutesByNativeSession.set(nativeSessionId, route.sessionId)
  await appendDiagnostic('onion_invite_ready', {
    nativeSessionId,
    onionAddress: managedAddress,
    virtualPort: Number(managed.virtualPort || virtualPort),
    gatewayPort: Number(managed.localPort || gatewayPort),
    targetPort: Number(result.localListenPort),
    restored: Boolean(managed.restored)
  })
  return { ...result, onionSessionId: route.sessionId, gateway: onionGateway.status() }
}

function safeImageExtension(filePath) {
  const extension = path.extname(filePath).toLowerCase()
  return ['.png', '.jpg', '.jpeg', '.webp'].includes(extension) ? extension : ''
}

function probeImageDimensions(buffer) {
  if (buffer.length >= 24 && buffer.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))) {
    return { mime: 'image/png', width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) }
  }
  if (buffer.length >= 4 && buffer[0] === 0xff && buffer[1] === 0xd8) {
    let offset = 2
    const sof = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf])
    while (offset + 4 <= buffer.length) {
      while (offset < buffer.length && buffer[offset] !== 0xff) offset += 1
      while (offset < buffer.length && buffer[offset] === 0xff) offset += 1
      if (offset >= buffer.length) break
      const marker = buffer[offset]
      offset += 1
      if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue
      if (offset + 2 > buffer.length) break
      const length = buffer.readUInt16BE(offset)
      if (length < 2 || offset + length > buffer.length) break
      if (sof.has(marker) && length >= 7) return { mime: 'image/jpeg', width: buffer.readUInt16BE(offset + 5), height: buffer.readUInt16BE(offset + 3) }
      offset += length
    }
  }
  if (buffer.length >= 30 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') {
    const chunk = buffer.toString('ascii', 12, 16)
    if (chunk === 'VP8X') {
      const width = 1 + buffer[24] + (buffer[25] << 8) + (buffer[26] << 16)
      const height = 1 + buffer[27] + (buffer[28] << 8) + (buffer[29] << 16)
      return { mime: 'image/webp', width, height }
    }
    if (chunk === 'VP8L' && buffer[20] === 0x2f) {
      const width = 1 + buffer[21] + ((buffer[22] & 0x3f) << 8)
      const height = 1 + ((buffer[22] & 0xc0) >> 6) + (buffer[23] << 2) + ((buffer[24] & 0x0f) << 10)
      return { mime: 'image/webp', width, height }
    }
    if (chunk === 'VP8 ' && buffer[23] === 0x9d && buffer[24] === 0x01 && buffer[25] === 0x2a) {
      return { mime: 'image/webp', width: buffer.readUInt16LE(26) & 0x3fff, height: buffer.readUInt16LE(28) & 0x3fff }
    }
  }
  throw new Error('The file is not a supported PNG, JPEG, or WebP image')
}

function validateProbedImage(probe) {
  if (!probe.width || !probe.height || probe.width > 16384 || probe.height > 16384 || probe.width * probe.height > 80_000_000) throw new Error('The image header declares unsafe dimensions')
}

function validateDecodedImage(image) {
  if (image.isEmpty()) throw new Error('The image could not be decoded')
  const size = image.getSize()
  if (size.width < 1 || size.height < 1 || size.width > 16384 || size.height > 16384 || size.width * size.height > 80_000_000) throw new Error('The decoded image dimensions are unsafe')
  return size
}

function encodeBoundedImage(image) {
  let current = image
  let size = validateDecodedImage(current)
  if (size.width > imageMaxSide || size.height > imageMaxSide || size.width * size.height > imageMaxPixels) {
    const scale = Math.min(imageMaxSide / size.width, imageMaxSide / size.height, Math.sqrt(imageMaxPixels / (size.width * size.height)))
    current = current.resize({ width: Math.max(1, Math.floor(size.width * scale)), height: Math.max(1, Math.floor(size.height * scale)), quality: 'best' })
    size = validateDecodedImage(current)
  }
  let mime = current.hasAlphaChannel() ? 'image/png' : 'image/jpeg'
  let buffer = mime === 'image/png' ? current.toPNG() : current.toJPEG(88)
  while (buffer.length > imageOutputLimit && size.width > 640 && size.height > 480) {
    current = current.resize({ width: Math.max(1, Math.floor(size.width * 0.82)), height: Math.max(1, Math.floor(size.height * 0.82)), quality: 'best' })
    size = validateDecodedImage(current)
    if (mime === 'image/png' && buffer.length > imageOutputLimit) mime = 'image/jpeg'
    buffer = mime === 'image/png' ? current.toPNG() : current.toJPEG(84)
  }
  if (!buffer.length || buffer.length > imageOutputLimit) throw new Error('The sanitized image is still too large to send or display')
  return { buffer, mime, width: size.width, height: size.height }
}

async function sanitizeImageFile(sourcePath) {
  const extension = safeImageExtension(sourcePath)
  if (!extension) throw new Error('Only PNG, JPEG, and WebP images are accepted')
  const stat = await fs.promises.stat(sourcePath)
  if (!stat.isFile() || stat.size <= 0 || stat.size > imageInputLimit) throw new Error('Images must be between 1 byte and 12 MB')
  const input = await fs.promises.readFile(sourcePath)
  const probe = probeImageDimensions(input)
  validateProbedImage(probe)
  const image = nativeImage.createFromBuffer(input)
  const encoded = encodeBoundedImage(image)
  const directory = path.join(app.getPath('temp'), 'Ocra', 'sanitized-images')
  await fs.promises.mkdir(directory, { recursive: true })
  const outputPath = path.join(directory, `${randomUUID()}${encoded.mime === 'image/png' ? '.png' : '.jpg'}`)
  await fs.promises.writeFile(outputPath, encoded.buffer, { mode: 0o600 })
  return { path: outputPath, fileName: path.basename(outputPath), mime: encoded.mime, width: encoded.width, height: encoded.height, size: encoded.buffer.length }
}

async function loadSafeImage(filePath) {
  const stat = await fs.promises.stat(filePath)
  if (!stat.isFile() || stat.size <= 0 || stat.size > imageOutputLimit) throw new Error('The received image exceeded the display limit')
  const input = await fs.promises.readFile(filePath)
  const probe = probeImageDimensions(input)
  validateProbedImage(probe)
  const encoded = encodeBoundedImage(nativeImage.createFromBuffer(input))
  return { dataUrl: `data:${encoded.mime};base64,${encoded.buffer.toString('base64')}`, mime: encoded.mime, width: encoded.width, height: encoded.height, size: encoded.buffer.length }
}

function validateVoiceBuffer(buffer, mime) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4 || buffer.length > voiceClipLimit) throw new Error('Voice clips must be between 4 bytes and 64 MB')
  const normalizedMime = String(mime || '').toLowerCase().split(';')[0].trim()
  const isWebm = buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3
  const isOgg = buffer.toString('ascii', 0, 4) === 'OggS'
  if (isWebm && normalizedMime === 'audio/webm') return { mime: 'audio/webm', extension: '.webm' }
  if (isOgg && normalizedMime === 'audio/ogg') return { mime: 'audio/ogg', extension: '.ogg' }
  throw new Error('The voice clip was not valid Opus WebM or Ogg audio')
}

async function saveVoiceClip(data, mime, durationMs) {
  const duration = Number(durationMs || 0)
  if (!Number.isFinite(duration) || duration < 250 || duration > voiceClipDurationLimit) throw new Error('Voice clips must be between 0.25 seconds and 10 minutes')
  const buffer = Buffer.from(data)
  const format = validateVoiceBuffer(buffer, mime)
  const directory = path.join(app.getPath('temp'), 'Ocra', 'voice-clips')
  await fs.promises.mkdir(directory, { recursive: true })
  const outputPath = path.join(directory, `voice-${randomUUID()}${format.extension}`)
  await fs.promises.writeFile(outputPath, buffer, { mode: 0o600, flag: 'wx' })
  return { path: outputPath, fileName: path.basename(outputPath), mime: format.mime, size: buffer.length, durationMs: Math.round(duration) }
}

async function loadVoiceClip(filePath) {
  const stat = await fs.promises.stat(filePath)
  if (!stat.isFile() || stat.size < 4 || stat.size > voiceClipLimit) throw new Error('The voice clip exceeded the safe playback limit')
  const buffer = await fs.promises.readFile(filePath)
  const guessedMime = path.extname(filePath).toLowerCase() === '.ogg' ? 'audio/ogg' : 'audio/webm'
  const format = validateVoiceBuffer(buffer, guessedMime)
  return { dataUrl: `data:${format.mime};base64,${buffer.toString('base64')}`, mime: format.mime, size: buffer.length }
}

async function loadUiPreferencesLegacy() {
  try {
    const parsed = parseLegacyJsonText(await fs.promises.readFile(userDataFile('ui-preferences.json'), 'utf8'))
    return sanitizeUiPreferences(parsed)
  } catch (error) {
    if (error?.code === 'ENOENT') return sanitizeUiPreferences({})
    throw error
  }
}

async function loadStoredNostrRendezvousIdentity() {
  await ensureTransactionalStateMigrated()
  const metadata = await getTransactionalStateStore().readCollection('recoveryMetadata', {})
  return metadata?.rendezvousIdentity ? normalizeRecoveryRendezvousIdentity(metadata.rendezvousIdentity) : null
}

function normalizeRecoveryOnionCredential(value) {
  if (value == null) return null
  const serviceId = String(value.serviceId || '').toLowerCase()
  const handle = String(value.handle || '')
  if (!/^[a-z2-7]{56}$/.test(serviceId) || !secureVaultHandlePattern.test(handle)) throw new Error('The recovery onion-service identity must reference an opaque native vault handle')
  return {
    version: 2,
    serviceId,
    handle,
    virtualPort: Math.max(1, Math.min(65535, Number(value.virtualPort || 443))),
    localPort: Math.max(1, Math.min(65535, Number(value.localPort || 17654))),
    createdAt: Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString()
  }
}

function normalizeRecoveryRendezvousIdentity(value) {
  if (value == null) return null
  const nostrHandle = String(value.nostrHandle || '')
  const rendezvousSecret = validRendezvousSecret(value.rendezvousSecret)
  if (!secureVaultHandlePattern.test(nostrHandle) || !rendezvousSecret) throw new Error('The recovery Nostr and DHT identity must reference an opaque native vault handle')
  return {
    version: 2,
    nostrHandle,
    rendezvousSecret,
    createdAt: Number.isFinite(Date.parse(value.createdAt)) ? new Date(value.createdAt).toISOString() : new Date().toISOString()
  }
}

function normalizeRecoverySettings(value = {}, preserveLocalReceiveDirectory = false) {
  const fallbackDirectory = path.join(app.getPath('downloads'), 'Ocra')
  let receiveDirectory = fallbackDirectory
  if (preserveLocalReceiveDirectory) {
    const candidate = String(value.receiveDirectory || '').trim().slice(0, 4096)
    if (candidate && path.isAbsolute(candidate)) receiveDirectory = candidate
  }
  try {
    fs.mkdirSync(receiveDirectory, { recursive: true })
  } catch {
    receiveDirectory = fallbackDirectory
    fs.mkdirSync(receiveDirectory, { recursive: true })
  }
  return {
    displayName: String(value.displayName || '').trim().slice(0, 64),
    receiveDirectory,
    shareDisplayName: Boolean(value.shareDisplayName),
    uploadLimitKbps: String(Math.round(clampNumber(value.uploadLimitKbps, 0, 100000000, 0))),
    downloadLimitKbps: String(Math.round(clampNumber(value.downloadLimitKbps, 0, 100000000, 0))),
    concurrentTransfers: Math.round(clampNumber(value.concurrentTransfers, 1, 8, 2)),
    keyRotationHours: [1, 3, 6, 9, 12, 15, 18, 21, 24].includes(Number(value.keyRotationHours)) ? Number(value.keyRotationHours) : 1,
    torOnly: false,
    torSocksHost: ['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(String(value.torSocksHost || '').toLowerCase()) ? String(value.torSocksHost).toLowerCase() : '127.0.0.1',
    torSocksPort: Math.round(clampNumber(value.torSocksPort, 1, 65535, 9050)),
    trafficCamouflage: ['off', 'balanced', 'maximum', 'constant', 'high-privacy'].includes(value.trafficCamouflage) ? value.trafficCamouflage : 'maximum',
    highPrivacyRecordBytes: [65536, 262144, 1048576].includes(Number(value.highPrivacyRecordBytes)) ? Number(value.highPrivacyRecordBytes) : 262144,
    highPrivacyIntervalMs: [50, 100, 250, 500].includes(Number(value.highPrivacyIntervalMs)) ? Number(value.highPrivacyIntervalMs) : 100,
    highPrivacyMaxDeliveryDelayMs: Math.round(clampNumber(value.highPrivacyMaxDeliveryDelayMs, 0, 2000, 350)),
    highPrivacyFilePaddingRecords: Math.round(clampNumber(value.highPrivacyFilePaddingRecords, 2, 64, 8)),
    highPrivacyStartPaddingRecords: Math.round(clampNumber(value.highPrivacyStartPaddingRecords, 2, 32, 12)),
    highPrivacyStopPaddingRecords: Math.round(clampNumber(value.highPrivacyStopPaddingRecords, 2, 32, 12)),
    highPrivacyGroupCalls: value.highPrivacyGroupCalls === true,
    highPrivacyGroupEpochMs: [1000, 2000, 4000].includes(Number(value.highPrivacyGroupEpochMs)) ? Number(value.highPrivacyGroupEpochMs) : 2000,
    highPrivacyGroupStopPaddingEpochs: Math.round(clampNumber(value.highPrivacyGroupStopPaddingEpochs, 1, 4, 2)),
    serviceProfiles: Array.isArray(value.serviceProfiles) ? value.serviceProfiles.slice(0, 64) : []
  }
}

function normalizeRecoveryPayload(payload = {}, pauseNetworking = true, preserveLocalReceiveDirectory = false) {
  const contacts = []
  const contactIds = new Set()
  for (const value of Array.isArray(payload.contacts) ? payload.contacts : []) {
    const contact = sanitizeContactRecord(value)
    if (contactIds.has(contact.id)) throw new Error('The recovery kit contains duplicate contact identifiers')
    contactIds.add(contact.id)
    if (!contact.username && !contact.fingerprint && !contact.endpoints.onion && !contact.endpoints.nostrRelays.length && !contact.endpoints.magnetDht) throw new Error('The recovery kit contains an empty contact')
    contacts.push(contact)
  }
  const groups = []
  const groupIds = new Set()
  for (const value of Array.isArray(payload.groups) ? payload.groups : []) {
    const group = completeAutonomousGroupRecord(value)
    if (groupIds.has(group.id)) throw new Error('The recovery kit contains duplicate group identifiers')
    groupIds.add(group.id)
    groups.push(group)
  }
  const preferences = sanitizeUiPreferences(payload.uiPreferences || {})
  if (pauseNetworking) {
    preferences.networkMode = 'paused'
    preferences.torOnly = false
    preferences.directNetworkConsent = false
  }
  preferences.torBinaryPath = ''
  preferences.torControlCookiePath = ''
  preferences.torRuntimeManaged = false
  const nativeIdentity = payload.nativeIdentity && typeof payload.nativeIdentity === 'object' && !Array.isArray(payload.nativeIdentity) ? structuredClone(payload.nativeIdentity) : null
  const nativeIdentityWrapped = payload.nativeIdentityWrapped && typeof payload.nativeIdentityWrapped === 'object' && !Array.isArray(payload.nativeIdentityWrapped) ? structuredClone(payload.nativeIdentityWrapped) : null
  if (!nativeIdentity || Object.prototype.hasOwnProperty.call(nativeIdentity, 'secretKey') || Buffer.byteLength(JSON.stringify(nativeIdentity), 'utf8') > 128 * 1024) throw new Error('The public recovery identity metadata is missing or invalid')
  if (!nativeIdentityWrapped || nativeIdentityWrapped.version !== 1 || nativeIdentityWrapped.suite !== 'AES-256-GCM' || !/^[A-Za-z0-9_-]+$/.test(String(nativeIdentityWrapped.nonce || '')) || !/^[A-Za-z0-9_-]+$/.test(String(nativeIdentityWrapped.ciphertext || '')) || !/^[A-Za-z0-9_-]+$/.test(String(nativeIdentityWrapped.tag || ''))) throw new Error('The native recovery identity ciphertext is missing or invalid')
  return {
    nativeIdentity,
    nativeIdentityWrapped,
    settings: normalizeRecoverySettings(payload.settings || {}, preserveLocalReceiveDirectory),
    uiPreferences: preferences,
    contacts,
    groups,
    identityTransparency: sanitizeTransparencyStore(payload.identityTransparency || {}),
    managedOnionCredential: normalizeRecoveryOnionCredential(payload.managedOnionCredential),
    rendezvousIdentity: normalizeRecoveryRendezvousIdentity(payload.rendezvousIdentity)
  }
}

async function deriveCompromiseKey(password, parameters = {}) {
  const salt = Buffer.from(String(parameters.salt || ''), 'base64url')
  if (salt.length !== 16) throw new Error('The local-authentication salt is invalid')
  const secret = Buffer.from(String(password || ''), 'utf8')
  try {
    return await new Promise((resolve, reject) => {
      scrypt(secret, salt, 32, { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 * 1024 }, (error, key) => {
        if (error) reject(error)
        else resolve(Buffer.from(key))
      })
    })
  } finally {
    salt.fill(0)
    secret.fill(0)
  }
}

async function deriveRecoveryKey(password, parameters = {}) {
  const result = await backendRequest('deriveRecoveryKey', {
    password: String(password || ''),
    salt: String(parameters.salt || ''),
    memoryKiB: Number(parameters.memoryKiB),
    iterations: Number(parameters.iterations),
    parallelism: Number(parameters.parallelism)
  })
  const handle = String(result?.handle || '')
  if (result?.suite !== 'Argon2id-v19' || !secureVaultHandlePattern.test(handle) || !Number.isSafeInteger(Number(result.expiresAt)) || Number(result.expiresAt) <= Date.now()) throw new Error('The native backend returned an invalid opaque Argon2id handle')
  return handle
}

function recoveryIdentityMetadata(recoveryId, createdAt, recordType = 'device-identity') {
  return { recoveryId: String(recoveryId || ''), format: 'GPQ-Recovery/2', createdAt: Number(createdAt || 0), recordType }
}

async function createEphemeralRecoveryHandle(dataKey, context = {}) {
  const bytes = Buffer.from(dataKey)
  try {
    return await nativeVaultCrypto.migrate('recovery-secret', bytes, { persistent: false, expiresAt: Date.now() + 15 * 60 * 1000, maxUses: 8192, label: `recovery-record:${String(context.recoveryId || '').slice(0, 32)}` })
  } finally {
    bytes.fill(0)
  }
}

function recoveryKitNativeOptions(processPayload) {
  return {
    deriveKey: deriveRecoveryKey,
    wrapRecoveryRecord: nativeVaultCrypto.wrapRecoveryRecord,
    openRecoveryRecord: nativeVaultCrypto.openRecoveryRecord,
    createRecoveryHandle: createEphemeralRecoveryHandle,
    destroyRecoveryHandle: nativeVaultCrypto.destroy,
    ...(typeof processPayload === 'function' ? { processPayload } : {})
  }
}

const recoveryVaultReferencePattern = /^gpqrecovery:v1:([0-9a-f]{64})$/

function collectRecoveryVaultHandles(value, output = new Set()) {
  if (secureVaultHandlePattern.test(String(value || ''))) {
    output.add(String(value))
    return output
  }
  if (Array.isArray(value)) {
    for (const item of value) collectRecoveryVaultHandles(item, output)
    return output
  }
  if (value && typeof value === 'object') {
    for (const item of Object.values(value)) collectRecoveryVaultHandles(item, output)
  }
  return output
}

async function protectRecoveryVaultHandles(value, recoveryHandle, recoveryId, createdAt) {
  const records = []
  const references = new Map()
  async function visit(item) {
    if (secureVaultHandlePattern.test(String(item || ''))) {
      const handle = String(item)
      if (references.has(handle)) return references.get(handle)
      const recordId = randomBytes(32).toString('hex')
      const reference = `gpqrecovery:v1:${recordId}`
      const metadata = { ...recoveryIdentityMetadata(recoveryId, createdAt, 'vault-handle'), recordId }
      const exported = await nativeVaultCrypto.wrapHandleForRecovery(recoveryHandle, handle, metadata)
      if (!exported?.purpose || !exported?.wrapped) throw new Error('A native vault capability could not be wrapped for recovery')
      if (records.length >= 4096) throw new Error('The recovery state contains too many native vault capabilities')
      records.push({ id: recordId, purpose: exported.purpose, wrapped: exported.wrapped })
      references.set(handle, reference)
      return reference
    }
    if (Array.isArray(item)) return await Promise.all(item.map(visit))
    if (item && typeof item === 'object') {
      const output = {}
      for (const [key, child] of Object.entries(item)) output[key] = await visit(child)
      return output
    }
    return item
  }
  const state = await visit(value)
  return { state, records }
}

async function materializeRecoveryVaultHandles(payload, context, persistent) {
  const records = Array.isArray(payload.vaultRecords) ? payload.vaultRecords : []
  if (records.length > 4096) throw new Error('The recovery kit contains too many native vault capabilities')
  const replacements = new Map()
  const importedHandles = []
  for (const record of records) {
    const id = String(record?.id || '')
    if (!/^[0-9a-f]{64}$/.test(id) || replacements.has(id) || !record?.wrapped || typeof record?.purpose !== 'string') throw new Error('A recovery vault capability record is malformed or duplicated')
    const metadata = { ...recoveryIdentityMetadata(context.metadata.recoveryId, Date.parse(context.metadata.createdAt), 'vault-handle'), recordId: id }
    const handle = await nativeVaultCrypto.openHandleFromRecovery(context.recoveryHandle, record.purpose, record.wrapped, metadata, { persistent, expiresAt: persistent ? 0 : Date.now() + 5 * 60 * 1000, label: `recovered:${id.slice(0, 24)}` })
    if (!secureVaultHandlePattern.test(handle)) throw new Error('A recovery vault capability could not be imported')
    replacements.set(id, handle)
    importedHandles.push(handle)
  }
  async function visit(item) {
    if (typeof item === 'string') {
      const match = recoveryVaultReferencePattern.exec(item)
      if (!match) return item
      const handle = replacements.get(match[1])
      if (!handle) throw new Error('The recovery payload references a missing native vault capability')
      return handle
    }
    if (Array.isArray(item)) return await Promise.all(item.map(visit))
    if (item && typeof item === 'object') {
      const output = {}
      for (const [key, child] of Object.entries(item)) {
        if (key !== 'vaultRecords') output[key] = await visit(child)
      }
      return output
    }
    return item
  }
  return { payload: await visit(payload), importedHandles }
}

async function gatherRecoveryState() {
  if (!encryptedCredentialStorageAvailable()) throw new Error('Recovery kits require Windows DPAPI, macOS Keychain, or a Linux secret service')
  const [state, contacts, groups, identityTransparency, uiPreferences, managedOnionCredential, rendezvousIdentity] = await Promise.all([
    backendRequest('getState'),
    loadContacts(),
    loadGroups(),
    loadIdentityTransparencyStore(),
    loadUiPreferences(),
    loadManagedOnionCredential(),
    loadStoredNostrRendezvousIdentity()
  ])
  return {
    settings: state?.settings || {},
    uiPreferences,
    contacts,
    groups,
    identityTransparency,
    managedOnionCredential: managedOnionCredential ? normalizeRecoveryOnionCredential(managedOnionCredential) : null,
    rendezvousIdentity: rendezvousIdentity ? normalizeRecoveryRendezvousIdentity(rendezvousIdentity) : null
  }
}

async function gatherRecoveryPayload(recoveryHandle, recoveryId, createdAt) {
  const [state, native] = await Promise.all([
    gatherRecoveryState(),
    backendRequest('exportRecoveryIdentityWrapped', { recoveryHandle, metadata: recoveryIdentityMetadata(recoveryId, Date.parse(createdAt)) })
  ])
  if (!native?.identity || !native?.wrapped) throw new Error('The native ML-DSA identity could not be wrapped for recovery')
  const protectedState = await protectRecoveryVaultHandles(state, recoveryHandle, recoveryId, Date.parse(createdAt))
  return { ...protectedState.state, vaultRecords: protectedState.records, nativeIdentity: native.identity, nativeIdentityWrapped: native.wrapped }
}

async function validateRecoveryPayloadIdentity(payload, context) {
  if (!secureVaultHandlePattern.test(String(context.recoveryHandle || ''))) throw new Error('The recovery identity validator requires an opaque native handle')
  const materialized = await materializeRecoveryVaultHandles(payload, context, false)
  try {
    const result = await backendRequest('validateRecoveryIdentityWrapped', {
      recoveryHandle: context.recoveryHandle,
      wrapped: materialized.payload.nativeIdentityWrapped,
      metadata: recoveryIdentityMetadata(context.metadata.recoveryId, Date.parse(context.metadata.createdAt))
    })
    if (!result?.valid || !result?.identity) throw new Error('The wrapped recovery identity failed native validation')
    return { ...materialized.payload, nativeIdentity: result.identity }
  } finally {
    await Promise.allSettled(materialized.importedHandles.map(handle => nativeVaultCrypto.destroy(handle)))
  }
}

async function readRecoveryFile(target) {
  const resolved = path.resolve(String(target || ''))
  const stat = await fs.promises.stat(resolved)
  if (!stat.isFile() || stat.size < 128 || stat.size > recoveryKitConstants.maximumEnvelopeBytes) throw new Error('The selected recovery kit has an invalid size')
  return { resolved, serialized: await fs.promises.readFile(resolved, 'utf8') }
}

async function applyRecoveryPayload(payload, pauseNetworking, preserveLocalReceiveDirectory = false) {
  const normalized = normalizeRecoveryPayload(payload, pauseNetworking, preserveLocalReceiveDirectory)
  await backendRequest('saveSettings', normalized.settings)
  await ensureTransactionalStateMigrated()
  await getTransactionalStateStore().transaction(state => {
    state.contacts = normalized.contacts
    state.permanentGroups = normalized.groups
    state.governanceEpochs = governanceEpochRecords(normalized.groups)
    state.routeAcknowledgements = []
    state.transparencyHistory = [normalized.identityTransparency]
    state.deletionRecords = []
    state.transferCheckpoints = []
    state.uiPreferences = normalized.uiPreferences
    state.torCredentials = normalized.managedOnionCredential ? { managedOnionCredential: normalized.managedOnionCredential } : {}
    state.recoveryMetadata = normalized.rendezvousIdentity ? { rendezvousIdentity: normalized.rendezvousIdentity } : {}
  }, 'recovery-state-restore')
  return normalized
}

async function wipeNonRecoverableStateAfterRestore() {
  volatileHistoryVault.wipeAll()
  clearMailboxOutboxes()
  clearFullDataSeedJobs()
  if (durableDeletionLedger) await durableDeletionLedger.wipeAll().catch(() => {})
  durableDeletionLedger = null
  await bestEffortEraseTree(userDataFile('deletion-ledger-keys'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseFile(userDataFile('deletion-ledger.v1.json'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseTree(transferQueueKeyDirectory(), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseFile(transferQueueVaultFile(), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseFile(userDataFile('transfer-queue.json'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseTree(userDataFile('transfer-state'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  await bestEffortEraseTree(userDataFile('diagnostics'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => {})
  diagnosticBuffer.splice(0)
  transferDiagnosticBuffer.splice(0)
  await clearEphemeralData()
}

function destroyRuntimeSessionSecrets() {
  if (fullDataSeedTimer) {
    clearInterval(fullDataSeedTimer)
    fullDataSeedTimer = null
  }
  networkPrivacyMonitor?.stop()
  sealedOfflineOutbox.wipe()
  sealedOfflineReplayCache.clear()
  for (const sessionValue of bondedTransferSessions.values()) {
    if (sessionValue && typeof sessionValue === 'object') sessionValue.key = ''
  }
  bondedTransferSessions.clear()
  for (const sessionValue of bondedReceiveSessions.values()) {
    try { sessionValue?.assembler?.key && (sessionValue.assembler.key = '') } catch {}
  }
  bondedReceiveSessions.clear()
  clearMailboxOutboxes()
  clearFullDataSeedJobs()
}

async function resolveStoredConversationPolicy(value = {}) {
  const contactId = String(value.contactId || '')
  const groupId = String(value.groupId || '')
  if (groupId) {
    const group = (await loadGroups()).find(item => item.id === groupId)
    if (!group) throw new Error('The group security policy could not be resolved')
    return groupEffectiveConversationPolicy(group)
  }
  if (contactId) {
    const contact = (await loadContacts()).find(item => item.id === contactId)
    if (!contact) throw new Error('The contact security policy could not be resolved')
    return strictestConversationPolicy(
      contact.securityPolicy || {},
      contact.peerSecurityPolicy || {}
    )
  }
  return sanitizeConversationPolicy(value.securityPolicy || {})
}

function startTestSandboxExerciseOnce(trigger = 'unknown') {
  if (!testSandboxExerciseActive || testSandboxExerciseStarted || !mainWindow || mainWindow.isDestroyed()) return false
  testSandboxExerciseStarted = true; recordTestSandboxExerciseBootStage(testSandbox, 'exercise-runner-dispatched', { trigger })
  void runTestSandboxClientExercise({ testSandbox, mainWindow, fileCapabilities, onDiagnostic: (kind, details) => appendDiagnostic(kind, details) }).then(() => {
    if (process.argv.includes('--gpq-test-autoclose')) setTimeout(() => app.quit(), 500)
  }).catch(error => {
    void appendDiagnostic('sandbox_exercise_unhandled_failure', { message: sanitizeDiagnosticText(error.message), trigger })
    if (process.argv.includes('--gpq-test-autoclose')) setTimeout(() => app.quit(), 500)
  })
  return true
}

async function createWindow(initialPreferencesOverride = null) {
  startupReporter.mark('creating-main-window')
  const windowBounds = testSandboxWindowBounds(testSandbox, screen)
  mainWindow = new BrowserWindow({
    ...windowBounds,
    show: false,
    frame: false,
    backgroundColor: '#101114',
    title: 'Ocra',
    icon: fs.existsSync(appIcon) ? appIcon : undefined,
    webPreferences: {
      preload: path.join(currentDir, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      partition: 'gpq-ephemeral',
      backgroundThrottling: false
    }
  })
  mainWindow.setMenuBarVisibility(false)
  const initialPreferences = initialPreferencesOverride ? sanitizeUiPreferences(initialPreferencesOverride) : await loadUiPreferences()
  contentProtectionEnabled = initialPreferences.screenCaptureProtection !== false
  applyContentProtection('window-created')
  for (const eventName of ['focus', 'show', 'restore', 'maximize', 'unmaximize', 'enter-full-screen', 'leave-full-screen'])
    mainWindow.on(eventName, () => applyContentProtection(eventName))
  const webSession = mainWindow.webContents.session
  webSession.webRequest.onBeforeRequest({ urls: ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*'] }, (details, callback) => {
    try {
      const parsed = new URL(details.url)
      const loopback = ['127.1.0.1', 'localhost', '[::1]', '::1'].includes(parsed.hostname.toLowerCase())
      callback({ cancel: activeNetworkMode === 'paused' && !loopback })
    } catch {
      callback({ cancel: true })
    }
  })
  await configureChromiumNetworkPolicy(webSession, initialPreferences)
  webSession.setPermissionCheckHandler((webContents, permission) => webContents === mainWindow?.webContents && ['media', 'display-capture', 'notifications'].includes(permission))
  webSession.setPermissionRequestHandler((webContents, permission, callback) => callback(webContents === mainWindow?.webContents && ['media', 'display-capture', 'notifications'].includes(permission)))
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  mainWindow.webContents.on('will-navigate', event => event.preventDefault())
  mainWindow.webContents.on('did-start-loading', () => { rendererReady = false })
  mainWindow.webContents.on('preload-error', (_event, preloadPath, error) => { const details = { preload: path.basename(String(preloadPath || 'preload.cjs')), message: sanitizeDiagnosticText(error?.message || String(error || 'Unknown preload error')) }; void appendDiagnostic('renderer_preload_error', details); if (startupSmokeActive) failApplicationStartup(error || new Error(details.message)); if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'renderer-preload-error', details, 'failed') })
  mainWindow.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL, isMainFrame) => { if (isMainFrame) {
    const details = { errorCode: Number(errorCode || 0), description: sanitizeDiagnosticText(errorDescription || ''), url: sanitizeDiagnosticText(validatedURL || '') }; void appendDiagnostic('renderer_load_failed', details); if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'renderer-load-failed', details, 'failed')
  } })
  mainWindow.webContents.once('did-finish-load', () => { if (testSandboxExerciseActive) startTestSandboxExerciseOnce('did-finish-load') })
  mainWindow.webContents.on('before-input-event', (event, input) => {
    if (app.isPackaged && (input.key === 'F12' || (input.control && input.shift && input.key.toLowerCase() === 'i'))) event.preventDefault()
  })
  mainWindow.webContents.on('render-process-gone', (_, details) => {
    void appendDiagnostic('renderer_gone', { reason: details.reason, exitCode: details.exitCode })
    if (startupSmokeActive) { failApplicationStartup(new Error(`Renderer stopped: ${details.reason}; exit code ${details.exitCode}`)); return }
    if (!quitting) setTimeout(() => { if (mainWindow && !mainWindow.isDestroyed()) mainWindow.reload() }, 500)
  })
  mainWindow.webContents.on('unresponsive', () => void appendDiagnostic('renderer_unresponsive'))
  mainWindow.webContents.on('responsive', () => void appendDiagnostic('renderer_responsive'))
  mainWindow.once('ready-to-show', () => {
    startupReporter.ready({ backendReady: Boolean(backendReady), rendererLoaded: !mainWindow.webContents.isLoading() })
    applyContentProtection('ready-to-show')
    mainWindow.show()
    if (startupWatchdog) clearTimeout(startupWatchdog)
    if (startupWindow && !startupWindow.isDestroyed()) startupWindow.destroy()
    startupWindow = null
    applyContentProtection('shown')
  })
  mainWindow.on('maximize', () => sendRendererEvent('windowState', { maximized: true }))
  mainWindow.on('unmaximize', () => sendRendererEvent('windowState', { maximized: false }))
  const launchTarget = startupTarget({ root: app.getAppPath(), packaged: app.isPackaged, devUrl: process.env.OCRA_DEV_URL || process.env.GPQ_DEV_URL || '', exists: fs.existsSync })
  if (launchTarget.kind === 'url') {
    const target = new URL(launchTarget.value)
    if (testSandbox) { target.searchParams.set('gpqSandbox', testSandbox.label); if (testSandboxExerciseActive) target.searchParams.set('gpqExercise', '1') }
    await mainWindow.loadURL(target.toString())
  } else {
    const options = testSandbox ? { query: { gpqSandbox: testSandbox.label, ...(testSandboxExerciseActive ? { gpqExercise: '1' } : {}) } } : undefined
    await mainWindow.loadFile(launchTarget.value, options)
  }
}
const bootstrapKemProvider = {
  encapsulate: async publicKey => await backendRequest('pqKemEncapsulate', { publicKey }),
  decapsulate: async (privateKey, ciphertext) => await backendRequest('pqKemDecapsulate', { privateKey, ciphertext })
}

async function generateBootstrapKemKeyPair() {
  const generated = await backendRequest('pqKemGenerateKeyPair')
  const publicKey = normalizeBootstrapKemPublicKey(generated?.publicKey)
  const privateKey = normalizeBootstrapKemPrivateKey(generated?.privateKey)
  if (!publicKey || !privateKey || generated?.suite !== 'ML-KEM-768') throw new Error('The native backend returned an invalid ML-KEM-768 key pair')
  return { publicKey, privateKey }
}

const lateServiceBindings = Object.create(null)
function lateServiceCall(name) {
  return (...args) => {
    const operation = lateServiceBindings[name]
    if (typeof operation !== 'function') throw new Error(`Runtime service operation ${name} is not initialized`)
    return operation(...args)
  }
}

const serviceRuntimeContext = createRuntimeContext({
    CURRENT_SECURITY_PROTOCOL_VERSION, DeletionLedger, aesOpen, aesSeal, app, appendDiagnostic,
    appendLocalIdentityRecord, appendLocalTransparencyCheckpoint, appendMailboxOutbox, applyGovernanceCommitWithKeyOpener, applyRecoveryPayload, assertCompromiseModeUnlocked,
    atomicBinaryWrite, attachLocalTransparencyWitnesses, authorizeLocalLinkCapability, backendRequest: lateServiceCall('backendRequest'), base64UrlBuffer, bestEffortEraseFile,
    bestEffortEraseTree, bootstrapAbuseGuard, bootstrapKemProvider, boundedWebSocketText, buildMailboxEvent, checkpointDue,
    chromiumProxyConfiguration, clampNumber, clearEphemeralData: lateServiceCall('clearEphemeralData'), clearFullDataSeedJobs, clearMailboxOutboxes, collectRecoveryVaultHandles, collectSandboxWitnessAttestations,
    completeAutonomousGroupRecord, contactKeyDirectory, contactMasterFile, contactVaultFile, createDhtIdentityFromPublicKey, createGovernanceCommitWithSigner,
    createGovernanceProposalWithSigner, createGovernanceVoteWithSigner, createGroupBootstrapInviteWithPublicKey, createHash, createIdentityTransparencyBundle, createMultiplexedOnionOffer,
    createPolicyWebSocket, createRecoveryKit, createWitnessAttestation, decodeProtocolMessage, decodeRendezvousCiphertext, deflateRawSync,
    deleteOnionService, deriveRendezvousCapability, destroyRuntimeSessionSecrets, dhtEnvelopeKey, dialog, disconnectAllNativeSessions,
    encodeProtocolMessage, encodeRendezvousCiphertext, encryptedCredentialStorageAvailable, ensureTransactionalStateMigrated, evaluateConversationPolicy, evaluateStoredConversationPolicy: lateServiceCall('evaluateStoredConversationPolicy'),
    fetchDhtFrames, fetchNostrFrames, fileCapabilities, forgetIdentityTransparencyPeer, formatPrintableRecoveryCodes, gatewayRoutesByNativeSession, ensureManagedTorRuntime: lateServiceCall('ensureManagedTorRuntime'), testTorSocks: lateServiceCall('testTorSocks'),
    gatherRecoveryPayload, gatherRecoveryState, generateBootstrapKemKeyPair, getTransactionalStateStore, governanceEpochRecords, governanceSigner, groupEffectiveConversationPolicy,
    governanceThreshold, groupBootstrapReplySigner, groupBootstrapSigner, groupFrameProofCore, groupKeyDirectory, groupVaultFile,
    identityTransparencyMasterFile, identityTransparencyTransaction, identityTransparencyVaultFile, importGroupBootstrapKemPrivateKey, inflateRawSync, ingestIdentityTransparency,
    inspectRecoveryKit, listDetachedOnions, loadManagedOnionCredential, loadOrCreateNostrRendezvousIdentity: lateServiceCall('loadOrCreateNostrRendezvousIdentity'), loadUiPreferences: lateServiceCall('loadUiPreferences'), localGroupGovernanceIdentity,
    lookupDhtValue, lookupMailboxDht, lookupMailboxNostr, lookupWitnessDht, lookupWitnessNostr, mailboxScopeDirect,
    mailboxScopeGroup, managedOnionCredentialFile, materializeMailboxEvents, materializeRecoveryVaultHandles, migrateGroupSecretReferences, migrateLegacyGroupBootstrapKemPrivateKey,
    migrateOrCreateGroupHandle, multicastTopology, nativeBootstrapNostrOperations, nativeDirectMailboxIdentity, nativeGovernanceRotation, nativeGroupMailboxIdentity,
    mediaRelayPool, nativeVaultCrypto, net, networkPolicy, normalizeBootstrapKemPrivateKey, normalizeBootstrapKemPublicKey, normalizeDeviceFingerprint,
    normalizeRecoveryPayload, normalizeRecoveryRendezvousIdentity, normalizeUsername, nostrRendezvousIdentityFile, onionGateway, openRecoveryKit,
    parseGroupBootstrapInvite, path, pending, publishDhtFrame, publishDhtValue, publishGroupAdmissionNotice,
    publishGroupJoinRequest, publishMailboxDht, publishMailboxFullData, publishMailboxNostr, publishNostrEvent, publishNostrFrame,
    publishWitnessDht, publishWitnessNostr, queryNostrRelay, queuedEvents, quiesceRendererNetworking, randomBytes,
    randomUUID, readRecoveryFile, recoveryIdentityMetadata, recoveryKitConstants, recoveryKitNativeOptions, rendezvousKey,
    rendezvousPublicIdentity: lateServiceCall('rendezvousPublicIdentity'), reportNetworkPrivacyRoute: lateServiceCall('reportNetworkPrivacyRoute'), requireBackendNetworkCommand, requireSavedWitnessContact, resolveStoredConversationPolicy, sanitizeContactEndpointList, sanitizeConversationPolicy,
    sanitizeContactRecord, sanitizeDiagnosticText, sanitizeGroupMember, sanitizeMediaRelays, sanitizeNostrRelays, sanitizeQueueEntry,
    sanitizeTransparencyStore, saveIdentityTransparencyStore, saveManagedOnionCredential, saveTransferQueue: lateServiceCall('saveTransferQueue'), saveUiPreferences: lateServiceCall('saveUiPreferences'), secureVaultHandlePattern,
    sendRendererEvent, session, setApplicationNetworkMode: lateServiceCall('setApplicationNetworkMode'), sharedGroupTransport, signGroupFrameProofWithHandle, signIdentityTransparencyMessage,
    signNostrEventWithSigner, startBackend, startFullDataSeedMaintenance, stopManagedOnion: lateServiceCall('stopManagedOnion'), strictestConversationPolicy, syncGroupAdmissionNotices,
    syncGroupJoinRequests, testDhtBootstrap, testTorControl, transferQueueKeyDirectory, transferQueueVaultFile, transparencyBlindedLookup,
    transparencySummaries, userDataFile, validDhtMagnet, validGroupSecret, validateLoopbackHost, validateNostrRelay,
    validateRecoveryPayloadIdentity, verifyGovernanceCommit, verifyGovernanceProposal, verifyGovernanceVote, verifyGroupFrameProof, verifyIdentityTransparencyMessage,
    verifyNostrEvent, verifyTransparencyCheckpoint, volatileHistoryVault, wipeNonRecoverableStateAfterRestore, witnessAssessment, wrapGroupBootstrapKemPrivateKey,
  }, {
    activeNetworkMode: { get: () => activeNetworkMode, set: value => {
      if (value !== activeNetworkMode) githubUpdater.cancel()
      activeNetworkMode = value
    } },
    backend: { get: () => backend, set: value => { backend = value } },
    backendReady: { get: () => backendReady, set: value => { backendReady = value } },
    backendRestartAttempts: { get: () => backendRestartAttempts, set: value => { backendRestartAttempts = value } },
    backendRestartTimer: { get: () => backendRestartTimer, set: value => { backendRestartTimer = value } },
    compromiseModeController: { get: () => compromiseModeController, set: value => { compromiseModeController = value } },
    compromiseModeLocked: { get: () => compromiseModeLocked, set: value => {
      if (value) githubUpdater.cancel()
      compromiseModeLocked = value
    } },
    contentProtectionEnabled: { get: () => contentProtectionEnabled, set: value => { contentProtectionEnabled = value } },
    contentProtectionLastAppliedAt: { get: () => contentProtectionLastAppliedAt, set: value => { contentProtectionLastAppliedAt = value } },
    contentProtectionLastError: { get: () => contentProtectionLastError, set: value => { contentProtectionLastError = value } },
    contentProtectionLastReason: { get: () => contentProtectionLastReason, set: value => { contentProtectionLastReason = value } },
    durableDeletionLedger: { get: () => durableDeletionLedger, set: value => { durableDeletionLedger = value } },
    mainWindow: { get: () => mainWindow, set: value => { mainWindow = value } },
    managedTorRuntime: { get: () => managedTorRuntime, set: value => { managedTorRuntime = value } }, nativeSessionPool: { get: () => nativeSessionPool, set: value => { nativeSessionPool = value } },
    networkPrivacyMonitor: { get: () => networkPrivacyMonitor, set: value => { networkPrivacyMonitor = value } },
    recoveryOperationActive: { get: () => recoveryOperationActive, set: value => { recoveryOperationActive = value } },
    rendererReady: { get: () => rendererReady, set: value => { rendererReady = value } },
    transactionalMigration: { get: () => transactionalMigration, set: value => { transactionalMigration = value } },
    transactionalStateRecovery: { get: () => transactionalStateRecovery, set: value => { transactionalStateRecovery = value } },
    transactionalStateStore: { get: () => transactionalStateStore, set: value => { transactionalStateStore = value } },
    typedIpcRouter: { get: () => typedIpcRouter, set: value => { typedIpcRouter = value } },
  })

const persistenceImplementation = createPersistenceOperations(serviceRuntimeContext)
const recoveryImplementation = createRecoveryOperations(serviceRuntimeContext)
const rendezvousImplementation = createRendezvousOperations(serviceRuntimeContext)
const identityTransparencyImplementation = createIdentityTransparencyOperations(serviceRuntimeContext)
const nativeProcessImplementation = createNativeProcessOperations(serviceRuntimeContext)
const mediaRelayImplementation = createMediaRelayOperations(serviceRuntimeContext)
const networkPolicyImplementation = createNetworkPolicyOperations(serviceRuntimeContext)

Object.assign(lateServiceBindings, {
  backendRequest: nativeProcessImplementation.backendRequest,
  clearEphemeralData: recoveryImplementation.clearEphemeralData,
  evaluateStoredConversationPolicy: networkPolicyImplementation.evaluateStoredConversationPolicy,
  loadOrCreateNostrRendezvousIdentity: rendezvousImplementation.loadOrCreateNostrRendezvousIdentity,
  loadUiPreferences: persistenceImplementation.loadUiPreferences,
  rendezvousPublicIdentity: rendezvousImplementation.rendezvousPublicIdentity,
  reportNetworkPrivacyRoute: networkPolicyImplementation.reportNetworkPrivacyRoute,
  ensureManagedTorRuntime: networkPolicyImplementation.ensureManagedTorRuntime, testTorSocks: networkPolicyImplementation.testTorSocks,
  saveTransferQueue: persistenceImplementation.saveTransferQueue,
  saveUiPreferences: persistenceImplementation.saveUiPreferences,
  setApplicationNetworkMode: networkPolicyImplementation.setApplicationNetworkMode,
  stopManagedOnion: networkPolicyImplementation.stopManagedOnion,
})

const { loadUiPreferences, saveUiPreferences, sanitizeUiPreferences, loadContacts, saveContact, deleteContact, deleteAllContactsAndVault, loadGroups, saveGroup, deleteGroup, loadTransferQueue, saveTransferQueue, recordRouteAcknowledgement, deletionLedger, deleteManagedFiles } = persistenceImplementation
const { selectRecoveryKit, runRecoveryOperation, exportRecoveryKit, verifyRecoveryKit, importRecoveryKit, saveRecoveryCodes, compromiseModeStatus, configureCompromiseMode, activateCompromiseMode, unlockCompromiseMode, clearEphemeralData } = recoveryImplementation
const { testNostrRelay, testDht, generateMagnet, rendezvousPublicIdentity, loadOrCreateNostrRendezvousIdentity, observedNetworkOperation, publishNostrRendezvous, lookupNostrRendezvous, publishDhtRendezvous, lookupDhtRendezvous, mailboxResultTransport, createGroupMailboxIdentity, publishDirectMailbox, syncDirectMailbox, publishGroupMailbox, syncGroupMailbox, publishDirectDataFrame, syncDirectDataFrames, publishGroupDataFrame, syncGroupDataFrames, createGroupGovernanceProposal, createGroupGovernanceVote, finalizeGroupGovernance, applyGroupGovernance, verifyGroupGovernance, calculateGroupMulticastTopology, createGroupBootstrapLink, publishGroupBootstrapJoin, syncGroupBootstrapRequestsMain, publishGroupBootstrapAdmissionMain, syncGroupBootstrapAdmissionsMain } = rendezvousImplementation
const { prepareIdentityTransparency, ingestIdentityTransparencyBundle, loadIdentityTransparencyStore, witnessIdentityTransparencyCheckpoint, attachIdentityTransparencyWitnesses, publishIdentityTransparencyWitness, lookupIdentityTransparencyWitness, forgetIdentityTransparency } = identityTransparencyImplementation
const { dispatchNativeRequest, backendRequest, restartBackend, flushRendererEvents } = nativeProcessImplementation
const { deriveGroupMediaMaterial, mediaAccelerationInfo } = mediaRelayImplementation
const { setApplicationNetworkMode, networkMode, reportNetworkPrivacyRoute, configureChromiumNetworkPolicy, applyContentProtection, evaluateStoredConversationPolicy, testTorSocks, torControlOptions, managedOnionStatus, createManagedOnion, stopManagedOnion, torRuntimeLaunchOptions, saveTorRuntimePreferences, ensureManagedTorRuntime } = networkPolicyImplementation
const githubUpdater = createGithubUpdater({
  app, dialog, shell, mainWindow: () => mainWindow, networkPolicy,
  canUseNetwork: (mode = activeNetworkMode) => !quitting && !compromiseModeLocked &&
    !transactionalStateRecovery && mode !== 'paused' && mode === activeNetworkMode
})

function installTypedIpc() {
  const authorization = {
    activeRenderer: ({ event }) => Boolean(mainWindow && !mainWindow.isDestroyed() && event.sender === mainWindow.webContents),
    localAuthentication: () => !compromiseModeLocked,
    networkMode: () => activeNetworkMode,
    recoveryMode: () => transactionalStateRecovery ? 'read-only' : 'normal',
    compromiseMode: () => compromiseModeLocked ? 'locked' : 'unlocked',
    verifyPeer: async ({ policy, scope, request }) => {
      if (policy.requiredVerifiedPeer === 'session') {
        const sessionId = String(request?.nativeSessionId || scope?.value || 'primary')
        return verifiedNativeSessions.get(sessionId) === true
      }
      if (policy.requiredVerifiedPeer === 'saved-contact') {
        const contacts = await loadContacts()
        return contacts.some(contact => contact.id === scope.value || normalizeDeviceFingerprint(contact.fingerprint) === normalizeDeviceFingerprint(scope.value))
      }
      if (policy.requiredVerifiedPeer === 'approved-group-member') {
        const group = (await loadGroups()).find(item => item.id === scope.value)
        return Boolean(group && (group.members || []).some(member => member?.approved))
      }
      return true
    },
    auditSink: record => { void appendDiagnostic('operation_authorization', record) },
    authorizePresenceIssue: ({ event }) => {
      if (!mainWindow || mainWindow.isDestroyed() || event.sender !== mainWindow.webContents) throw new Error('The IPC sender is not the active renderer')
      return { focused: mainWindow.isFocused() && !mainWindow.webContents.isLoading() }
    }
  }
  const source = {
    secureVaultHandlePattern,
    nativeVaultCrypto,
    normalizeDeviceFingerprint,
    volatileHistoryVault,
    bootstrapAbuseGuard,
    sealedOfflineOutbox,
    sealedOfflineReplayCache,
    sealOfflineBundle,
    openOfflineBundle,
    createOfflineAcknowledgement,
    verifyOfflineControl,
    createOfflineTombstone,
    fileCapabilities,
    dialog,
    inspectFile,
    defenderStatus,
    defenderScan,
    sanitizeImageFile,
    loadSafeImage,
    saveVoiceClip,
    loadVoiceClip,
    createBondedTransferKey,
    createBondedTransferManifest,
    BondedTransferScheduler,
    BondedPieceAssembler,
    readEncryptedPiece,
    bondedTransferSessions,
    bondedReceiveSessions,
    desktopCapturer,
    gatewayRoutesByNativeSession,
    onionGateway,
    networkQuiescenceRequests,
    clampNumber,
    app,
    clipboard,
    shell,
    exportDiagnostics,
    setContentProtectionEnabled: value => { contentProtectionEnabled = Boolean(value) },
    contentProtectionEnabled: () => contentProtectionEnabled,
    contentProtectionStatus: () => ({
      enabled: contentProtectionEnabled,
      applied: Boolean(contentProtectionLastAppliedAt) && !contentProtectionLastError,
      lastAppliedAt: contentProtectionLastAppliedAt,
      lastReason: contentProtectionLastReason,
      lastError: contentProtectionLastError,
      platform: process.platform,
      limitation: 'Best-effort operating-system capture exclusion; it cannot block privileged, injected, hypervisor, GPU-driver, remote-recipient, or external-camera capture.'
    }),
    diagnosticBuffer,
    appendDiagnostic,
    transferObserver,
    githubUpdater
  }
  const installed = installRuntimeIpc({
    ipcMain,
    implementations: {
      persistence: persistenceImplementation,
      recovery: recoveryImplementation,
      rendezvous: rendezvousImplementation,
      identityTransparency: identityTransparencyImplementation,
      nativeProcess: nativeProcessImplementation,
      mediaRelay: mediaRelayImplementation,
      networkPolicy: networkPolicyImplementation
    },
    source,
    authorization,
    presenceCapabilities: userPresenceCapabilities
  })
  typedIpcRouter = installed.router
}

installTypedIpc()
app.on('ocra-group-invite', code => sendRendererEvent('groupInviteLink', { code }))

function failApplicationStartup(error) {
  if (startupFailureHandled) return
  startupFailureHandled = true
  fatalExitCode = 1
  if (startupWatchdog) clearTimeout(startupWatchdog)
  startupReporter.fail(error)
  const detail = sanitizeDiagnosticText(error?.message || String(error))
  void appendDiagnostic('startup_failed', { message: detail })
  if (!startupSmokeActive && !startupReporter.enabled) {
    const profilePath = app.getPath('userData')
    const recovery = testSandbox
      ? 'This isolated test profile was preserved. Inspect ocra-startup-failure.json and electron.log in the profile directory. Do not reset the profile again until the failure is identified.'
      : 'The anti-rollback guard will not reset or weaken a real profile automatically. If a build already succeeded, REPACKAGE_AND_RUN.bat can repair packaging problems, but missing transactional commits must be restored from the matching profile backup or the profile must be intentionally reset.'
    dialog.showErrorBox('Ocra could not start', `${detail}\n\nProfile: ${profilePath}\n\n${recovery}`)
  }
  app.quit()
}

process.on('uncaughtException', error => { void appendDiagnostic('main_uncaught_exception', { message: error.message, stack: sanitizeDiagnosticText(error.stack || '') }); if (startupSmokeActive) failApplicationStartup(error) })
process.on('unhandledRejection', reason => { void appendDiagnostic('main_unhandled_rejection', { message: reason instanceof Error ? reason.message : String(reason) }); if (startupSmokeActive) failApplicationStartup(reason instanceof Error ? reason : new Error(String(reason))) })

app.whenReady().then(async () => {
  startupReporter.mark('electron-ready')
  startupWatchdog = setTimeout(() => failApplicationStartup(new Error(`Startup exceeded 90 seconds at stage: ${startupReporter.stage}`)), 90000)
  if (!testSandboxExerciseActive && !testSandboxWitnessAgentActive) {
    startupReporter.mark('loading-startup-window')
    const startupColor = '#172638'
    startupWindow = new BrowserWindow({
      width: 480, height: 340, resizable: false, maximizable: false, title: 'Ocra',
      backgroundColor: startupColor, icon: appIcon, show: false,
      ...(process.platform === 'win32' ? {
        titleBarStyle: 'hidden',
        titleBarOverlay: { color: startupColor, symbolColor: '#e4edf7', height: 32 },
      } : {}),
      webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false },
    })
    startupWindow.setMenuBarVisibility(false)
    await startupWindow.loadFile(path.join(app.getAppPath(), 'build', 'startup.html'))
    startupWindow.show()
    startupReporter.mark('startup-window-loaded')
  }
  if (process.platform === 'win32') app.setAppUserModelId('app.ocra.desktop')
  managedTorRuntime = new ManagedTorRuntime({
    rootDir: path.join(app.getPath('userData'), 'managed-tor'),
    testSocks: testTorSocks,
    onStatus: status => sendRendererEvent('torRuntimeStatus', status),
    onDiagnostic: (kind, details) => appendDiagnostic(kind, details)
  })
  nativeSessionPool = new NativeSessionPool({
    maximumSessions: 12,
    resolveExecutable: resolveBackendPath,
    cwd: app.getPath('userData'),
    onEvent: (event, payload) => {
      void savedRendezvousHost?.observe(event, payload).catch(error => appendDiagnostic('reconnect_listener_failed', { message: sanitizeDiagnosticText(error.message) }))
      if (event === 'nativeSessionClosed') {
        const route = gatewayRoutesByNativeSession.get(payload.nativeSessionId)
        if (route) onionGateway.unregister(route)
        gatewayRoutesByNativeSession.delete(payload.nativeSessionId)
      }
      sendRendererEvent(event, payload)
    },
    onDiagnostic: (kind, details) => void appendDiagnostic(kind, details)
  })
  networkPrivacyMonitor = new NetworkPrivacyMonitor({
    preferencesProvider: () => loadUiPreferences(),
    onionStatusProvider: preferences => managedOnionStatus(torControlOptions(preferences)),
    torSocksProbe: (host, port) => testTorSocks(host, port),
    nostrProbe: relay => testNostrRelay(relay),
    dhtProbe: magnet => testDht(magnet),
    mediaRelayStatusProvider: () => mediaRelayPool.status(),
    onUpdate: state => sendRendererEvent('networkPrivacyUpdate', state),
    onDiagnostic: (kind, details) => appendDiagnostic(kind, details),
  })
  let reconnectStatusKey = ''
  savedRendezvousHost = new SavedRendezvousHost({
    status: async () => {
      const preferences = await loadUiPreferences()
      const online = backendReady && !quitting && !compromiseModeLocked && !transactionalStateRecovery && activeNetworkMode !== 'paused' && (activeNetworkMode === 'tor' || Boolean(managedTorRuntime?.current?.running))
        const statusKey = JSON.stringify([online, backendReady, activeNetworkMode, compromiseModeLocked, Boolean(transactionalStateRecovery)])
        if (statusKey !== reconnectStatusKey) {
          reconnectStatusKey = statusKey
          void appendDiagnostic('reconnect_host_status', { online, backendReady, networkMode: activeNetworkMode, locked: compromiseModeLocked, recovering: Boolean(transactionalStateRecovery) })
        }
      const state = online ? await backendRequest('getState') : null
      return { online, mode: activeNetworkMode, preferences, fingerprint: state?.identity?.fingerprint || '' }
    },
    contacts: () => loadContacts(),
    create: contact => nativeSessionPool.create({ label: 'Saved connection listener', expectedFingerprint: contact.fingerprint }),
    close: id => nativeSessionPool.close(id),
    request: (id, command, payload) => nativeSessionPool.request(id, command, payload),
    configure: async (id, preferences) => {
      const state = await nativeSessionPool.request(id, 'getState', {})
      const fields = ['trafficCamouflage', 'highPrivacyRecordBytes', 'highPrivacyIntervalMs', 'highPrivacyMaxDeliveryDelayMs', 'highPrivacyStartPaddingRecords', 'highPrivacyStopPaddingRecords', 'highPrivacyFilePaddingRecords', 'keyRotationHours', 'uploadLimitKbps', 'downloadLimitKbps', 'concurrentTransfers']
      const settings = Object.fromEntries(fields.filter(key => preferences[key] !== undefined).map(key => [key, preferences[key]]))
      await nativeSessionPool.request(id, 'saveSettings', { ...state.settings, ...settings, torOnly: true, torSocksHost: preferences.torSocksHost, torSocksPort: preferences.torSocksPort })
    },
    offer: id => dispatchNativeRequest((command, payload) => nativeSessionPool.request(id, command, payload), 'createOnionOffer', {}, id),
    nostr: payload => publishNostrRendezvous(payload),
    dht: payload => publishDhtRendezvous(payload),
    onError: error => void appendDiagnostic('reconnect_listener_failed', { message: sanitizeDiagnosticText(error.message) }),
  })
  try {
    startupReporter.mark('starting-native-backend')
    startBackend()
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'backend-process-started')
  } catch (error) {
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'backend-process-start-failed', { message: sanitizeDiagnosticText(error.message) }, 'failed')
    sendRendererEvent('backendCrash', { message: sanitizeDiagnosticText(error.message) })
    throw error
  }

  // Exercise-only early window stays paused until the normal security bootstrap reports ready.
  if (testSandboxExerciseActive) {
    recordTestSandboxExerciseBootStage(testSandbox, 'renderer-window-loading')
    await createWindow({ onboardingComplete: false, username: testSandbox.username || `Sandbox${testSandbox.label}`, networkMode: 'paused', torOnly: false, directNetworkConsent: false, screenCaptureProtection: false, onionAutoStart: false, networkPrivacyContinuousTest: false })
    startTestSandboxExerciseOnce('load-complete-fallback'); recordTestSandboxExerciseBootStage(testSandbox, 'transactional-state-initializing')
  }
  let transactionalStatus
  startupReporter.mark('opening-encrypted-state')
  try { transactionalStatus = await ensureTransactionalStateMigrated() }
  catch (error) {
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'transactional-state-initialization-failed', { message: sanitizeDiagnosticText(error.message) }, 'failed')
    throw error
  }
  transactionalStateRecovery = transactionalStatus.readOnly ? transactionalStatus : null
  startupReporter.mark('encrypted-state-opened', { readOnly: transactionalStatus.readOnly })
  if (!transactionalStateRecovery) {
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'sandbox-profile-initializing')
    startupReporter.mark('initializing-profile')
    await initializeTestSandboxProfile(testSandbox, { fs, loadUiPreferences, pathExists, saveUiPreferences, userDataFile })
  }
  if (transactionalStateRecovery) {
    activeNetworkMode = 'paused'
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'transactional-state-read-only-recovery', { reason: sanitizeDiagnosticText(transactionalStateRecovery.recoveryReason) }, 'failed')
    sendRendererEvent('backendCrash', { message: `Encrypted state corruption was quarantined. Ocra is running in read-only recovery mode with networking disabled: ${sanitizeDiagnosticText(transactionalStateRecovery.recoveryReason)}` })
    await appendDiagnostic('transactional-state-read-only-recovery', { sequence: transactionalStateRecovery.sequence, quarantinedFiles: transactionalStateRecovery.quarantinedFiles, reason: sanitizeDiagnosticText(transactionalStateRecovery.recoveryReason) })
  }
  compromiseModeController = new CompromiseModeController({
    deriveKey: deriveCompromiseKey,
    loadState: async () => await getTransactionalStateStore().readCollection('compromiseModeState', {}),
    saveState: async state => await getTransactionalStateStore().replaceCollection('compromiseModeState', state, 'compromise-mode-state')
  })
  if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'compromise-mode-status-check')
  const initialCompromiseStatus = await compromiseModeController.status()
  startupReporter.mark('security-state-loaded')
  compromiseModeLocked = Boolean(initialCompromiseStatus.locked)
  if (compromiseModeLocked) {
    const current = await loadUiPreferences()
    if (!transactionalStateRecovery) await saveUiPreferences({ ...current, networkMode: 'paused', torOnly: false, directNetworkConsent: false })
    activeNetworkMode = 'paused'
    if (backend && !backend.killed) backend.kill()
    backendReady = false
    if (testSandboxExerciseActive) recordTestSandboxExerciseBootStage(testSandbox, 'compromise-mode-locked', { reason: 'Compromise mode is locked' }, 'failed')
  }
  if (startupSmokeActive) {
    startupReporter.mark('configuring-offline-test')
    const preferences = await loadUiPreferences()
    await saveUiPreferences({ ...preferences, onboardingComplete: false, networkMode: 'paused', torOnly: false, directNetworkConsent: false, onionAutoStart: false, networkPrivacyContinuousTest: false, screenCaptureProtection: false })
  }
  if (testSandboxWitnessAgentActive) {
    if (transactionalStateRecovery || compromiseModeLocked) throw new Error('A sandbox witness agent requires a healthy writable profile')
    const deadline = Date.now() + 15_000
    while (!backendReady && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50))
    if (!backendReady) throw new Error('The sandbox witness agent native backend did not become ready')
    stopSandboxWitnessAgent = await runSandboxWitnessAgent({
      testSandbox,
      processRequest: processSandboxWitnessRequest,
      onDiagnostic: (kind, details) => { void appendDiagnostic(kind, details) }
    })
    if (startupWatchdog) { clearTimeout(startupWatchdog); startupWatchdog = null }
    startupReporter.mark('sandbox-witness-agent-ready', { label: testSandbox.label })
    return
  }
  if (!mainWindow || mainWindow.isDestroyed()) await createWindow()
  if (startupSmokeActive) {
    if (!backendReady || transactionalStateRecovery || compromiseModeLocked) throw new Error('The native backend and encrypted state must be healthy for the startup test.')
    startupReporter.mark('checking-renderer-and-bridge')
    const report = await mainWindow.webContents.executeJavaScript(`new Promise((resolve, reject) => {
      const deadline = Date.now() + 15000;
      const check = () => {
        const logo = document.querySelector('.ocra-welcome img');
        const setup = document.querySelector('.first-run-card');
        if (window.gpq && setup && logo?.complete && logo.naturalWidth > 0) resolve({ bridge: true, setup: true, logo: true, title: document.title });
        else if (Date.now() > deadline) reject(new Error('The Ocra setup screen, logo, or secure desktop bridge did not load.'));
        else setTimeout(check, 100);
      };
      check();
    })`)
    if (report.title !== 'Ocra') throw new Error('The packaged interface has an unexpected title.')
    startupReporter.complete({ ...report, backend: true, encryptedState: true, networkMode: 'paused' })
    app.quit()
    return
  }
  if (testSandboxExerciseActive && !transactionalStateRecovery && !compromiseModeLocked) recordTestSandboxExerciseBootStage(testSandbox, 'application-security-initialized', { backendReady: Boolean(backendReady) }, 'ready')
  if (!compromiseModeLocked && !transactionalStateRecovery) startFullDataSeedMaintenance()
  // Poll independently of Tor discovery and optional network-health probes.
  // Those operations can wait on external networks; saved listeners must still
  // react when the user enables networking through Settings meanwhile.
  if ((!testSandbox || process.env.GPQ_TEST_SAVED_LISTENERS === '1') && !startupSmokeActive) savedRendezvousHost.start()
  if (process.env.OCRA_LOCAL_API === '1' && !startupSmokeActive && !testSandboxExerciseActive && !compromiseModeLocked && !transactionalStateRecovery) {
    try {
      localMessagingApi = await createLocalMessagingApi({
        authorizeEvents: () => !compromiseModeLocked && !transactionalStateRecovery,
        port: Number(process.env.OCRA_LOCAL_API_PORT || 0),
        status: () => ({ version: 1, backendOnline: backendReady, networkMode: activeNetworkMode, sessions: [...verifiedNativeSessions].map(([id, peerVerified]) => ({ id, verified: peerVerified && locallyVerifiedSessions.get(id) === true })) }),
        sendMessage: async ({ text, sessionId }) => {
          if (compromiseModeLocked || transactionalStateRecovery || !backendReady || activeNetworkMode === 'paused') throw new Error('Messaging is unavailable while locked, recovering, offline, or paused')
          if (!verifiedNativeSessions.get(sessionId) || !locallyVerifiedSessions.get(sessionId)) throw new Error('Verify both sides of this session in Ocra before sending')
          const requester = sessionId === 'primary' ? backendRequest : (command, payload) => nativeSessionPool.request(sessionId, command, payload)
          return dispatchNativeRequest(requester, 'sendChat', { text }, sessionId)
        }
      })
      await fs.promises.writeFile(userDataFile('local-api.json'), JSON.stringify({ url: localMessagingApi.url, token: localMessagingApi.token, pid: process.pid }), { mode: 0o600 })
      await appendDiagnostic('local_api_started', { url: localMessagingApi.url })
    } catch (error) {
      await localMessagingApi?.close().catch(() => {})
      localMessagingApi = null
      await appendDiagnostic('local_api_failed', { message: sanitizeDiagnosticText(error.message) })
    }
  }
  try {
    let preferences = await loadUiPreferences()
    if (transactionalStateRecovery) throw new Error(`Encrypted state recovery mode is active: ${transactionalStateRecovery.recoveryReason}`)
    await managedTorRuntime.discover()
    if (compromiseModeLocked) {
      await managedTorRuntime.stop({ shutdown: true }).catch(() => {})
      sendRendererEvent('compromiseModeActivated', initialCompromiseStatus)
    }
    if (!compromiseModeLocked && networkMode(preferences) === 'tor' && preferences.torRuntimeAutoStart !== false) {
      preferences = await ensureManagedTorRuntime(preferences, { installIfMissing: true })
      activeNetworkMode = 'tor'
    }
    if (!compromiseModeLocked && networkMode(preferences) !== 'paused' && preferences.onionAutoStart && await loadManagedOnionCredential()) {
      const status = await createManagedOnion({ host: preferences.torControlHost, port: preferences.torControlPort, cookiePath: preferences.torControlCookiePath, virtualPort: preferences.onionVirtualPort, localPort: preferences.onionLocalPort })
      sendRendererEvent('managedOnionStatus', status)
    }
  } catch (error) {
    const current = await loadUiPreferences()
    const paused = transactionalStateRecovery || compromiseModeLocked ? sanitizeUiPreferences({ ...current, networkMode: 'paused', torOnly: false, directNetworkConsent: false }) : await saveUiPreferences({ ...current, networkMode: 'paused', torOnly: false, directNetworkConsent: false })
    if (mainWindow && !mainWindow.isDestroyed()) await configureChromiumNetworkPolicy(mainWindow.webContents.session, paused)
    activeNetworkMode = 'paused'
    sendRendererEvent('torRuntimeStatus', { state: 'failed', running: false, detail: sanitizeDiagnosticText(error.message), error: sanitizeDiagnosticText(error.message) })
    sendRendererEvent('managedOnionStatus', { configured: Boolean(await loadManagedOnionCredential().catch(() => null)), active: false, error: sanitizeDiagnosticText(error.message) })
  }
  if (!compromiseModeLocked && !transactionalStateRecovery) await networkPrivacyMonitor.start().catch(error => appendDiagnostic('network_privacy_start_failed', { message: sanitizeDiagnosticText(error.message) }))
  app.on('activate', async () => {
    if (BrowserWindow.getAllWindows().length === 0) await createWindow()
  })
}).catch(failApplicationStartup)

app.on('before-quit', event => {
  if (quitting) return
  event.preventDefault()
  quitting = true
  githubUpdater.cancel()
  if (startupWatchdog) clearTimeout(startupWatchdog)
  const shutdownDeadline = setTimeout(() => app.exit(fatalExitCode), 8000)
  const finish = async () => {
    try { await localMessagingApi?.close(); if (localMessagingApi) await fs.promises.unlink(userDataFile('local-api.json')) } catch {}
    try { await savedRendezvousHost?.stop() } catch {}
    try { if (stopSandboxWitnessAgent) await stopSandboxWitnessAgent() } catch {}
    stopSandboxWitnessAgent = null
    try { if (backend && backend.stdin.writable) await backendRequest('shutdown') } catch {}
    try { backend?.kill() } catch {}
    try { await nativeSessionPool?.closeAll() } catch {}
    try { await mediaRelayPool.disconnect() } catch {}
    try { await onionGateway.close() } catch {}
    try {
      const preferences = await loadUiPreferences()
      await stopManagedOnion({ host: preferences.torControlHost, port: preferences.torControlPort, cookiePath: preferences.torControlCookiePath }, false)
    } catch {}
    try { await managedTorRuntime?.shutdown() } catch {}
    networkPrivacyMonitor?.stop()
    try { await clearEphemeralData() } catch {}
    clearTimeout(shutdownDeadline)
    if (fatalExitCode) app.exit(fatalExitCode)
    else app.quit()
  }
  void finish()
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
