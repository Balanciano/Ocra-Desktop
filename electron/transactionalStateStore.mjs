import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { syncDirectory } from './filesystemDurability.mjs'

const protocol = 'GPQ-TransactionalState/1'
const arrayCollections = Object.freeze([
  'contacts',
  'permanentGroups',
  'governanceEpochs',
  'routeAcknowledgements',
  'transparencyHistory',
  'deletionRecords',
  'transferCheckpoints',
  'vaultHandleReferences'
])
const objectCollections = Object.freeze([
  'compromiseModeState',
  'uiPreferences',
  'torCredentials',
  'recoveryMetadata',
  'migrationState'
])
const allowedCollections = Object.freeze([...arrayCollections, ...objectCollections])
const maximumStateBytes = 2_500_000
const maximumCommits = 10000
const hashPattern = /^[0-9a-f]{64}$/
const handlePattern = /^gpqvault:v1:[0-9a-f]{64}$/

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]))
}

function canonicalBytes(value) {
  return Buffer.from(JSON.stringify(stableValue(value)), 'utf8')
}

function hashBytes(value) {
  return createHash('sha256').update(value).digest('hex')
}

function clone(value) {
  return JSON.parse(JSON.stringify(value))
}

function emptyState() {
  return Object.fromEntries([
    ...arrayCollections.map(name => [name, []]),
    ...objectCollections.map(name => [name, {}])
  ])
}

function sanitizeState(value = {}) {
  const result = emptyState()
  for (const name of arrayCollections) result[name] = Array.isArray(value?.[name]) ? clone(value[name]) : []
  for (const name of objectCollections) result[name] = value?.[name] && typeof value[name] === 'object' && !Array.isArray(value[name]) ? clone(value[name]) : {}
  return result
}

function collectVaultHandles(value, output = new Set(), budget = { nodes: 0 }, depth = 0) {
  if (budget.nodes >= 100000 || depth > 64 || output.size >= 4096) return output
  budget.nodes += 1
  if (typeof value === 'string') {
    if (handlePattern.test(value)) output.add(value)
    return output
  }
  if (Array.isArray(value)) {
    for (const item of value) collectVaultHandles(item, output, budget, depth + 1)
    return output
  }
  if (value && typeof value === 'object') for (const item of Object.values(value)) collectVaultHandles(item, output, budget, depth + 1)
  return output
}

function validSequence(value) {
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : -1
}

async function durableWrite(target, bytes) {
  const temporary = `${target}.${randomUUID()}.tmp`
  await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 })
  const handle = await fs.promises.open(temporary, 'wx', 0o600)
  try {
    await handle.writeFile(bytes)
    await handle.sync()
  } finally {
    await handle.close()
  }
  await fs.promises.rename(temporary, target)
  await syncDirectory(path.dirname(target))
}

function sequenceFile(sequence) {
  return String(sequence).padStart(16, '0')
}

function recoveryError(message, latest = null) {
  const error = new Error(message)
  error.lastVerified = latest
  return error
}

export class TransactionalEncryptedStateStore {
  constructor({ rootDir, crypto, failureInjector = null }) {
    this.rootDir = path.resolve(rootDir)
    this.commitDir = path.join(this.rootDir, 'commits')
    this.stagingDir = path.join(this.rootDir, 'staging')
    this.quarantineDir = path.join(this.rootDir, 'quarantine')
    this.markerFile = path.join(this.rootDir, 'commit.marker')
    this.crypto = crypto
    this.failureInjector = typeof failureInjector === 'function' ? failureInjector : null
    this.handle = ''
    this.current = null
    this.mutation = Promise.resolve()
    this.mode = 'normal'
    this.recoveryReason = ''
    this.quarantineCount = 0
  }

  async checkpoint(name, context = {}) {
    if (this.failureInjector) await this.failureInjector(name, clone(context))
  }

  enqueue(operation) {
    const next = this.mutation.then(operation, operation)
    this.mutation = next.catch(() => {})
    return next
  }

  async ensureDirectories() {
    await Promise.all([
      fs.promises.mkdir(this.commitDir, { recursive: true, mode: 0o700 }),
      fs.promises.mkdir(this.stagingDir, { recursive: true, mode: 0o700 }),
      fs.promises.mkdir(this.quarantineDir, { recursive: true, mode: 0o700 })
    ])
  }

  async ensureHandle() {
    if (handlePattern.test(this.handle)) return this.handle
    const found = await this.crypto.findHandle('generic', 'transactional-encrypted-state')
    if (handlePattern.test(String(found || ''))) this.handle = found
    else this.handle = await this.crypto.generateHandle('generic', 'transactional-encrypted-state')
    if (!handlePattern.test(String(this.handle || ''))) throw new Error('The transactional state vault capability is unavailable')
    return this.handle
  }

  async quarantine(file, reason) {
    const source = path.resolve(file)
    if (!source.startsWith(`${this.rootDir}${path.sep}`)) return
    const exists = await fs.promises.stat(source).then(() => true).catch(() => false)
    if (!exists) return
    const target = path.join(this.quarantineDir, `${path.basename(file)}.${Date.now()}.${randomUUID()}.${String(reason || 'invalid').replace(/[^a-z0-9-]/gi, '-').slice(0, 48)}.quarantine`)
    await fs.promises.rename(source, target).catch(async () => {
      const value = await fs.promises.readFile(source).catch(() => null)
      if (value) await durableWrite(target, value)
      await fs.promises.rm(source, { force: true }).catch(() => {})
    })
    this.quarantineCount += 1
  }

  async readMarker() {
    try {
      const bytes = await fs.promises.readFile(this.markerFile)
      if (!bytes.length || bytes.length > 4096) throw new Error('The transactional commit marker is invalid')
      const marker = JSON.parse(bytes.toString('utf8'))
      const sequence = validSequence(marker?.sequence)
      if (marker?.version !== 1 || marker?.protocol !== protocol || sequence < 1 || !hashPattern.test(String(marker.commitHash || '')) || !hashPattern.test(String(marker.stateHash || ''))) throw new Error('The transactional commit marker is invalid')
      return { sequence, commitHash: marker.commitHash, stateHash: marker.stateHash, committedAt: String(marker.committedAt || '') }
    } catch (error) {
      if (error?.code === 'ENOENT') return null
      await this.quarantine(this.markerFile, 'invalid-commit-marker')
      return null
    }
  }

  async readCommitFiles() {
    const names = await fs.promises.readdir(this.commitDir).catch(() => [])
    const values = []
    for (const name of names) {
      if (!/^\d{16}\.commit$/.test(name)) {
        await this.quarantine(path.join(this.commitDir, name), 'unexpected-commit-name')
        continue
      }
      const sequence = Number(name.slice(0, 16))
      if (!Number.isSafeInteger(sequence) || sequence < 1) {
        await this.quarantine(path.join(this.commitDir, name), 'invalid-sequence')
        continue
      }
      values.push({ sequence, file: path.join(this.commitDir, name) })
    }
    return values.sort((left, right) => left.sequence - right.sequence)
  }

  async readCommit(file) {
    const bytes = await fs.promises.readFile(file)
    if (!bytes.length || bytes.length > maximumStateBytes * 2) throw new Error('The transactional commit exceeds its safety bound')
    const record = JSON.parse(bytes.toString('utf8'))
    const sequence = validSequence(record?.sequence)
    if (record?.version !== 1 || record?.protocol !== protocol || sequence < 1 || (!hashPattern.test(String(record.previousCommitHash || '')) && sequence !== 1) || (!hashPattern.test(String(record.previousStateHash || '')) && sequence !== 1) || !hashPattern.test(String(record.stateHash || '')) || !hashPattern.test(String(record.commitHash || '')) || !handlePattern.test(String(record.vaultHandleRef || ''))) throw new Error('The transactional commit metadata is invalid')
    const unsigned = { ...record }
    delete unsigned.commitHash
    if (hashBytes(canonicalBytes(unsigned)) !== record.commitHash) throw new Error('The transactional commit hash is invalid')
    return { ...record, sequence }
  }

  async openCommit(record) {
    const aad = canonicalBytes({ protocol, sequence: String(record.sequence), previousCommitHash: record.previousCommitHash, previousStateHash: record.previousStateHash, stateHash: record.stateHash, createdAt: record.createdAt, transactionId: record.transactionId })
    let clear = null
    try {
      clear = await this.crypto.open(this.handle, record.sealed, aad)
      if (!Buffer.isBuffer(clear) || !clear.length || clear.length > maximumStateBytes || hashBytes(clear) !== record.stateHash) throw new Error('The transactional state payload failed authentication')
      return sanitizeState(JSON.parse(clear.toString('utf8')))
    } finally {
      aad.fill(0)
      if (Buffer.isBuffer(clear)) clear.fill(0)
    }
  }

  async includeQuarantinedCommits(files, protectedValue) {
    const protectedSequence = validSequence(protectedValue?.sequence)
    const protectedHash = String(protectedValue?.commitHash || '')
    if (protectedSequence < 1 || protectedSequence > maximumCommits || !hashPattern.test(protectedHash)) return files
    const present = new Map(files.map(item => [item.sequence, item]))
    let firstMissing = 1
    while (firstMissing <= protectedSequence && present.has(firstMissing)) firstMissing += 1
    if (firstMissing > protectedSequence) return files

    const candidates = new Map()
    const entries = await fs.promises.readdir(this.quarantineDir, { withFileTypes: true })
    if (entries.length > maximumCommits) return files
    for (const entry of entries) {
      const match = /^(\d{16})\.commit\.\d+\.[a-f0-9-]{36}\.(?:inconsistent-state|missing-chain-link|rollback-detected)\.quarantine$/.exec(entry.name)
      if (!entry.isFile() || !match) continue
      const sequence = Number(match[1])
      const paths = candidates.get(sequence) || []
      paths.push(path.join(this.quarantineDir, entry.name))
      candidates.set(sequence, paths)
    }

    const recovered = []
    let expectedHash = protectedHash
    for (let sequence = protectedSequence; sequence >= firstMissing; sequence -= 1) {
      const live = present.get(sequence)
      let match
      for (const file of live ? [live.file] : candidates.get(sequence) || []) {
        const record = await this.readCommit(file).catch(() => null)
        if (record?.sequence === sequence && record.commitHash === expectedHash) {
          match = record
          if (!live) recovered.push({ sequence, file, recovered: record })
          break
        }
      }
      if (!match) return files
      expectedHash = match.previousCommitHash
    }
    return [...files, ...recovered].sort((left, right) => left.sequence - right.sequence)
  }

  async verifyChain(files, protectedValue, marker) {
    if (files.length > maximumCommits) throw new Error('The transactional state has too many commits')
    const protectedSequence = validSequence(protectedValue?.sequence)
    const protectedHash = String(protectedValue?.commitHash || '')
    if (protectedSequence < 0 || (protectedSequence > 0 && !hashPattern.test(protectedHash))) throw new Error('The vault anti-rollback value is invalid')
    if (!files.length) {
      if (protectedSequence !== 0) throw new Error('The vault anti-rollback value is ahead of all transactional commits')
      return null
    }
    const bySequence = new Map(files.map(value => [value.sequence, value]))
    const highest = files.at(-1).sequence
    if (highest < protectedSequence) {
      for (const item of files) await this.quarantine(item.file, 'rollback-detected')
      if (marker) await this.quarantine(this.markerFile, 'rollback-detected')
      throw new Error('Transactional state rollback was detected')
    }
    if (highest > protectedSequence + 1) for (const item of files.filter(value => value.sequence > protectedSequence + 1)) await this.quarantine(item.file, 'uncommitted-future-state')
    const verificationLimit = Math.min(highest, protectedSequence + 1)
    let previousCommitHash = ''
    let previousStateHash = ''
    let latest = null
    for (let sequence = 1; sequence <= verificationLimit; sequence += 1) {
      const item = bySequence.get(sequence)
      if (!item) {
        for (const candidate of files.filter(value => value.sequence >= sequence)) await this.quarantine(candidate.file, 'missing-chain-link')
        if (marker) await this.quarantine(this.markerFile, 'missing-chain-link')
        throw recoveryError(`The transactional state chain is missing commit ${sequence}`, latest)
      }
      let record
      try {
        record = await this.readCommit(item.file)
        if (record.sequence !== sequence || record.previousCommitHash !== previousCommitHash || record.previousStateHash !== previousStateHash) throw new Error('The transactional state hash chain is inconsistent')
      } catch (error) {
        for (const candidate of files.filter(value => !value.recovered && value.sequence >= sequence)) await this.quarantine(candidate.file, 'inconsistent-state')
        throw recoveryError(error.message, latest)
      }
      previousCommitHash = record.commitHash
      previousStateHash = record.stateHash
      // The protected commit hash authenticates all previous commit hashes and their
      // encrypted payloads. Only the protected snapshot and pending successor need opening.
      if (sequence === protectedSequence && record.commitHash !== protectedHash) {
        for (const candidate of files.filter(value => !value.recovered && value.sequence >= sequence)) await this.quarantine(candidate.file, 'rollback-or-substitution')
        throw new Error('Transactional state rollback or commit substitution was detected')
      }
      if (sequence >= protectedSequence) {
        let state
        try {
          state = await this.openCommit(record)
        } catch (error) {
          // A busy or unavailable vault is not evidence that a commit is corrupt.
          throw recoveryError(error.message, latest)
        }
        latest = { sequence, commitHash: record.commitHash, stateHash: record.stateHash, state, record }
        if (sequence === protectedSequence) {
          for (const candidate of files.filter(value => value.recovered)) {
            const target = path.join(this.commitDir, `${sequenceFile(candidate.sequence)}.commit`)
            const restored = { ...candidate.recovered, sequence: String(candidate.sequence) }
            await durableWrite(target, canonicalBytes(restored))
          }
        }
      }
    }
    if (protectedSequence > 0) {
      if (!latest || latest.sequence < protectedSequence) throw recoveryError('The vault-authorized transactional snapshot is unavailable', latest)
      const protectedCommit = bySequence.get(protectedSequence)
      const protectedRecord = protectedCommit ? await this.readCommit(protectedCommit.file).catch(() => null) : null
      if (!protectedRecord || protectedRecord.commitHash !== protectedHash) {
        for (const candidate of files) await this.quarantine(candidate.file, 'rollback-or-substitution')
        if (marker) await this.quarantine(this.markerFile, 'rollback-or-substitution')
        throw new Error('Transactional state rollback or commit substitution was detected')
      }
    }
    if (marker) {
      const markerRecord = bySequence.get(marker.sequence)
      let validMarker = false
      if (markerRecord && marker.sequence <= verificationLimit) {
        const record = await this.readCommit(markerRecord.file).catch(() => null)
        validMarker = Boolean(record && record.commitHash === marker.commitHash && record.stateHash === marker.stateHash)
      }
      if (!validMarker || marker.sequence < protectedSequence || marker.sequence > protectedSequence + 1) await this.quarantine(this.markerFile, 'inconsistent-commit-marker')
    }
    if (highest === protectedSequence + 1 && latest?.sequence === highest) {
      await this.checkpoint('recovery.beforeAntiRollbackAdvance', { sequence: highest })
      const advanced = await this.crypto.advanceAntiRollback(protectedSequence, protectedHash, highest, latest.commitHash)
      if (!advanced) throw recoveryError('The interrupted transactional commit could not be finalized', protectedSequence > 0 && latest?.sequence > protectedSequence ? null : latest)
      await this.checkpoint('recovery.afterAntiRollbackAdvance', { sequence: highest })
    }
    return latest
  }

  async writeStage(target, bytes, context) {
    await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 })
    await this.checkpoint('commit.beforeStageOpen', context)
    const handle = await fs.promises.open(target, 'wx', 0o600)
    try {
      await this.checkpoint('commit.afterStageOpen', context)
      await handle.writeFile(bytes)
      await this.checkpoint('commit.afterStageWrite', context)
      await handle.sync()
      await this.checkpoint('commit.afterStageFsync', context)
    } finally {
      await handle.close()
    }
  }

  async writeMarker(marker, context, prefix = 'commit') {
    const temporary = `${this.markerFile}.${randomUUID()}.tmp`
    const bytes = canonicalBytes(marker)
    await this.checkpoint(`${prefix}.beforeMarkerOpen`, context)
    const handle = await fs.promises.open(temporary, 'wx', 0o600)
    try {
      await this.checkpoint(`${prefix}.afterMarkerOpen`, context)
      await handle.writeFile(bytes)
      await this.checkpoint(`${prefix}.afterMarkerWrite`, context)
      await handle.sync()
      await this.checkpoint(`${prefix}.afterMarkerFsync`, context)
    } finally {
      await handle.close()
    }
    await fs.promises.rename(temporary, this.markerFile)
    await this.checkpoint(`${prefix}.afterMarkerRename`, context)
    await syncDirectory(this.rootDir)
    await this.checkpoint(`${prefix}.afterMarkerDirectoryFsync`, context)
  }

  async initializeUnlocked() {
    if (this.current) return this.status()
    await this.ensureDirectories()
    await this.ensureHandle()
    const stages = await fs.promises.readdir(this.stagingDir).catch(() => [])
    for (const name of stages) await this.quarantine(path.join(this.stagingDir, name), 'orphaned-write-ahead-stage')
    const rootEntries = await fs.promises.readdir(this.rootDir, { withFileTypes: true }).catch(() => [])
    for (const entry of rootEntries) {
      if (entry.isFile() && /^commit\.marker\..+\.tmp$/.test(entry.name)) await this.quarantine(path.join(this.rootDir, entry.name), 'orphaned-commit-marker-stage')
    }
    const protectedValue = await this.crypto.getAntiRollback()
    const marker = await this.readMarker()
    const files = await this.includeQuarantinedCommits(await this.readCommitFiles(), protectedValue)
    let latest
    try {
      latest = await this.verifyChain(files, protectedValue, marker)
    } catch (error) {
      const candidate = error?.lastVerified
      const protectedSequence = validSequence(protectedValue?.sequence)
      const protectedHash = String(protectedValue?.commitHash || '')
      if (candidate && candidate.sequence === protectedSequence && candidate.commitHash === protectedHash) {
        this.current = candidate
        this.mode = 'read-only-recovery'
        this.recoveryReason = String(error.message || 'Transactional corruption was quarantined').slice(0, 512)
        return this.status()
      }
      if (await fs.promises.stat(this.markerFile).then(() => true).catch(() => false)) await this.quarantine(this.markerFile, 'recovery-verification-failed')
      throw error
    }
    if (!latest) latest = await this.commitState(emptyState(), 'genesis', { sequence: 0, commitHash: '', stateHash: '' })
    this.current = latest
    await this.writeMarker({ version: 1, protocol, sequence: String(latest.sequence), commitHash: latest.commitHash, stateHash: latest.stateHash, committedAt: new Date().toISOString() }, { sequence: latest.sequence }, 'initialize')
    return this.status()
  }

  initialize() {
    return this.enqueue(() => this.initializeUnlocked())
  }

  async commitState(stateValue, reason, previous) {
    if (this.mode !== 'normal') throw new Error('The transactional state store is in read-only recovery mode')
    const state = sanitizeState(stateValue)
    state.vaultHandleReferences = []
    const discoveredHandles = collectVaultHandles(state)
    discoveredHandles.add(this.handle)
    state.vaultHandleReferences = [...discoveredHandles].sort().slice(0, 4096)
    const clear = canonicalBytes(state)
    if (clear.length > maximumStateBytes) {
      clear.fill(0)
      throw new Error('The transactional state exceeded its encrypted safety bound')
    }
    const sequence = previous.sequence + 1
    const transactionId = randomUUID()
    const createdAt = new Date().toISOString()
    const stateHash = hashBytes(clear)
    const aadObject = { protocol, sequence: String(sequence), previousCommitHash: previous.commitHash, previousStateHash: previous.stateHash, stateHash, createdAt, transactionId }
    const aad = canonicalBytes(aadObject)
    let sealed
    try {
      sealed = await this.crypto.seal(this.handle, clear, aad)
    } finally {
      clear.fill(0)
      aad.fill(0)
    }
    const unsigned = {
      version: 1,
      protocol,
      sequence: String(sequence),
      previousCommitHash: previous.commitHash,
      previousStateHash: previous.stateHash,
      stateHash,
      createdAt,
      transactionId,
      reason: String(reason || 'state-update').slice(0, 128),
      vaultHandleRef: this.handle,
      sealed
    }
    const record = { ...unsigned, commitHash: hashBytes(canonicalBytes(unsigned)) }
    const context = { sequence, transactionId, commitHash: record.commitHash, stateHash }
    const stageFile = path.join(this.stagingDir, `${sequenceFile(sequence)}.${transactionId}.stage`)
    const commitFile = path.join(this.commitDir, `${sequenceFile(sequence)}.commit`)
    await this.writeStage(stageFile, canonicalBytes(record), context)
    if (await fs.promises.stat(commitFile).then(() => true).catch(() => false)) {
      await this.quarantine(stageFile, 'duplicate-sequence-stage')
      throw new Error('The transactional commit sequence already exists')
    }
    await this.checkpoint('commit.beforeCommitRename', context)
    await fs.promises.rename(stageFile, commitFile)
    await this.checkpoint('commit.afterCommitRename', context)
    await syncDirectory(this.commitDir)
    await this.checkpoint('commit.afterCommitDirectoryFsync', context)
    await this.writeMarker({ version: 1, protocol, sequence: String(sequence), commitHash: record.commitHash, stateHash, committedAt: createdAt }, context)
    await this.checkpoint('commit.beforeAntiRollbackAdvance', context)
    const advanced = await this.crypto.advanceAntiRollback(previous.sequence, previous.commitHash, sequence, record.commitHash)
    if (!advanced) {
      await this.quarantine(commitFile, 'anti-rollback-advance-failed')
      await this.quarantine(this.markerFile, 'anti-rollback-advance-failed')
      if (previous.sequence > 0) await this.writeMarker({ version: 1, protocol, sequence: String(previous.sequence), commitHash: previous.commitHash, stateHash: previous.stateHash, committedAt: new Date().toISOString() }, { sequence: previous.sequence }, 'rollback')
      throw new Error('The vault rejected the transactional state sequence advance')
    }
    await this.checkpoint('commit.afterAntiRollbackAdvance', context)
    return { sequence, commitHash: record.commitHash, stateHash, state, record }
  }

  transaction(mutator, reason = 'state-update') {
    return this.enqueue(async () => {
      await this.initializeUnlocked()
      if (this.mode !== 'normal') throw new Error('The transactional state store is in read-only recovery mode')
      const next = clone(this.current.state)
      const result = await mutator(next)
      const committed = await this.commitState(next, reason, this.current)
      this.current = committed
      return result === undefined ? clone(committed.state) : result
    })
  }

  readCollection(name, fallback = undefined) {
    return this.enqueue(async () => {
      await this.initializeUnlocked()
      if (!allowedCollections.includes(name)) throw new Error('The requested transactional state collection is not allowed')
      const value = this.current.state[name]
      if (objectCollections.includes(name)) return Object.keys(value || {}).length ? clone(value) : fallback
      return Array.isArray(value) && value.length ? clone(value) : fallback
    })
  }

  replaceCollection(name, value, reason = '') {
    if (!allowedCollections.includes(name)) return Promise.reject(new Error('The requested transactional state collection is not allowed'))
    return this.transaction(state => {
      state[name] = objectCollections.includes(name) ? clone(value && typeof value === 'object' && !Array.isArray(value) ? value : {}) : clone(Array.isArray(value) ? value : [])
    }, reason || `replace-${name}`)
  }

  async snapshot() {
    await this.initialize()
    return clone(this.current.state)
  }

  async enterReadOnlyRecovery(reason) {
    await this.initialize()
    this.mode = 'read-only-recovery'
    this.recoveryReason = String(reason || 'Transactional state recovery requires manual review').slice(0, 512)
    return this.status()
  }

  async status() {
    return {
      protocol,
      initialized: Boolean(this.current),
      sequence: this.current?.sequence || 0,
      commitHash: this.current?.commitHash || '',
      stateHash: this.current?.stateHash || '',
      collections: allowedCollections,
      maximumStateBytes,
      vaultHandleRef: this.handle,
      mode: this.mode,
      readOnly: this.mode !== 'normal',
      recoveryReason: this.recoveryReason,
      quarantinedFiles: this.quarantineCount
    }
  }
}

export const transactionalStateConstants = Object.freeze({ protocol, allowedCollections, arrayCollections, objectCollections, maximumStateBytes })
