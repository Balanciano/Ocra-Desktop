import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const migrationVersion = 2
const migrationProtocol = 'GPQ-StateCutover/2'
const collectionNames = Object.freeze([
  'contacts',
  'permanentGroups',
  'governanceEpochs',
  'routeAcknowledgements',
  'transparencyHistory',
  'deletionRecords',
  'transferCheckpoints',
  'compromiseModeState',
  'uiPreferences',
  'torCredentials',
  'recoveryMetadata'
])

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableValue(value[key])]))
}

function canonicalBytes(value) {
  return Buffer.from(JSON.stringify(stableValue(value)), 'utf8')
}

function collectionCount(value) {
  if (Array.isArray(value)) return value.length
  if (value && typeof value === 'object') return Object.keys(value).length
  return value == null ? 0 : 1
}

export function hashMigrationValue(value) {
  return createHash('sha256').update(canonicalBytes(value)).digest('hex')
}

export function migrationCollectionManifest(state) {
  return Object.fromEntries(collectionNames.map(name => [name, {
    count: collectionCount(state?.[name]),
    hash: hashMigrationValue(state?.[name] ?? (name.endsWith('State') || name === 'uiPreferences' || name === 'torCredentials' || name === 'recoveryMetadata' ? {} : []))
  }]))
}

export function createMigrationRecord(state, sourceSummary = {}) {
  const startedAt = Number.isFinite(Date.parse(sourceSummary.startedAt)) ? new Date(sourceSummary.startedAt).toISOString() : new Date().toISOString()
  const completedAt = new Date().toISOString()
  const record = {
    protocol: migrationProtocol,
    version: migrationVersion,
    migrationId: randomUUID(),
    startedAt,
    completedAt,
    source: String(sourceSummary.source || 'legacy-encrypted-stores').slice(0, 128),
    collections: migrationCollectionManifest(state),
    cleanup: {
      completed: false,
      completedAt: '',
      filesRemoved: 0,
      directoriesRemoved: 0,
      bytesProcessed: 0,
      residualArtifacts: []
    }
  }
  record.manifestHash = hashMigrationValue({ protocol: record.protocol, version: record.version, migrationId: record.migrationId, startedAt: record.startedAt, completedAt: record.completedAt, source: record.source, collections: record.collections })
  return record
}

export function verifyMigrationRecordIntegrity(record) {
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
  if (!record || record.protocol !== migrationProtocol || record.version !== migrationVersion || !uuid.test(String(record.migrationId || '')) || !Number.isFinite(Date.parse(record.startedAt)) || !Number.isFinite(Date.parse(record.completedAt)) || typeof record.source !== 'string' || !record.source || record.source.length > 128 || !record.collections || typeof record.collections !== 'object' || Array.isArray(record.collections) || Object.keys(record.collections).length !== collectionNames.length || !/^[0-9a-f]{64}$/.test(String(record.manifestHash || ''))) throw new Error('The transactional cutover record is missing or invalid')
  for (const name of collectionNames) {
    const value = record.collections[name]
    if (!value || typeof value.count !== 'number' || !Number.isSafeInteger(value.count) || value.count < 0 || !/^[0-9a-f]{64}$/.test(String(value.hash || '')) || Object.keys(value).some(key => !['count', 'hash'].includes(key))) throw new Error(`The transactional cutover manifest entry for ${name} is invalid`)
  }
  if (record.cleanup != null) {
    const cleanup = record.cleanup
    if (!cleanup || typeof cleanup !== 'object' || Array.isArray(cleanup) || typeof cleanup.completed !== 'boolean' || typeof cleanup.completedAt !== 'string' || (cleanup.completedAt && !Number.isFinite(Date.parse(cleanup.completedAt))) || !Number.isSafeInteger(cleanup.filesRemoved) || cleanup.filesRemoved < 0 || !Number.isSafeInteger(cleanup.directoriesRemoved) || cleanup.directoriesRemoved < 0 || !Number.isSafeInteger(cleanup.bytesProcessed) || cleanup.bytesProcessed < 0 || !Array.isArray(cleanup.residualArtifacts) || cleanup.residualArtifacts.some(value => typeof value !== 'string' || value.length > 8192) || cleanup.residualArtifacts.length > 64) throw new Error('The transactional cutover cleanup record is invalid')
  }
  const manifestHash = hashMigrationValue({ protocol: record.protocol, version: record.version, migrationId: record.migrationId, startedAt: record.startedAt, completedAt: record.completedAt, source: record.source, collections: record.collections })
  if (manifestHash !== record.manifestHash) throw new Error('The transactional cutover manifest failed authentication')
  return true
}

export function verifyMigrationRecord(state, record) {
  verifyMigrationRecordIntegrity(record)
  const expected = migrationCollectionManifest(state)
  for (const name of collectionNames) {
    const actual = record.collections[name]
    if (Number(actual.count) !== expected[name].count || String(actual.hash) !== expected[name].hash) throw new Error(`The migrated ${name} collection failed verification`)
  }
  return true
}

async function exists(target) {
  return await fs.promises.lstat(target).then(() => true).catch(() => false)
}

export async function removeLegacyArtifacts({ files = [], directories = [], eraseFile, eraseTree }) {
  if (typeof eraseFile !== 'function' || typeof eraseTree !== 'function') throw new Error('Legacy cleanup requires secure erase providers')
  const uniqueFiles = [...new Set(files.map(value => path.resolve(value)))]
  const uniqueDirectories = [...new Set(directories.map(value => path.resolve(value)))]
  let filesRemoved = 0
  let directoriesRemoved = 0
  let bytesProcessed = 0
  for (const target of uniqueFiles) {
    const result = await eraseFile(target, { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 })
    if (result?.deleted) filesRemoved += 1
    bytesProcessed += Number(result?.bytes || 0)
  }
  for (const target of uniqueDirectories) {
    const present = await exists(target)
    const result = await eraseTree(target, { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 })
    if (present) directoriesRemoved += 1
    bytesProcessed += Number(result?.bytes || 0)
  }
  const residualArtifacts = []
  for (const target of [...uniqueFiles, ...uniqueDirectories]) if (await exists(target)) residualArtifacts.push(target)
  return { completed: residualArtifacts.length === 0, completedAt: new Date().toISOString(), filesRemoved, directoriesRemoved, bytesProcessed, residualArtifacts }
}

export const stateStoreMigrationConstants = Object.freeze({ migrationVersion, migrationProtocol, collectionNames })
