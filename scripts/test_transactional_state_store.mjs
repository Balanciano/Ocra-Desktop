import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { TransactionalEncryptedStateStore, transactionalStateConstants } from '../electron/transactionalStateStore.mjs'

const handle = `gpqvault:v1:${'a'.repeat(64)}`

function createCrypto(key, protectedState, controls = {}) {
  return {
    async findHandle() { return handle },
    async generateHandle() { return handle },
    async seal(_handle, plaintext, aad) {
      const nonce = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, nonce)
      cipher.setAAD(Buffer.from(aad))
      const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()])
      return { nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: cipher.getAuthTag().toString('base64url') }
    },
    async open(_handle, sealed, aad) {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.nonce, 'base64url'))
      decipher.setAAD(Buffer.from(aad))
      decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'))
      return Buffer.concat([decipher.update(Buffer.from(sealed.ciphertext, 'base64url')), decipher.final()])
    },
    async getAntiRollback() { return { ...protectedState.value } },
    async advanceAntiRollback(expectedSequence, expectedCommitHash, nextSequence, nextCommitHash) {
      if (protectedState.value.sequence !== expectedSequence || protectedState.value.commitHash !== expectedCommitHash || nextSequence !== expectedSequence + 1) return false
      if (!controls.deferAdvance) protectedState.value = { sequence: nextSequence, commitHash: nextCommitHash }
      controls.deferAdvance = false
      return true
    }
  }
}

async function createHarness(prefix = 'gpq-transactional-state-') {
  const rootDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), prefix))
  const key = randomBytes(32)
  const protectedState = { value: { sequence: 0, commitHash: '' } }
  const controls = { deferAdvance: false }
  const crypto = createCrypto(key, protectedState, controls)
  return { rootDir, key, protectedState, controls, crypto }
}

async function removeHarness(harness) {
  harness.key.fill(0)
  await fs.promises.rm(harness.rootDir, { recursive: true, force: true })
}

const expectedCollections = [
  'contacts',
  'permanentGroups',
  'governanceEpochs',
  'routeAcknowledgements',
  'transparencyHistory',
  'deletionRecords',
  'transferCheckpoints',
  'vaultHandleReferences',
  'compromiseModeState',
  'uiPreferences',
  'torCredentials',
  'recoveryMetadata',
  'migrationState'
]

const primary = await createHarness()
try {
  const store = new TransactionalEncryptedStateStore({ rootDir: primary.rootDir, crypto: primary.crypto })
  let status = await store.initialize()
  assert.equal(status.sequence, 1)
  assert.equal(primary.protectedState.value.sequence, 1)
  assert.equal(status.readOnly, false)
  await store.transaction(state => {
    state.contacts = [{ id: 'contact-1', keyHandle: `gpqvault:v1:${'b'.repeat(64)}` }]
    state.permanentGroups = [{ id: 'group-1', epoch: 2 }]
    state.governanceEpochs = [{ groupId: 'group-1', epoch: 2 }]
    state.routeAcknowledgements = [{ groupId: 'group-1', routeVersion: 3 }]
    state.transparencyHistory = [{ protocol: 'GPQ-IdentityLog/1' }]
    state.deletionRecords = [{ id: 'deletion-1' }]
    state.transferCheckpoints = [{ id: 'transfer-1', offset: 4096 }]
    state.compromiseModeState = { configured: true, locked: true }
    state.uiPreferences = { networkMode: 'paused' }
    state.torCredentials = { managedOnionCredential: { handle: `gpqvault:v1:${'c'.repeat(64)}` } }
    state.recoveryMetadata = { lastExportRecoveryId: 'recovery-1' }
    state.migrationState = { version: 2 }
  }, 'complete-state-update')
  status = await store.status()
  assert.equal(status.sequence, 2)
  assert.deepEqual(await store.readCollection('vaultHandleReferences', []), [handle, `gpqvault:v1:${'b'.repeat(64)}`, `gpqvault:v1:${'c'.repeat(64)}`].sort())
  assert.deepEqual(await store.readCollection('uiPreferences', {}), { networkMode: 'paused' })
  assert.deepEqual(await store.readCollection('recoveryMetadata', {}), { lastExportRecoveryId: 'recovery-1' })

  primary.controls.deferAdvance = true
  await store.replaceCollection('contacts', [{ id: 'contact-2' }], 'simulated-power-loss-window')
  assert.equal((await store.status()).sequence, 3)
  assert.equal(primary.protectedState.value.sequence, 2)

  const recovered = new TransactionalEncryptedStateStore({ rootDir: primary.rootDir, crypto: primary.crypto })
  status = await recovered.initialize()
  assert.equal(status.sequence, 3)
  assert.equal(primary.protectedState.value.sequence, 3)
  assert.deepEqual(await recovered.readCollection('contacts', []), [{ id: 'contact-2' }])
} finally {
  await removeHarness(primary)
}

const crashCheckpoints = [
  'commit.beforeStageOpen',
  'commit.afterStageOpen',
  'commit.afterStageWrite',
  'commit.afterStageFsync',
  'commit.beforeCommitRename',
  'commit.afterCommitRename',
  'commit.afterCommitDirectoryFsync',
  'commit.beforeMarkerOpen',
  'commit.afterMarkerOpen',
  'commit.afterMarkerWrite',
  'commit.afterMarkerFsync',
  'commit.afterMarkerRename',
  'commit.afterMarkerDirectoryFsync',
  'commit.beforeAntiRollbackAdvance',
  'commit.afterAntiRollbackAdvance'
]

const durableAfterCrash = new Set([
  'commit.afterCommitRename',
  'commit.afterCommitDirectoryFsync',
  'commit.beforeMarkerOpen',
  'commit.afterMarkerOpen',
  'commit.afterMarkerWrite',
  'commit.afterMarkerFsync',
  'commit.afterMarkerRename',
  'commit.afterMarkerDirectoryFsync',
  'commit.beforeAntiRollbackAdvance',
  'commit.afterAntiRollbackAdvance'
])

for (const checkpoint of crashCheckpoints) {
  const harness = await createHarness(`gpq-state-crash-${checkpoint.replaceAll('.', '-')}-`)
  try {
    let armed = false
    let fired = false
    const injector = async name => {
      if (armed && !fired && name === checkpoint) {
        fired = true
        throw new Error(`Injected crash at ${checkpoint}`)
      }
    }
    const store = new TransactionalEncryptedStateStore({ rootDir: harness.rootDir, crypto: harness.crypto, failureInjector: injector })
    await store.initialize()
    await store.replaceCollection('contacts', [{ id: 'before-crash' }], 'baseline')
    armed = true
    await assert.rejects(() => store.replaceCollection('contacts', [{ id: 'after-crash' }], `crash-${checkpoint}`), /Injected crash/)
    assert.equal(fired, true)
    const recovered = new TransactionalEncryptedStateStore({ rootDir: harness.rootDir, crypto: harness.crypto })
    const status = await recovered.initialize()
    assert.equal(status.readOnly, false)
    assert.deepEqual(await recovered.readCollection('contacts', []), [{ id: durableAfterCrash.has(checkpoint) ? 'after-crash' : 'before-crash' }])
    const staging = await fs.promises.readdir(path.join(harness.rootDir, 'staging'))
    assert.deepEqual(staging, [])
    const rootEntries = await fs.promises.readdir(harness.rootDir)
    assert.deepEqual(rootEntries.filter(name => /^commit\.marker\..+\.tmp$/.test(name)), [])
  } finally {
    await removeHarness(harness)
  }
}

const corrupt = await createHarness('gpq-state-read-only-recovery-')
try {
  const store = new TransactionalEncryptedStateStore({ rootDir: corrupt.rootDir, crypto: corrupt.crypto })
  await store.initialize()
  await store.replaceCollection('contacts', [{ id: 'safe-contact' }], 'safe-state')
  corrupt.controls.deferAdvance = true
  await store.replaceCollection('contacts', [{ id: 'future-contact' }], 'unprotected-future-state')
  const futureSequence = (await store.status()).sequence
  assert.equal(corrupt.protectedState.value.sequence, futureSequence - 1)
  const futureFile = path.join(corrupt.rootDir, 'commits', `${String(futureSequence).padStart(16, '0')}.commit`)
  const record = JSON.parse(await fs.promises.readFile(futureFile, 'utf8'))
  record.stateHash = '0'.repeat(64)
  await fs.promises.writeFile(futureFile, JSON.stringify(record))
  const recovered = new TransactionalEncryptedStateStore({ rootDir: corrupt.rootDir, crypto: corrupt.crypto })
  const status = await recovered.initialize()
  assert.equal(status.readOnly, true)
  assert.equal(status.mode, 'read-only-recovery')
  assert.match(status.recoveryReason, /hash|authentication|inconsistent/i)
  assert.deepEqual(await recovered.readCollection('contacts', []), [{ id: 'safe-contact' }])
  await assert.rejects(() => recovered.replaceCollection('contacts', []), /read-only recovery mode/i)
  const quarantined = await fs.promises.readdir(path.join(corrupt.rootDir, 'quarantine'))
  assert.ok(quarantined.some(name => name.includes(path.basename(futureFile))))
} finally {
  await removeHarness(corrupt)
}

const quarantined = await createHarness('ocra-state-vault-quota-recovery-')
try {
  const store = new TransactionalEncryptedStateStore({ rootDir: quarantined.rootDir, crypto: quarantined.crypto })
  await store.initialize()
  await store.replaceCollection('contacts', [{ id: 'preserved' }])
  await store.replaceCollection('permanentGroups', [{ id: 'preserved-group' }])
  for (const name of ['0000000000000002.commit', '0000000000000003.commit']) {
    await store.quarantine(path.join(quarantined.rootDir, 'commits', name), 'inconsistent-state')
  }
  let opens = 0
  const crypto = {
    ...quarantined.crypto,
    async open(...args) {
      opens += 1
      return quarantined.crypto.open(...args)
    }
  }
  const resumed = new TransactionalEncryptedStateStore({ rootDir: quarantined.rootDir, crypto })
  assert.equal((await resumed.initialize()).sequence, 3)
  assert.equal(opens, 1)
  assert.equal(quarantined.protectedState.value.sequence, 3)
  assert.deepEqual(await resumed.readCollection('contacts'), [{ id: 'preserved' }])
  assert.deepEqual(await resumed.readCollection('permanentGroups'), [{ id: 'preserved-group' }])
  const directory = path.join(quarantined.rootDir, 'commits')
  const restored = await fs.promises.readdir(directory)
  assert.equal(restored.length, 3)
  const unavailable = new TransactionalEncryptedStateStore({ rootDir: quarantined.rootDir,
    crypto: { ...crypto, async open() { throw new Error('Vault temporarily unavailable') } }
  })
  await assert.rejects(unavailable.initialize(), /Vault temporarily unavailable/)
  assert.deepEqual(await fs.promises.readdir(directory), restored)
} finally {
  await removeHarness(quarantined)
}

assert.deepEqual(transactionalStateConstants.allowedCollections, expectedCollections)
assert.equal(transactionalStateConstants.protocol, 'GPQ-TransactionalState/1')
assert.equal(transactionalStateConstants.maximumStateBytes, 2_500_000)
process.stdout.write(`transactional encrypted state store tests passed (${crashCheckpoints.length} crash boundaries)\n`)
