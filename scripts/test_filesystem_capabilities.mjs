import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { FileCapabilityBroker } from '../electron/ipc/FileCapabilityBroker.mjs'
import { ipcEndpointByChannel, ipcEndpoints } from '../electron/ipc/registry.mjs'
import { FilesystemCapabilityAuditSchema } from '../electron/ipc/contracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'
import { readMainContract } from './source_contract.mjs'
import { createLocalDataController } from '../electron/ipc/controllers/localDataController.mjs'
import { toPersistentTransferQueueItem } from '../ui/src/features/app/transferQueuePersistence.js'

const rights = new Set(['read', 'write', 'delete', 'scan', 'open', 'reveal', 'export'])
const kinds = new Set(['file', 'directory'])

function context(channel, rendererId = 41) {
  return {
    event: { sender: { id: rendererId } },
    channel,
    definition: ipcEndpointByChannel.get(channel)
  }
}

function pathsForSchema(definition, current = '', seen = new Set()) {
  if (!definition || seen.has(definition)) return []
  if (definition.kind === 'optional' || definition.kind === 'nullable') return pathsForSchema(definition.value, current, seen)
  if (definition.kind === 'brand') {
    if (definition.name === 'FileHandle') return [{ field: current, kind: 'file' }]
    if (definition.name === 'DirectoryHandle') return [{ field: current, kind: 'directory' }]
    return []
  }
  const nextSeen = new Set(seen)
  nextSeen.add(definition)
  if (definition.kind === 'array') return pathsForSchema(definition.items, current ? `${current}[]` : '[]', nextSeen)
  if (definition.kind === 'tuple') return definition.items.flatMap(item => pathsForSchema(item, current, nextSeen))
  if (definition.kind === 'union') return definition.variants.flatMap(item => pathsForSchema(item, current, nextSeen))
  if (definition.kind === 'discriminatedUnion') return Object.values(definition.variants).flatMap(item => pathsForSchema(item, current, nextSeen))
  if (definition.kind === 'object') {
    return [...Object.entries(definition.required || {}), ...Object.entries(definition.optional || {})].flatMap(([name, item]) => pathsForSchema(item, current ? `${current}.${name}` : name, nextSeen))
  }
  return []
}

for (const endpoint of ipcEndpoints) {
  const policies = endpoint.fileAccess?.request || []
  const tuples = new Set()
  for (const policy of policies) {
    assert.equal(rights.has(policy.right), true, `${endpoint.channel} has invalid filesystem right`)
    assert.equal(kinds.has(policy.kind), true, `${endpoint.channel} has invalid filesystem target kind`)
    assert.equal(Number.isSafeInteger(policy.maximumUses) && policy.maximumUses > 0, true, `${endpoint.channel} has an invalid use bound`)
    const tuple = `${policy.field}\0${policy.right}\0${policy.kind}`
    assert.equal(tuples.has(tuple), false, `${endpoint.channel} duplicates a filesystem policy`)
    tuples.add(tuple)
  }
  const handleFields = pathsForSchema(endpoint.request)
  if (handleFields.length) {
    assert.equal(endpoint.filesystem, 'brokered', `${endpoint.channel} accepts a filesystem handle without brokered enforcement`)
    for (const item of handleFields) {
      assert.equal(policies.some(policy => policy.kind === item.kind && (policy.field === item.field || policy.field === '**')), true, `${endpoint.channel} lacks a policy for ${item.field}`)
    }
  }
  if (policies.length) assert.equal(endpoint.filesystem, 'brokered', `${endpoint.channel} declares filesystem policies without brokered routing`)
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gpq-file-capability-'))
try {
  const source = path.join(root, 'source.bin')
  const replacement = path.join(root, 'replacement.bin')
  fs.writeFileSync(source, Buffer.from('original-secret-free-payload'))
  fs.writeFileSync(replacement, Buffer.from('replacement'))
  const broker = new FileCapabilityBroker({ lifetimeMs: 60_000 })
  const rendererId = 41
  const missingCookiePath = path.join(root, 'control_auth_cookie')
  assert.throws(() => broker.expose({ torControlCookiePath: missingCookiePath }, { context: context('ui-preferences:load', rendererId) }), /unavailable or unsafe/)
  assert.deepEqual(broker.expose({ torControlCookiePath: missingCookiePath }, { context: context('ui-preferences:load', rendererId), allowMissingPaths: true }), { torControlCookiePath: '' })
  const readOnly = broker.register(source, {
    rendererId,
    issuerEndpoint: 'dialog:selectFile',
    rights: ['read'],
    endpointsByRight: { read: ['file:inspect'] },
    usesByRight: { read: 100 }
  })
  const independent = broker.register(source, {
    rendererId,
    issuerEndpoint: 'dialog:selectFile',
    rights: ['delete'],
    endpointsByRight: { delete: ['privacy:deleteManagedFiles'] }
  })
  assert.notEqual(readOnly, independent)
  const readDescription = broker.describe(readOnly)
  const deleteDescription = broker.describe(independent)
  assert.deepEqual([...new Set(readDescription.grants.map(item => item.right))], ['read'])
  assert.deepEqual([...new Set(deleteDescription.grants.map(item => item.right))], ['delete'])
  assert.equal(new Set([...readDescription.grants, ...deleteDescription.grants].map(item => item.capabilityId)).size, readDescription.grants.length + deleteDescription.grants.length)
  assert.throws(() => broker.resolve(readOnly, broker.context(context('privacy:deleteManagedFiles', rendererId), { kind: 'file', right: 'delete', field: 'paths[]' })), /does not grant delete/)
  assert.throws(() => broker.resolve(readOnly, broker.context(context('file:inspect', rendererId + 1), { kind: 'file', right: 'read', field: 'path' })), /different renderer/)
  assert.throws(() => broker.resolve(readOnly, broker.context(context('image:sanitize', rendererId), { kind: 'file', right: 'read', field: 'path' })), /does not grant read/)
  for (let index = 0; index < 32; index += 1) assert.equal(broker.resolve(readOnly, broker.context(context('file:inspect', rendererId), { kind: 'file', right: 'read', field: 'path' })), source)
  assert.throws(() => broker.resolve(readOnly, broker.context(context('file:inspect', rendererId), { kind: 'file', right: 'read', field: 'path' })), /exhausted its read use limit/)

  const scanHandle = broker.register(source, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['scan'] })
  const scanLease = broker.openLease(scanHandle, broker.context(context('defender:scan', rendererId), { kind: 'file', right: 'scan', field: 'path' }))
  scanLease.release()
  assert.throws(() => broker.openLease(scanHandle, broker.context(context('defender:scan', rendererId), { kind: 'file', right: 'scan', field: 'path' })), /does not grant scan/)

  const descriptorHandle = broker.register(source, {
    rendererId,
    issuerEndpoint: 'dialog:selectFile',
    rights: ['read'],
    endpointsByRight: { read: ['file:inspect'] }
  })
  const descriptorLease = broker.openLease(descriptorHandle, broker.context(context('file:inspect', rendererId), { kind: 'file', right: 'read', field: 'path' }))
  fs.renameSync(source, `${source}.original`)
  fs.copyFileSync(replacement, source)
  assert.equal(fs.readFileSync(descriptorLease.fd, { encoding: 'utf8' }), 'original-secret-free-payload')
  descriptorLease.release()
  assert.throws(() => broker.resolve(descriptorHandle, broker.context(context('file:inspect', rendererId), { kind: 'file', right: 'read', field: 'path' })), /identity changed/)

  const directoryHandle = broker.register(root, {
    rendererId,
    issuerEndpoint: 'dialog:selectFolder',
    kind: 'directory',
    rights: ['write'],
    endpointsByRight: { write: ['file:createChild'] },
    childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 1 }
  })
  const child = broker.createChild(directoryHandle, 'created.bin', broker.context(context('file:createChild', rendererId), { field: 'directory' }))
  assert.match(child, /^gpqfile:v1:/)
  assert.equal(fs.existsSync(path.join(root, 'created.bin')), true)
  assert.throws(() => broker.createChild(directoryHandle, 'second.bin', broker.context(context('file:createChild', rendererId), { field: 'directory' })), /quota/)

  const escapeDirectory = broker.register(root, {
    rendererId,
    issuerEndpoint: 'dialog:selectFolder',
    kind: 'directory',
    rights: ['write'],
    endpointsByRight: { write: ['file:createChild'] },
    childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 4 }
  })
  assert.throws(() => broker.createChild(escapeDirectory, '../escape.bin', broker.context(context('file:createChild', rendererId), { field: 'directory' })), /invalid/)

  const exportSourcePath = path.join(root, 'export-source.bin')
  fs.writeFileSync(exportSourcePath, Buffer.from('exported-content'))
  const exportSource = broker.register(exportSourcePath, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['export'] })
  const exportDirectory = broker.register(root, {
    rendererId,
    issuerEndpoint: 'dialog:selectFolder',
    kind: 'directory',
    rights: ['write'],
    endpointsByRight: { write: ['file:exportCopy'] },
    childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 4 }
  })
  const exportedHandle = await broker.exportCopy(exportSource, exportDirectory, 'exported.bin', broker.context(context('file:exportCopy', rendererId)))
  assert.equal(fs.readFileSync(path.join(root, 'exported.bin'), 'utf8'), 'exported-content')
  assert.match(exportedHandle, /^gpqfile:v1:/)
  await assert.rejects(() => broker.exportCopy(exportSource, exportDirectory, 'exported-again.bin', broker.context(context('file:exportCopy', rendererId))), /does not grant export/)

  const taggedPath = path.join(root, 'tagged.bin')
  fs.writeFileSync(taggedPath, Buffer.from('tagged'))
  const tagged = broker.register(taggedPath, {
    rendererId,
    issuerEndpoint: 'dialog:selectFile',
    rights: ['read'],
    endpointsByRight: { read: ['native:sendFile'] }
  })
  const taggedLease = broker.pin(tagged, broker.context(context('native:sendFile', rendererId), { kind: 'file', right: 'read', field: 'path' }))
  broker.tag(tagged, 'transfer:test-transfer')
  assert.equal(broker.revokeTag('transfer:test-transfer'), 1)
  assert.equal(broker.describe(tagged), null)
  assert.throws(() => fs.fstatSync(taggedLease.fd))

  const retrySource = broker.register(taggedPath, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['read'] })
  const attemptSource = broker.expose({ path: taggedPath }, { context: context('file:inspect', rendererId) }).path
  const retryLease = broker.pin(attemptSource, broker.context(context('native:sendFile', rendererId), { kind: 'file', right: 'read', field: 'path' }))
  broker.tag(attemptSource, 'transfer:retry-source')
  broker.revokeTag('transfer:retry-source')
  assert.throws(() => fs.fstatSync(retryLease.fd), 'Transfer completion must close its pinned descriptor')
  assert.equal(broker.describe(attemptSource),null,'The per-attempt capability must be revoked')
  assert.ok(broker.describe(retrySource), 'Transfer completion must retain the selected source capability')
  await broker.withOpenFile(retrySource, broker.context(context('file:inspect', rendererId), { kind: 'file', right: 'read', field: 'path' }), lease => assert.equal(fs.readFileSync(lease.fd, 'utf8'), 'tagged'))

  const brokenCheckpoint = toPersistentTransferQueueItem({ id:'11111111-1111-1111-1111-111111111111', path:root, fileName:'old.zip', sha256:'a'.repeat(64), peerFingerprint:'b'.repeat(64), sending:true, status:'failed' })
  const localData = createLocalDataController({fileCapabilities:broker, loadTransferQueue:async()=>[brokenCheckpoint]})
  const recoveredQueue = await localData.handlers['transfer-queue:load']({},context('transfer-queue:load',rendererId))
  assert.equal(recoveredQueue[0].path,'','A legacy folder path must not be returned as a file capability')
  assert.equal(recoveredQueue[0].status,'failed')
  validateSchema(recoveredQueue,ipcEndpointByChannel.get('transfer-queue:load').response)

  const symlink = path.join(root, 'source-link.bin')
  try {
    fs.symlinkSync(exportSourcePath, symlink)
    assert.throws(() => broker.register(symlink, { rendererId, rights: ['read'] }), /Symbolic-link/)
  } catch (error) {
    if (error?.code !== 'EPERM' && error?.code !== 'EACCES') throw error
  }

  const auditJson = JSON.stringify(broker.auditRecords(4096))
  assert.equal(auditJson.includes(root), false)
  assert.equal(auditJson.includes('export-source.bin'), false)
  const auditRecords = broker.auditRecords(4096)
  assert.equal(auditRecords.some(record => record.outcome === 'denied'), true)
  for (const record of auditRecords) {
    assert.doesNotThrow(() => validateSchema(record, FilesystemCapabilityAuditSchema))
    assert.equal(Object.hasOwn(record, 'path'), false)
    assert.equal(Object.hasOwn(record, 'nativePath'), false)
  }

  const mainSource = readMainContract()
  const transferSource = fs.readFileSync(new URL('../electron/ipc/controllers/transferController.mjs', import.meta.url), 'utf8')
  assert.match(mainSource, /revokeTag\(`transfer:\$\{payload\.transferId\}`\)/)
  assert.match(transferSource, /revokeTag\(session\.capabilityTag \|\| `bonded-transfer:/)
  assert.match(transferSource, /revokeTag\(`bonded-receive:\$\{id\}`\)/)
} finally {
  fs.rmSync(root, { recursive: true, force: true })
}

console.log(`Filesystem capability tests passed for ${ipcEndpoints.length} IPC endpoints.`)
