import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { FileCapabilityBroker } from '../electron/ipc/FileCapabilityBroker.mjs'
import { ipcEndpointByChannel } from '../electron/ipc/registry.mjs'

const rendererId = 73
const brokerSource = await fs.promises.readFile(new URL('../electron/ipc/FileCapabilityBroker.mjs', import.meta.url), 'utf8')
assert.ok((brokerSource.match(/\{ bigint: true/g) || []).length >= 4)
assert.match(brokerSource, /fs\.fstatSync\(fd, \{ bigint: true \}\)/)
assert.match(brokerSource, /fs\.fstatSync\(destinationLease\.fd, \{ bigint: true \}\)/)

function context(channel, options = {}) {
  return {
    ...options,
    context: { event: { sender: { id: rendererId } }, channel, definition: ipcEndpointByChannel.get(channel) },
    rendererId,
    endpoint: channel
  }
}

const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-capability-toctou-'))
try {
  const broker = new FileCapabilityBroker({ lifetimeMs: 60000 })
  const source = path.join(root, 'source.bin')
  const original = path.join(root, 'source.original.bin')
  const replacement = path.join(root, 'replacement.bin')
  await fs.promises.writeFile(source, 'trusted-original')
  await fs.promises.writeFile(replacement, 'attacker-replacement')

  const pinnedHandle = broker.register(source, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['read'], endpointsByRight: { read: ['file:inspect'] }, usesByRight: { read: 2 } })
  const lease = broker.openLease(pinnedHandle, context('file:inspect', { kind: 'file', right: 'read', field: 'path' }))
  await fs.promises.rename(source, original)
  await fs.promises.copyFile(replacement, source)
  assert.equal(fs.readFileSync(lease.fd, 'utf8'), 'trusted-original')
  lease.release()
  assert.throws(() => broker.openLease(pinnedHandle, context('file:inspect', { kind: 'file', right: 'read', field: 'path' })), /identity changed|replaced/)

  const exportSourcePath = path.join(root, 'export-source.bin')
  await fs.promises.writeFile(exportSourcePath, 'export-original')
  const exportHandle = broker.register(exportSourcePath, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['export'] })
  await fs.promises.rename(exportSourcePath, `${exportSourcePath}.old`)
  await fs.promises.writeFile(exportSourcePath, 'export-replacement')
  const exportDirectory = broker.register(root, { rendererId, issuerEndpoint: 'dialog:selectFolder', kind: 'directory', rights: ['write'], endpointsByRight: { write: ['file:exportCopy'] }, childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 4 } })
  await assert.rejects(() => broker.exportCopy(exportHandle, exportDirectory, 'must-not-exist.bin', context('file:exportCopy')), /identity changed|replaced/)
  assert.equal(fs.existsSync(path.join(root, 'must-not-exist.bin')), false)

  const parent = path.join(root, 'parent')
  const parentOld = path.join(root, 'parent-old')
  await fs.promises.mkdir(parent)
  const directoryHandle = broker.register(parent, { rendererId, issuerEndpoint: 'dialog:selectFolder', kind: 'directory', rights: ['write'], endpointsByRight: { write: ['file:createChild'] }, childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 2 } })
  await fs.promises.rename(parent, parentOld)
  await fs.promises.mkdir(parent)
  assert.throws(() => broker.createChild(directoryHandle, 'escaped.bin', context('file:createChild', { field: 'directory' })), /identity changed|replaced/)
  assert.equal(fs.existsSync(path.join(parent, 'escaped.bin')), false)
  assert.equal(fs.existsSync(path.join(parentOld, 'escaped.bin')), false)

  const symlinkTarget = path.join(root, 'symlink-target.bin')
  const symlinkPath = path.join(root, 'symlink-race.bin')
  await fs.promises.writeFile(symlinkTarget, 'symlink-target')
  await fs.promises.writeFile(symlinkPath, 'ordinary-file')
  const symlinkHandle = broker.register(symlinkPath, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['read'], endpointsByRight: { read: ['file:inspect'] } })
  await fs.promises.rm(symlinkPath)
  try {
    await fs.promises.symlink(symlinkTarget, symlinkPath)
    assert.throws(() => broker.resolve(symlinkHandle, context('file:inspect', { kind: 'file', right: 'read', field: 'path' })), /replaced|removed/)
  } catch (error) {
    if (error?.code !== 'EPERM' && error?.code !== 'EACCES') throw error
  }

  const deletePath = path.join(root, 'delete.bin')
  await fs.promises.writeFile(deletePath, 'delete-original')
  const deleteHandle = broker.register(deletePath, { rendererId, issuerEndpoint: 'dialog:selectFile', rights: ['delete'] })
  await fs.promises.rename(deletePath, `${deletePath}.old`)
  await fs.promises.writeFile(deletePath, 'delete-replacement')
  assert.throws(() => broker.resolve(deleteHandle, context('privacy:deleteManagedFiles', { kind: 'file', right: 'delete', field: 'paths[]' })), /identity changed|replaced/)
  assert.equal(await fs.promises.readFile(deletePath, 'utf8'), 'delete-replacement')

  const audit = broker.auditRecords()
  assert.ok(audit.some(item => item.outcome === 'denied'))
  assert.equal(audit.some(item => Object.values(item).some(value => typeof value === 'string' && value.includes(root))), false)
} finally {
  await fs.promises.rm(root, { recursive: true, force: true })
}

process.stdout.write('filesystem capability TOCTOU tests passed (file, directory, export, symlink, and delete replacement races)\n')
