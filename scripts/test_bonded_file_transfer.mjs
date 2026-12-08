import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { BondedPieceAssembler, BondedTransferScheduler, createBondedTransferKey, createBondedTransferManifest, readEncryptedPiece } from '../electron/bondedFileTransfer.mjs'

const directory = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-bonded-'))
try {
  const source = path.join(directory, 'source.bin')
  const output = path.join(directory, 'output.bin')
  const bytes = Buffer.alloc(900000)
  for (let index = 0; index < bytes.length; index += 1) bytes[index] = index % 251
  await fs.promises.writeFile(source, bytes)
  const key = createBondedTransferKey()
  const manifest = await createBondedTransferManifest(source, { pieceBytes: 131072 })
  const scheduler = new BondedTransferScheduler([
    { id: 'control', type: 'onion', priority: 60, latencyMs: 180 },
    { id: 'relay', type: 'nostr', priority: 50, latencyMs: 90 },
    { id: 'dht', type: 'dht', priority: 45, latencyMs: 120 },
    { id: 'direct', type: 'webrtc', explicitlyPermitted: true, priority: 70, latencyMs: 20 }
  ], { maximumInflight: 4 })
  const receiverManifest = { ...manifest }
  delete receiverManifest.sourcePath
  const assembler = new BondedPieceAssembler(receiverManifest, output, key)
  await assembler.initialize()
  let forcedFailure = false
  while (scheduler.progress(manifest.pieceCount).completedPieces < manifest.pieceCount) {
    const assignment = scheduler.next(manifest.pieceCount)
    if (!assignment) continue
    if (!forcedFailure && assignment.route.type === 'webrtc') {
      forcedFailure = true
      scheduler.fail(assignment.index, assignment.route.id, 'route disappeared')
      continue
    }
    const packet = await readEncryptedPiece(manifest, assignment.index, key)
    const accepted = await assembler.accept(packet)
    assert.equal(accepted.duplicate, false)
    scheduler.succeed(assignment.index, assignment.route.id, { latencyMs: 50, throughputBps: 2_000_000 })
    const duplicate = await assembler.accept(packet)
    assert.equal(duplicate.duplicate, true)
  }
  await assembler.finalize()
  assert.deepEqual(await fs.promises.readFile(output), bytes)
  assert.equal(forcedFailure, true)
  assert.throws(() => new BondedTransferScheduler([{ type: 'webrtc', explicitlyPermitted: false }]), /explicit permission/i)
  bytes.fill(0)
  process.stdout.write('Bonded file transfer tests passed\n')
} finally {
  await fs.promises.rm(directory, { recursive: true, force: true })
}
