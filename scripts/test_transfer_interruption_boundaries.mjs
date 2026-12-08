import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { BondedPieceAssembler, createBondedTransferKey, createBondedTransferManifest, readEncryptedPiece } from '../electron/bondedFileTransfer.mjs'

const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-transfer-boundaries-'))
try {
  const source = path.join(root, 'source.bin')
  const output = path.join(root, 'output.bin')
  const original = randomBytes(16 * 1024 * 11 + 731)
  await fs.promises.writeFile(source, original)
  const key = createBondedTransferKey()
  const manifest = await createBondedTransferManifest(source, { pieceBytes: 16 * 1024, transferId: 'transfer_boundary_test' })
  const packets = []
  for (let index = 0; index < manifest.pieceCount; index += 1) packets.push(await readEncryptedPiece(manifest, index, key))

  for (let boundary = 0; boundary <= manifest.pieceCount; boundary += 1) {
    await fs.promises.rm(output, { force: true })
    await fs.promises.rm(`${output}.${manifest.transferId}.partial`, { force: true })
    await fs.promises.rm(`${output}.${manifest.transferId}.partial.checkpoint`, { force: true })
    let assembler = new BondedPieceAssembler(manifest, output, key)
    assert.deepEqual(await assembler.initialize(), { resumed: false, receivedPieces: 0 })
    for (let index = 0; index < boundary; index += 1) await assembler.accept(packets[index])
    assembler = new BondedPieceAssembler(manifest, output, key)
    assert.deepEqual(await assembler.initialize(), { resumed: true, receivedPieces: boundary })
    for (let index = 0; index < boundary; index += 1) assert.equal((await assembler.accept(packets[index])).duplicate, true)
    for (let index = boundary; index < manifest.pieceCount; index += 1) await assembler.accept(packets[index])
    await assembler.finalize()
    assert.deepEqual(await fs.promises.readFile(output), original)
    await assert.rejects(() => fs.promises.access(`${output}.${manifest.transferId}.partial.checkpoint`))
  }

  const corruptOutput = path.join(root, 'corrupt.bin')
  const corruptAssembler = new BondedPieceAssembler(manifest, corruptOutput, key)
  await corruptAssembler.initialize()
  await corruptAssembler.accept(packets[0])
  await fs.promises.writeFile(corruptAssembler.checkpointPath, '{broken')
  const restarted = new BondedPieceAssembler(manifest, corruptOutput, key)
  assert.deepEqual(await restarted.initialize(), { resumed: false, receivedPieces: 0 })

  original.fill(0)
  process.stdout.write(`transfer interruption tests passed at all ${manifest.pieceCount + 1} piece boundaries\n`)
} finally {
  await fs.promises.rm(root, { recursive: true, force: true })
}
