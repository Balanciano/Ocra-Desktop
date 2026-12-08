import fs from 'node:fs'
import path from 'node:path'
import { randomFillSync } from 'node:crypto'

function fillPass(buffer, pass) {
  if (pass % 3 === 0) buffer.fill(0)
  else if (pass % 3 === 1) buffer.fill(1)
  else randomFillSync(buffer)
}

export async function bestEffortEraseFile(targetValue, options = {}) {
  const target = path.resolve(String(targetValue || ''))
  const passes = Math.max(1, Math.min(32, Number(options.passes || 10)))
  const maximumOverwriteBytes = Math.max(0, Number(options.maximumOverwriteBytes ?? 32 * 1024 * 1024))
  const blockSize = Math.max(4096, Math.min(1024 * 1024, Number(options.blockSize || 1024 * 1024)))
  let stat
  try {
    stat = await fs.promises.stat(target)
  } catch (error) {
    if (error?.code === 'ENOENT') return { deleted: false, overwritten: false, bytes: 0, passes: 0, reason: 'missing' }
    throw error
  }
  if (!stat.isFile()) throw new Error('Only regular files may be erased')
  let overwritten = false
  let completedPasses = 0
  if (stat.size > 0 && stat.size <= maximumOverwriteBytes) {
    const handle = await fs.promises.open(target, 'r+')
    const block = Buffer.alloc(Math.min(blockSize, stat.size))
    try {
      for (let pass = 0; pass < passes; pass += 1) {
        fillPass(block, pass)
        let offset = 0
        while (offset < stat.size) {
          const length = Math.min(block.length, stat.size - offset)
          await handle.write(block, 0, length, offset)
          offset += length
        }
        await handle.sync()
        completedPasses += 1
      }
      await handle.truncate(0)
      await handle.sync()
      overwritten = true
    } finally {
      block.fill(0)
      await handle.close()
    }
  }
  await fs.promises.rm(target, { force: true })
  return { deleted: true, overwritten, bytes: stat.size, passes: completedPasses, reason: overwritten ? 'overwritten-and-unlinked' : 'unlinked-only' }
}

export async function bestEffortEraseTree(targetValue, options = {}) {
  const target = path.resolve(String(targetValue || ''))
  let stat
  try {
    stat = await fs.promises.lstat(target)
  } catch (error) {
    if (error?.code === 'ENOENT') return { files: 0, overwrittenFiles: 0, unlinkOnlyFiles: 0, bytes: 0 }
    throw error
  }
  if (stat.isFile()) {
    const result = await bestEffortEraseFile(target, options)
    return { files: result.deleted ? 1 : 0, overwrittenFiles: result.overwritten ? 1 : 0, unlinkOnlyFiles: result.deleted && !result.overwritten ? 1 : 0, bytes: result.bytes }
  }
  if (!stat.isDirectory()) {
    await fs.promises.rm(target, { recursive: true, force: true })
    return { files: 0, overwrittenFiles: 0, unlinkOnlyFiles: 0, bytes: 0 }
  }
  const totals = { files: 0, overwrittenFiles: 0, unlinkOnlyFiles: 0, bytes: 0 }
  const entries = await fs.promises.readdir(target, { withFileTypes: true })
  for (const entry of entries) {
    const result = await bestEffortEraseTree(path.join(target, entry.name), options)
    totals.files += result.files
    totals.overwrittenFiles += result.overwrittenFiles
    totals.unlinkOnlyFiles += result.unlinkOnlyFiles
    totals.bytes += result.bytes
  }
  await fs.promises.rm(target, { recursive: true, force: true })
  return totals
}
