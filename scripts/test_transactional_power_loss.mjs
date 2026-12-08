import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const worker = fileURLToPath(new URL('./adversarial/state_power_loss_child.mjs', import.meta.url))
const checkpoints = [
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
const durable = new Set(checkpoints.slice(checkpoints.indexOf('commit.afterCommitRename')))

function run(args) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [worker, ...args], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('exit', (code, signal) => resolve({ code, signal, stdout, stderr }))
  })
}

for (const checkpoint of checkpoints) {
  const rootDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), `gpq-real-power-loss-${checkpoint.replaceAll('.', '-')}-`))
  try {
    const crashed = await run(['crash', rootDir, checkpoint])
    assert.ok(crashed.signal || crashed.code !== 0, `worker unexpectedly completed at ${checkpoint}`)
    const recovered = await run(['recover', rootDir])
    assert.equal(recovered.code, 0, recovered.stderr)
    const report = JSON.parse(recovered.stdout.trim())
    assert.equal(report.status.readOnly, false)
    assert.deepEqual(report.contacts, [{ id: durable.has(checkpoint) ? 'after-power-loss' : 'before-power-loss' }])
    const staging = await fs.promises.readdir(path.join(rootDir, 'state', 'staging'))
    assert.deepEqual(staging, [])
    const rootEntries = await fs.promises.readdir(path.join(rootDir, 'state'))
    assert.deepEqual(rootEntries.filter(name => /^commit\.marker\..+\.tmp$/.test(name)), [])
  } finally {
    await fs.promises.rm(rootDir, { recursive: true, force: true })
  }
}

process.stdout.write(`transactional power-loss tests passed (${checkpoints.length} forced process terminations)\n`)
