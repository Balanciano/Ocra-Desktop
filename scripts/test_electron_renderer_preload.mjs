import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
let electronPath
try {
  electronPath = require('electron')
} catch {
  process.stdout.write('Electron renderer/preload integration skipped because Electron is not installed.\n')
  process.exit(0)
}
const harness = fileURLToPath(new URL('./electron_harness/main.mjs', import.meta.url))
const timeoutMs = 45_000
const electronArgs = ['--disable-error-dialogs']
if (process.platform === 'linux' && process.getuid?.() === 0) electronArgs.push('--no-sandbox')
electronArgs.push(harness)
const result = await new Promise(resolve => {
  const child = spawn(electronPath, electronArgs, {
    env: { ...process.env, ELECTRON_DISABLE_SECURITY_WARNINGS: 'true' },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true
  })
  let stdout = ''
  let stderr = ''
  let settled = false
  let timer = null
  const finish = value => {
    if (settled) return
    settled = true
    if (timer) clearTimeout(timer)
    resolve({ ...value, stdout, stderr })
  }
  child.stdout.on('data', chunk => { stdout += chunk })
  child.stderr.on('data', chunk => { stderr += chunk })
  child.on('error', error => finish({ code: null, signal: null, error, timedOut: false }))
  child.on('exit', (code, signal) => finish({ code, signal, error: null, timedOut: false }))
  timer = setTimeout(() => {
    stderr += `\nElectron renderer/preload integration exceeded ${timeoutMs} ms and was terminated.\n`
    try { child.kill('SIGKILL') } catch {}
    finish({ code: null, signal: 'TIMEOUT', error: null, timedOut: true })
  }, timeoutMs)
})
assert.equal(result.timedOut, false, result.stderr)
assert.equal(result.error, null, result.error?.stack || result.stderr)
assert.equal(result.signal, null, result.stderr)
assert.equal(result.code, 0, result.stderr)
const report = JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1))
assert.equal(report.frozen, true)
assert.equal(report.hasRequire, false)
assert.equal(report.hasProcess, false)
assert.equal(report.hasIpcRenderer, false)
assert.equal(report.statusEvents, 1)
process.stdout.write('Electron renderer/preload integration test passed with context isolation and typed IPC\n')
