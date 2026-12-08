import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawn, spawnSync } from 'node:child_process'

const directory = process.argv[2]
if (!directory) throw new Error('Pass the packaged application directory.')
const executable = path.resolve(directory, process.platform === 'win32' ? 'OcraRuntime.exe' : 'Ocra')
if (!fs.existsSync(executable)) throw new Error(`Packaged runtime is missing: ${executable}`)
const diagnosticsRoot = path.resolve(directory, '..', 'diagnostics')
fs.mkdirSync(diagnosticsRoot, { recursive: true })
const runRoot = fs.mkdtempSync(path.join(diagnosticsRoot, 'startup-'))
const profile = path.join(runRoot, 'profile')
fs.mkdirSync(profile)
const env = { ...process.env }
for (const key of Object.keys(env)) if (key.startsWith('GPQ_') || key === 'OCRA_DEV_URL' || key === 'ELECTRON_RUN_AS_NODE') delete env[key]
env.ELECTRON_ENABLE_LOGGING = '1'
env.ELECTRON_LOG_FILE = path.join(runRoot, 'electron.log')
let output = ''
let passed = false
let child = null
const tail = file => {
  try {
    const handle = fs.openSync(file, 'r')
    try {
      const size = fs.fstatSync(handle).size
      const bytes = Buffer.alloc(Math.min(size, 16000))
      fs.readSync(handle, bytes, 0, bytes.length, Math.max(0, size - bytes.length))
      return bytes.toString('utf8')
    } finally { fs.closeSync(handle) }
  } catch { return '' }
}
const failureDetails = () => {
  const sections = []
  for (const name of ['ocra-startup-failure.json', 'ocra-startup-events.jsonl']) {
    const content = tail(path.join(profile, name))
    if (content) sections.push(`${name}\n${content}`)
  }
  const diagnosticDirectory = path.join(profile, 'electron-user-data', 'diagnostics')
  if (fs.existsSync(diagnosticDirectory)) {
    for (const name of fs.readdirSync(diagnosticDirectory).filter(value => value.endsWith('.jsonl')).sort().slice(-2)) sections.push(`${name}\n${tail(path.join(diagnosticDirectory, name))}`)
  }
  sections.push(`Process output\n${output}`, `Electron log\n${tail(path.join(runRoot, 'electron.log'))}`)
  return sections.join('\n\n')
}
const terminate = () => {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return
  if (process.platform === 'win32') spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, timeout: 10000 })
  else child.kill('SIGKILL')
}
try {
  const result = await new Promise((resolve, reject) => {
    child = spawn(executable, [`--gpq-test-root=${profile}`, '--gpq-test-label=SMOKE', '--ocra-smoke-test', '--enable-logging=file', `--log-file=${env.ELECTRON_LOG_FILE}`], { cwd: path.resolve(directory), env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let settled = false
    let lastStage = ''
    const progress = setInterval(() => {
      const lines = tail(path.join(profile, 'ocra-startup-events.jsonl')).trim().split('\n')
      try {
        const stage = JSON.parse(lines.at(-1)).stage
        if (stage && stage !== lastStage) { lastStage = stage; console.log(`Ocra startup: ${stage}`) }
      } catch {}
    }, 500)
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timeout)
      clearInterval(progress)
      if (error) reject(error)
      else resolve(value)
    }
    const timeout = setTimeout(() => {
      terminate()
      finish(new Error(`Packaged startup exceeded 120 seconds. Last recorded stage: ${lastStage || 'before application entry'}.`))
    }, 120000)
    const capture = chunk => { output = (output + chunk.toString()).slice(-16000) }
    child.stdout.on('data', capture)
    child.stderr.on('data', capture)
    child.on('error', error => finish(error))
    child.on('exit', (code, signal) => finish(null, { code, signal }))
  })
  const failure = path.join(profile, 'ocra-startup-failure.json')
  if (fs.existsSync(failure)) {
    const reason = JSON.parse(fs.readFileSync(failure, 'utf8'))
    throw new Error(`${reason.stage}: ${reason.message}`)
  }
  assert.equal(result.code, 0, output)
  assert.equal(result.signal, null, output)
  const report = JSON.parse(fs.readFileSync(path.join(profile, 'ocra-smoke-result.json'), 'utf8'))
  assert.deepEqual(report, { bridge: true, setup: true, logo: true, title: 'Ocra', backend: true, encryptedState: true, networkMode: 'paused' })
  passed = true
  console.log('Packaged Ocra startup passed: native backend, encrypted state, preload, setup screen, and logo.')
} catch (error) {
  terminate()
  const report = `Ocra packaged startup failed\n${error.message}\n\nApplication: ${executable}\nDiagnostics: ${runRoot}\n\n${failureDetails()}`
  fs.writeFileSync(path.join(runRoot, 'failure.txt'), report)
  fs.writeFileSync(path.join(diagnosticsRoot, 'LAST_STARTUP_FAILURE.txt'), report)
  console.error(report.slice(0, 24000))
  console.error(`Send this report if startup still fails: ${path.join(diagnosticsRoot, 'LAST_STARTUP_FAILURE.txt')}`)
  process.exitCode = 1
} finally {
  if (passed) {
    try { fs.rmSync(path.join(diagnosticsRoot, 'LAST_STARTUP_FAILURE.txt'), { force: true }) } catch {}
    try { fs.rmSync(runRoot, { recursive: true, force: true, maxRetries: 3, retryDelay: 300 }) } catch { console.warn(`Test files could not be removed: ${runRoot}`) }
  }
}
