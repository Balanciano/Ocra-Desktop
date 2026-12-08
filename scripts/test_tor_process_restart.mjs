import assert from 'node:assert/strict'
import fs from 'node:fs'
import { spawn } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ManagedTorRuntime } from '../electron/torRuntime.mjs'

const rootDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-tor-crash-restart-'))
const script = fileURLToPath(new URL('./adversarial/fake_tor_process.mjs', import.meta.url))
const launcher = path.join(rootDir, process.platform === 'win32' ? 'fake-tor.exe' : 'fake-tor')
await fs.promises.writeFile(launcher, 'managed-tor-test-fixture\n')
if (process.platform !== 'win32') await fs.promises.chmod(launcher, 0o700)

const states = []
let runtime
runtime = new ManagedTorRuntime({
  rootDir,
  testSocks: async () => ({ latencyMs: 1 }),
  testLocalSocks: async () => ({ latencyMs: 1 }),
  validateBinary: async binaryPath => ({ binaryPath, version: '0.4.8-test' }),
  testControl: async () => ({ version: '0.4.8-test', processId: runtime?.child?.pid || 0 }),
  openOwningControl: async () => ({
    async shutdown() { runtime?.child?.kill('SIGTERM') },
    close() {}
  }),
  shutdownControl: async () => { runtime?.child?.kill('SIGTERM') },
  spawnProcess: (_binaryPath, args, options) => spawn(process.execPath, [script, ...args], options),
  restartDelays: [25, 50, 100],
  startupTimeoutMs: 3000,
  readinessPollMs: 10,
  healthIntervalMs: 10000,
  onStatus: state => states.push({ ...state })
})

async function waitFor(label, predicate, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (predicate()) return
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  const history = states.slice(-16).map(state => `${state.state}:${state.running ? 'running' : 'stopped'}:${state.pid || 0}`).join(', ')
  throw new Error(`Timed out waiting for Tor runtime state transition ${label}; current=${runtime?.current?.state || 'unknown'}:${runtime?.current?.running ? 'running' : 'stopped'}:${runtime?.child?.pid || 0}; history=[${history}]`)
}

try {
  const first = await runtime.start({ binaryPath: launcher, version: '0.4.8-test' })
  assert.equal(first.state, 'ready')
  const firstPid = runtime.child.pid
  runtime.child.kill('SIGKILL')
  await waitFor('crashed', () => states.some(state => state.state === 'crashed'))
  await waitFor('replacement-ready', () => runtime.current.state === 'ready' && runtime.child?.pid && runtime.child.pid !== firstPid)
  await new Promise(resolve => setTimeout(resolve, 100))
  assert.equal(runtime.current.state, 'ready')
  const secondPid = runtime.child.pid
  assert.notEqual(secondPid, firstPid)
  assert.ok(states.filter(state => state.state === 'ready').length >= 2)
  await runtime.stop()
  assert.equal(runtime.current.running, false)
  assert.equal(runtime.current.state, 'stopped')
  runtime.testControl = async () => { throw new Error('Fixture bootstrap is deliberately stalled') }
  const starting = runtime.start({ binaryPath: launcher, version: '0.4.8-test' }).then(() => null, error => error)
  await waitFor('cancellable-start', () => runtime.child && runtime.current.state === 'starting')
  const cancelledAt = Date.now()
  runtime.managedBinary = async () => ({ binaryPath: launcher })
  runtime.verifyManagedInstall = async () => ({ binaryPath: launcher, version: '0.4.8-test' })
  assert.equal((await runtime.discover()).state,'starting','Discovery must not erase a cancellable startup operation')
  await runtime.stop()
  assert.ok(await starting instanceof Error, 'Cancelled startup must not become ready later')
  assert.ok(Date.now() - cancelledAt < 10000, 'Cancel must not wait for the bootstrap deadline')
  assert.equal(runtime.current.state, 'stopped')
} finally {
  await runtime?.stop({ suppressStatus: true }).catch(() => {})
  await fs.promises.rm(rootDir, { recursive: true, force: true })
}

process.stdout.write('managed Tor crash/restart test passed over a real supervised child process\n')
