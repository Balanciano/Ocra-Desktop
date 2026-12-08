import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import vm from 'node:vm'
import { EventEmitter } from 'node:events'
import { ManagedTorRuntime, renameTorManagedPath } from '../electron/torRuntime.mjs'

const root = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-tor-transient-'))
try {
  const source = await fs.promises.readFile(new URL('../electron/torRuntime.mjs', import.meta.url), 'utf8')
  const captureSource = source.slice(source.indexOf('async function spawnCapture('), source.indexOf('async function validateTorBinary('))
  const capture = vm.runInNewContext(`(${captureSource.trim()})`, {
    path, process: { env: {} }, setTimeout, clearTimeout,
    spawn() {
      const child = new EventEmitter()
      child.stdout = new EventEmitter()
      child.stderr = new EventEmitter()
      child.kill = () => {}
      queueMicrotask(() => {
        child.emit('exit', 0)
        child.stdout.emit('data', Buffer.from('Tor version 0.4.9.6.\n'))
        child.emit('close', 0)
      })
      return child
    }
  })
  const captured = await capture(path.join(root, 'fixture-tor'), ['--version'])
  assert.equal(captured.code, 0)
  assert.match(captured.stdout, /Tor version 0\.4\.9\.6/, 'version validation must wait until stdout drains after process exit')
  let attempts = 0
  const pauses = []
  await renameTorManagedPath(root, path.join(root, 'bundle-staging-fixture'), path.join(root, 'bundle'), {
    async rename() { attempts++; if (attempts <= 2) throw Object.assign(new Error('Sharing violation'), {code: attempts === 1 ? 'EPERM' : 'EBUSY'}) },
    async pause(ms) { pauses.push(ms) }
  })
  assert.equal(attempts, 3)
  assert.deepEqual(pauses, [100, 200])
  await assert.rejects(renameTorManagedPath(root, path.join(root, '..', 'outside'), path.join(root, 'bundle')), /managed directory/)
  let bounded = 0
  await assert.rejects(renameTorManagedPath(root, path.join(root, 'staging'), path.join(root, 'bundle'), {
    async rename() { bounded++; throw Object.assign(new Error('Persistent lock'), {code:'EACCES'}) }, async pause() {}
  }), /Persistent lock/)
  assert.equal(bounded, 7)
  let permanent = 0
  await assert.rejects(renameTorManagedPath(root, path.join(root, 'staging'), path.join(root, 'bundle'), {
    async rename() { permanent++; throw Object.assign(new Error('Not found'), {code:'ENOENT'}) }, async pause() {}
  }), /Not found/)
  assert.equal(permanent, 1)
  const existing = path.join(root, 'existing-tor')
  await fs.promises.writeFile(existing, 'fixture')
  const runtime = new ManagedTorRuntime({
    rootDir: path.join(root, 'managed'),
    testSocks: async () => ({ ok: true, latencyMs: 1 }),
    onStatus: () => {},
    onDiagnostic: async () => {}
  })
  runtime.current = {
    ...runtime.current,
    state: 'downloading',
    binaryPath: path.join(root, 'bundle', 'tor', 'tor.exe'),
    cookiePath: path.join(root, 'managed', 'data', 'control_auth_cookie'),
    torrcPath: path.join(root, 'managed', 'config', 'torrc'),
    discovered: [
      { path: path.join(root, 'vanished-tor.exe'), version: '', source: 'stale', managed: true, usable: false },
      { path: existing, version: '0.4.9.11', source: 'fixture', managed: false, usable: true }
    ]
  }
  const status = await runtime.status()
  assert.equal(status.binaryPath, '')
  assert.equal(status.cookiePath, '')
  assert.equal(status.torrcPath, '')
  assert.equal(status.discovered[0].path, '')
  assert.equal(status.discovered[1].path, existing)

  const emitted = []
  runtime.onStatus = value => emitted.push(value)
  runtime.emit({ state: 'verifying', progress: 0.6 })
  assert.equal(emitted.at(-1).binaryPath, '')
  assert.equal(runtime.current.binaryPath.endsWith(path.join('bundle', 'tor', 'tor.exe')), true, 'internal status should retain the intended managed path while IPC snapshots stay safe')

  process.stdout.write('Managed Tor transient filesystem status-path checks passed\n')
} finally {
  await fs.promises.rm(root, { recursive: true, force: true })
}
