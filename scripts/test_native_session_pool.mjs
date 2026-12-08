import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PassThrough, Writable } from 'node:stream'
import { NativeSessionPool } from '../electron/nativeSessionPool.mjs'
import { eventSchemaForName } from '../electron/ipc/eventContracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'

const children = []
const spawnOptions = []

function spawnProcess(_executable, _args, options) {
  spawnOptions.push(options)
  const child = new EventEmitter()
  child.stdout = new PassThrough()
  child.stderr = new PassThrough()
  child.killed = false
  let input = ''
  let exited = false
  const exit = () => {
    if (exited) return
    exited = true
    child.killed = true
    queueMicrotask(() => child.emit('exit', 0, null))
  }
  child.stdin = new Writable({
    write(chunk, _encoding, callback) {
      input += chunk.toString('utf8')
      while (input.includes('\n')) {
        const index = input.indexOf('\n')
        const line = input.slice(0, index)
        input = input.slice(index + 1)
        const message = JSON.parse(line)
        child.stdout.write(
          `${JSON.stringify({
            type: 'response',
            id: message.id,
            ok: true,
            data: { command: message.command, payload: message.payload }
          })}\n`
        )
        if (message.command === 'shutdown') queueMicrotask(exit)
      }
      callback()
    }
  })
  child.kill = exit
  children.push(child)
  queueMicrotask(() =>
    child.stdout.write(
      `${JSON.stringify({ type: 'event', event: 'ready', payload: { secureVault: { initialized: true } } })}\n`
    )
  )
  return child
}

const events = []
validateSchema({ nativeSessionId: '41a2b1d1-23b2-48c9-b74b-fc96cc6bba12', code: 0xc0000005, signal: '', expectedFingerprint: '' }, eventSchemaForName('nativeSessionClosed'))
assert.throws(() => validateSchema({ nativeSessionId: '41a2b1d1-23b2-48c9-b74b-fc96cc6bba12', code: 0x100000000, signal: '', expectedFingerprint: '' }, eventSchemaForName('nativeSessionClosed')), /maximum value/)
const pool = new NativeSessionPool({
  maximumSessions: 2,
  resolveExecutable: () => 'mock-backend',
  cwd: '.',
  spawnProcess,
  onEvent: (event, payload) => events.push({ event, payload })
})

const first = await pool.create({ label: 'first', expectedFingerprint: 'AA11' })
const second = await pool.create({ label: 'second', expectedFingerprint: 'BB22' })
assert.equal(pool.list().length, 2)
assert.notEqual(spawnOptions[0].cwd, spawnOptions[1].cwd)
assert.match(spawnOptions[0].cwd, /native-sessions/)
assert.match(spawnOptions[1].cwd, /native-sessions/)
await assert.rejects(() => pool.create({ label: 'overflow' }), /limit/)

const response = await pool.request(first.nativeSessionId, 'getState', {
  value: 7
})
assert.deepEqual(response, { command: 'getState', payload: { value: 7 } })

children[0].emit('exit', null, 'SIGTERM')
await new Promise(resolve => setImmediate(resolve))
assert.equal(pool.list().length, 1)
const forcedExit = events.find(value => value.event === 'nativeSessionClosed' && value.payload.nativeSessionId === first.nativeSessionId)
assert.equal(forcedExit.payload.code, -1, 'signal exits must satisfy the finite-number event contract')
assert.equal(forcedExit.payload.signal, 'SIGTERM')
assert.ok(
  events.some(
    value =>
      value.event === 'nativeSessionClosed' &&
      value.payload.nativeSessionId === first.nativeSessionId
  )
)

const replacement = await pool.create({
  label: 'replacement',
  expectedFingerprint: 'CC33'
})
assert.notEqual(replacement.nativeSessionId, second.nativeSessionId)
assert.equal(pool.list().length, 2)

await pool.closeAll()
assert.equal(pool.list().length, 0)



function spawnWithUnavailableVault(_executable, _args, options) {
  const child = new EventEmitter()
  child.stdout = new PassThrough()
  child.stderr = new PassThrough()
  child.killed = false
  child.stdin = new Writable({ write(_chunk, _encoding, callback) { callback() } })
  child.kill = () => {
    if (child.killed) return
    child.killed = true
    queueMicrotask(() => child.emit('exit', 0, null))
  }
  queueMicrotask(() => child.stdout.write(`${JSON.stringify({ type: 'event', event: 'ready', payload: { secureVault: { initialized: false } } })}
`))
  return child
}

const unavailablePool = new NativeSessionPool({
  maximumSessions: 1,
  resolveExecutable: () => 'mock-backend',
  cwd: '.',
  spawnProcess: spawnWithUnavailableVault,
  onEvent: () => {},
  onDiagnostic: () => {}
})
await assert.rejects(() => unavailablePool.create({ label: 'vault-unavailable' }), /vault did not become ready/)
assert.equal(unavailablePool.list().length, 0)

const exitedPool = new NativeSessionPool({
  resolveExecutable: () => 'mock-backend', cwd: '.', onEvent: () => {},
  spawnProcess() {
    const child = new EventEmitter();
    child.stdout = new PassThrough(); child.stderr = new PassThrough();
    child.stdin = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
    child.kill = () => {}; child.killed = false;
    queueMicrotask(() => child.emit('exit', 23, null));
    return child;
  }
});
await assert.rejects(exitedPool.create(), /exited before becoming ready.*23/);
assert.equal(exitedPool.list().length, 0, 'startup exit must reject rather than leave IPC unresolved');

process.stdout.write('Ocra parallel native secure-session pool tests passed\n')
