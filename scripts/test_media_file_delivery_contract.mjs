import assert from 'node:assert/strict'
import fs from 'node:fs'
import { createOnionFragmentSender } from '../ui/src/features/app/onionFragmentSender.js'
import { nextQueuedTransfer, restoreInterruptedTransferQueue } from '../ui/src/features/app/transferQueueDispatch.js'

const deferred = () => {
  let resolve
  const promise = new Promise(done => { resolve = done })
  return { promise, resolve }
}

const firstRead = deferred()
const sent = []
const sender = createOnionFragmentSender({
  send: async (bytes, final) => { sent.push({ bytes: [...bytes], final }) },
  maximumQueuedBytes: 100,
  fragmentBytes: 3
})
const first = sender.enqueueBlob({ size: 5, async arrayBuffer() { await firstRead.promise; return Uint8Array.from([1, 2, 3, 4, 5]).buffer } })
const second = sender.enqueueBlob({ size: 4, async arrayBuffer() { return Uint8Array.from([6, 7, 8, 9]).buffer } })
const closed = sender.finish()
await Promise.resolve()
assert.equal(sent.length, 0)
firstRead.resolve()
await Promise.all([first, second, closed])
assert.deepEqual(sent, [
  { bytes: [1, 2, 3], final: false },
  { bytes: [4, 5], final: false },
  { bytes: [6, 7, 8], final: false },
  { bytes: [9], final: false },
  { bytes: [], final: true }
])
assert.equal(sender.pendingBytes(), 0)
await assert.rejects(sender.enqueueBlob(new Blob(['late'])), /already ending/)
await assert.rejects(sender.finish(), /already finalized/)

const hold = deferred()
const errors = []
const blocked = createOnionFragmentSender({
  maximumQueuedBytes: 5,
  fragmentBytes: 2,
  send: async () => {},
  onFailure: error => errors.push(error.message)
})
const running = blocked.enqueueBlob({ size: 4, async arrayBuffer() { await hold.promise; return new Uint8Array(4).buffer } })
await assert.rejects(blocked.enqueueBlob(new Blob(['12'])), /bounded media queue is full/)
hold.resolve()
await assert.rejects(running, /bounded media queue is full/)
await assert.rejects(blocked.finish(), /bounded media queue is full/)
assert.equal(errors.length, 1)
assert.equal(blocked.pendingBytes(), 0)

let time = 0
const aged = createOnionFragmentSender({
  now: () => time,
  maximumQueuedAgeMs: 120,
  send: async () => { throw new Error('Stale media reached the send function') },
})
const stale = aged.enqueueBlob({ size: 1, async arrayBuffer() { time = 150; return new Uint8Array(1).buffer } })
await assert.rejects(stale, /behind the live call/)
assert.equal(aged.pendingBytes(), 0)

const source = fs.readFileSync(new URL('../ui/src/features/app/controllers/mediaController.js', import.meta.url), 'utf8')
assert.match(source, /createOnionFragmentSender\(/)
assert.match(source, /fragments\.enqueueBlob\(event\.data\)/)
assert.match(source, /fragments\.finish\(\)/)
assert.doesNotMatch(source, /event\.data\s*\.arrayBuffer\(\)\s*\.then/)

const peer = 'f'.repeat(64)
const otherPeer = 'a'.repeat(64)
const queue = [
  { id: 'failed', status: 'failed', peerFingerprint: peer },
  { id: 'other', status: 'queued', peerFingerprint: otherPeer },
  { id: 'ready', status: 'queued', peerFingerprint: peer }
]
assert.equal(nextQueuedTransfer(queue, peer)?.id, 'ready')
assert.equal(nextQueuedTransfer(queue, otherPeer)?.id, 'other')
assert.equal(nextQueuedTransfer(queue, '') , null)
const recovered = restoreInterruptedTransferQueue([
  { id: 'offering', status: 'offering' },
  { id: 'transferring', status: 'transferring' },
  { id: 'waiting', status: 'waiting' },
  { id: 'ready', status: 'queued' },
  { id: 'done', status: 'complete' }
])
assert.deepEqual(recovered.map(item => item.status), ['failed', 'failed', 'failed', 'queued', 'complete'])
assert.match(recovered[0].error, /original peer/)
assert.equal(nextQueuedTransfer(recovered, peer), null)

const session = fs.readFileSync(new URL('../ui/src/features/app/controllers/sessionController.js', import.meta.url), 'utf8')
assert.match(session, /File acceptance failed:/)
assert.match(session, /File rejection failed:/)
assert.match(session, /original verified peer before retrying/)
assert.doesNotMatch(session, /peerFingerprint: peerDevice\?\.fingerprint \|\| entry\.peerFingerprint/)

const files = fs.readFileSync(new URL('../ui/src/features/app/views/FilesView.jsx', import.meta.url), 'utf8')
assert.match(files, /for \(const item of transferQueue\)/)
assert.match(files, /history\.map/)

const app = fs.readFileSync(new URL('../ui/src/features/app/AppContainer.jsx', import.meta.url), 'utf8')
assert.match(app, /nextQueuedTransfer\(transferQueue, peerDevice\.fingerprint\)/)
assert.match(app, /restoreInterruptedTransferQueue\(queue \|\| \[\]\)/)

const localData = fs.readFileSync(new URL('../electron/ipc/controllers/localDataController.mjs', import.meta.url), 'utf8')
assert.match(localData, /'transfer-queue:load':[\s\S]*?allowMissingPaths: true/)
assert.match(localData, /The queued source file was moved or deleted/)

assert.match(app, /Array\.from\(event\.dataTransfer\?\.files \|\| \[\]\)\.slice\(0, 32\)/)
const windowsBuild = fs.readFileSync(new URL('./build_windows.ps1', import.meta.url), 'utf8')
assert.match(windowsBuild, /scripts\/test_packaged_startup\.mjs/)

for (const file of ['UPDATE_AND_RUN_TWO_CLIENTS.bat', 'UPDATE_AND_RUN.bat']) {
  const launcher = fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
  assert.doesNotMatch(launcher, /-SkipNpmInstall/)
}
console.log('Media ordering, bounded buffering, explicit retry, peer binding, visible queue, and fresh install launcher regressions passed')
