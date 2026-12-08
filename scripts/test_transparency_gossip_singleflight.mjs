import assert from 'node:assert/strict'
import { createLatestSingleFlightQueue } from '../ui/src/features/app/transparencyGossipScheduler.js'

const queue = createLatestSingleFlightQueue()
let concurrent = 0
let maximumConcurrent = 0
const started = []
let releaseA
let markAStarted
const gateA = new Promise(resolve => { releaseA = resolve })
const aStarted = new Promise(resolve => { markAStarted = resolve })

const first = queue.schedule('route-a', async ({ isLatest }) => {
  started.push('route-a')
  concurrent += 1
  markAStarted()
  maximumConcurrent = Math.max(maximumConcurrent, concurrent)
  await gateA
  concurrent -= 1
  return isLatest()
})
assert.ok(first)
await aStarted
assert.equal(queue.schedule('route-a', async () => true), null, 'duplicate in-flight route state must be coalesced')

const second = queue.schedule('route-b', async ({ isLatest }) => {
  started.push('route-b')
  concurrent += 1
  maximumConcurrent = Math.max(maximumConcurrent, concurrent)
  concurrent -= 1
  return isLatest()
})
assert.ok(second)
const third = queue.schedule('route-c', async ({ isLatest }) => {
  started.push('route-c')
  concurrent += 1
  maximumConcurrent = Math.max(maximumConcurrent, concurrent)
  await Promise.resolve()
  concurrent -= 1
  return isLatest()
})
assert.ok(third)
releaseA()
await third

assert.equal(maximumConcurrent, 1, 'transparency preparation must remain single-flight')
assert.deepEqual(started, ['route-a', 'route-c'], 'superseded queued route states must be skipped')
assert.equal(queue.state().committedKey, 'route-c')
assert.equal(queue.schedule('route-c', async () => true), null, 'committed route state must not be re-gossiped')

queue.reset()
let rerun = 0
const afterReset = queue.schedule('route-c', async () => { rerun += 1; return true })
assert.ok(afterReset)
await afterReset
assert.equal(rerun, 1, 'session reset must allow the current route state to gossip again')

console.log('Identity transparency single-flight gossip scheduler test passed')
