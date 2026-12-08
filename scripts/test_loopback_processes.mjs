import assert from 'node:assert/strict'
import { fork } from 'node:child_process'
import { randomBytes } from 'node:crypto'

const childPath = new URL('./adversarial/loopback_peer_child.mjs', import.meta.url)

function waitFor(child, predicate, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error('child process timeout')) }, timeoutMs)
    const onMessage = message => { if (predicate(message)) { cleanup(); resolve(message) } }
    const onExit = code => { cleanup(); reject(new Error(`child exited with ${code}`)) }
    const cleanup = () => { clearTimeout(timer); child.off('message', onMessage); child.off('exit', onExit) }
    child.on('message', onMessage)
    child.on('exit', onExit)
  })
}

async function runMesh(count) {
  const peers = Array.from({ length: count }, (_, index) => fork(childPath, [`peer-${index}`], { stdio: ['ignore', 'ignore', 'inherit', 'ipc'] }))
  try {
    const listening = await Promise.all(peers.map(child => waitFor(child, message => message?.type === 'listening')))
    const received = []
    const rejected = []
    for (const child of peers) {
      child.on('message', message => {
        if (message?.type === 'received') received.push(message)
        if (message?.type === 'rejected' || message?.type === 'sendError') rejected.push(message)
      })
    }
    let sequence = 0
    for (let source = 0; source < count; source += 1) {
      for (let destination = 0; destination < count; destination += 1) {
        if (source === destination) continue
        sequence += 1
        peers[source].send({ type: 'send', destination: `peer-${destination}`, port: listening[destination].port, sequence, replayId: randomBytes(16).toString('hex'), nonce: randomBytes(12).toString('hex') })
      }
    }
    const expected = count * (count - 1)
    const deadline = Date.now() + 15000
    while (received.length < expected && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20))
    assert.equal(received.length, expected)
    assert.deepEqual(rejected, [])
    assert.equal(new Set(received.map(item => `${item.source}:${item.peerId}`)).size, expected)
    return expected
  } finally {
    for (const child of peers) child.send({ type: 'stop' })
    await Promise.all(peers.map(child => new Promise(resolve => { child.once('exit', resolve); setTimeout(() => { child.kill('SIGKILL'); resolve() }, 3000).unref() })))
  }
}

const twoPeerMessages = await runMesh(2)
const multiPeerMessages = await runMesh(5)
process.stdout.write(`loopback process tests passed (${twoPeerMessages} two-peer messages, ${multiPeerMessages} five-peer mesh messages)\n`)
