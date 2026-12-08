import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { encodeProtocolMessage, decodeProtocolMessage } from '../electron/protocolSerialization.mjs'

class ReliableRelayReceiver {
  constructor() {
    this.nextSequence = 1
    this.buffered = new Map()
    this.replayIds = new Set()
    this.delivered = []
    this.rejected = []
  }

  receive(packet, now = Date.now()) {
    let decoded
    try {
      decoded = decodeProtocolMessage('full_data_message', packet, { now, rejectExpired: true, maximumClockSkewMs: 300000 })
    } catch (error) {
      this.rejected.push(String(error?.message || error))
      return false
    }
    const body = decoded.body
    if (this.replayIds.has(body.replayId) || body.sequence < this.nextSequence || this.buffered.has(body.sequence)) {
      this.rejected.push('duplicate-or-replay')
      return false
    }
    this.replayIds.add(body.replayId)
    this.buffered.set(body.sequence, body)
    while (this.buffered.has(this.nextSequence)) {
      const value = this.buffered.get(this.nextSequence)
      this.buffered.delete(this.nextSequence)
      this.delivered.push(value)
      this.nextSequence += 1
    }
    return true
  }
}

function packet(sequence, options = {}) {
  const now = Number(options.now || Date.now())
  const body = {
    kind: 'relay_chunk',
    sequence,
    createdAt: now,
    expiresAt: Number(options.expiresAt || now + 60000),
    replayId: String(options.replayId || randomUUID()),
    payload: { sequence, bytes: Buffer.from(`relay-${sequence}`).toString('base64url') }
  }
  return encodeProtocolMessage('full_data_message', body, { sequence, createdAt: body.createdAt, expiresAt: body.expiresAt, replayId: body.replayId })
}

const receiver = new ReliableRelayReceiver()
const packets = [packet(1), packet(2), packet(3), packet(4), packet(5)]
assert.equal(receiver.receive(packets[2]), true)
assert.equal(receiver.receive(packets[0]), true)
assert.deepEqual(receiver.delivered.map(item => item.sequence), [1])
assert.equal(receiver.receive(packets[1]), true)
assert.deepEqual(receiver.delivered.map(item => item.sequence), [1, 2, 3])
assert.equal(receiver.receive(packets[4]), true)
assert.equal(receiver.receive(packets[3]), true)
assert.deepEqual(receiver.delivered.map(item => item.sequence), [1, 2, 3, 4, 5])

assert.equal(receiver.receive(packets[3]), false)
assert.equal(receiver.receive(packets[0]), false)

const corrupt = Buffer.from(packet(6))
corrupt[Math.floor(corrupt.length / 2)] ^= 0x80
assert.equal(receiver.receive(corrupt), false)

const truncated = packet(6).subarray(0, 11)
assert.equal(receiver.receive(truncated), false)

const delayedNow = Date.now()
assert.equal(receiver.receive(packet(6, { now: delayedNow - 1000, expiresAt: delayedNow + 1000 }), delayedNow), true)
assert.equal(receiver.receive(packet(7, { now: delayedNow - 10000, expiresAt: delayedNow - 1 }), delayedNow), false)

const replayId = randomUUID()
assert.equal(receiver.receive(packet(7, { replayId })), true)
assert.equal(receiver.receive(packet(8, { replayId })), false)

const split = packet(8)
const halves = [split.subarray(0, Math.floor(split.length / 2)), split.subarray(Math.floor(split.length / 2))]
assert.equal(receiver.receive(halves[0]), false)
assert.equal(receiver.receive(Buffer.concat(halves)), true)
assert.deepEqual(receiver.delivered.map(item => item.sequence), [1, 2, 3, 4, 5, 6, 7, 8])
assert.ok(receiver.rejected.length >= 7)

process.stdout.write(`relay adversarial tests passed (${receiver.delivered.length} delivered, ${receiver.rejected.length} rejected faults)\n`)
