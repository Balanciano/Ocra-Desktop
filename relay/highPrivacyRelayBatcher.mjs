import { randomBytes } from 'node:crypto'
import { createAuthenticatedRelayCover, encodeHighPrivacyBatch, parseHighPrivacyRecord } from './highPrivacyRelayProtocol.mjs'

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value)
  if (!Number.isSafeInteger(number)) return fallback
  return Math.min(maximum, Math.max(minimum, number))
}

export class HighPrivacyRelayBatcher {
  constructor(options = {}) {
    if (typeof options.deliverBatch !== 'function') throw new Error('A high-privacy relay batch delivery function is required')
    this.deliverBatch = options.deliverBatch
    this.recordBytes = Number(options.recordBytes || 0)
    this.intervalMs = boundedInteger(options.intervalMs, 50, 500, 100)
    this.batchSlots = boundedInteger(options.batchSlots, 2, 16, 4)
    this.lifecycleEpochMs = boundedInteger(options.lifecycleEpochMs, 1000, 4000, 2000)
    this.identifierRotationEpochs = boundedInteger(options.identifierRotationEpochs, 1, 16, 4)
    this.coverKey = Buffer.from(options.coverKey || [])
    if (![65536, 262144, 1048576].includes(this.recordBytes) || this.coverKey.length !== 32) throw new Error('The high-privacy relay batch profile is invalid')
    this.now = typeof options.now === 'function' ? options.now : () => Date.now()
    this.setTimer = typeof options.setTimer === 'function' ? options.setTimer : setTimeout
    this.clearTimer = typeof options.clearTimer === 'function' ? options.clearTimer : clearTimeout
    this.participants = new Map()
    this.pending = new Map()
    this.timer = null
    this.closed = false
    this.flushing = false
    this.batches = 0
    this.senderRecords = 0
    this.coverRecords = 0
    this.replacedRecords = 0
    this.invalidEpochRecords = 0
  }

  currentEpoch(now = this.now()) {
    return Math.floor(now / this.intervalMs) >>> 0
  }

  currentIdentifierEpoch(now = this.now()) {
    return Math.floor(Math.floor(now / this.lifecycleEpochMs) / this.identifierRotationEpochs) >>> 0
  }

  register(sender, activationEpoch = 0) {
    if (this.closed || !sender) throw new Error('The high-privacy relay batcher is closed')
    this.participants.set(sender, { activationEpoch: Math.max(0, Number(activationEpoch || 0)) })
    if (this.participants.size > this.batchSlots) {
      this.participants.delete(sender)
      throw new Error('The high-privacy relay batch has no unused participant slot')
    }
    this.schedule()
  }

  unregister(sender) {
    this.participants.delete(sender)
    const pending = this.pending.get(sender)
    pending?.fill(0)
    this.pending.delete(sender)
    if (!this.participants.size && this.timer !== null) {
      this.clearTimer(this.timer)
      this.timer = null
    }
  }

  enqueue(sender, recordValue) {
    if (this.closed || !this.participants.has(sender)) throw new Error('The high-privacy relay sender is not registered')
    const parsed = parseHighPrivacyRecord(recordValue, this.recordBytes)
    const current = this.currentEpoch()
    const distance = (parsed.epoch - current) | 0
    if (distance < -2 || distance > 2) {
      this.invalidEpochRecords += 1
      throw new Error('The high-privacy relay record is outside the accepted epoch window')
    }
    const prior = this.pending.get(sender)
    if (prior) {
      prior.fill(0)
      this.replacedRecords += 1
    }
    this.pending.set(sender, Buffer.from(parsed.record))
    this.schedule()
  }

  schedule() {
    if (this.closed || this.timer !== null || !this.participants.size) return
    const now = this.now()
    const target = (Math.floor(now / this.intervalMs) + 1) * this.intervalMs
    this.timer = this.setTimer(() => {
      this.timer = null
      void this.flush(target).finally(() => this.schedule())
    }, Math.max(0, target - now))
  }

  activeParticipants(epoch) {
    return [...this.participants.entries()]
      .filter(([, value]) => ((epoch - value.activationEpoch) | 0) >= 0)
      .map(([sender]) => sender)
      .slice(0, this.batchSlots)
  }

  async flush(now = this.now()) {
    if (this.closed || this.flushing || !this.participants.size) return null
    this.flushing = true
    const records = []
    try {
      const epoch = this.currentEpoch(now)
      const identifierEpoch = this.currentIdentifierEpoch(now)
      for (const sender of this.activeParticipants(epoch)) {
        const record = this.pending.get(sender)
        if (record) {
          this.pending.delete(sender)
          records.push(record)
          this.senderRecords += 1
        } else {
          records.push(createAuthenticatedRelayCover({ recordBytes: this.recordBytes, coverKey: this.coverKey, epoch, identifierEpoch }))
          this.coverRecords += 1
        }
      }
      while (records.length < this.batchSlots) {
        records.push(createAuthenticatedRelayCover({ recordBytes: this.recordBytes, coverKey: this.coverKey, epoch, identifierEpoch }))
        this.coverRecords += 1
      }
      for (let index = records.length - 1; index > 0; index -= 1) {
        const swap = randomBytes(4).readUInt32BE(0) % (index + 1)
        const prior = records[index]
        records[index] = records[swap]
        records[swap] = prior
      }
      const batch = encodeHighPrivacyBatch({ pass: 1, slots: this.batchSlots, recordBytes: this.recordBytes, intervalMs: this.intervalMs, epoch, identifierEpoch, records })
      await this.deliverBatch(batch, { epoch, identifierEpoch, slots: this.batchSlots, recordBytes: this.recordBytes })
      this.batches += 1
      return batch
    } finally {
      for (const record of records) record.fill(0)
      this.flushing = false
    }
  }

  stats() {
    return Object.freeze({
      batches: this.batches,
      participants: this.participants.size,
      pendingRecords: this.pending.size,
      senderRecords: this.senderRecords,
      coverRecords: this.coverRecords,
      replacedRecords: this.replacedRecords,
      invalidEpochRecords: this.invalidEpochRecords,
      recordBytes: this.recordBytes,
      intervalMs: this.intervalMs,
      batchSlots: this.batchSlots,
    })
  }

  async close() {
    if (this.timer !== null) this.clearTimer(this.timer)
    this.timer = null
    this.closed = true
    for (const record of this.pending.values()) record.fill(0)
    this.pending.clear()
    this.participants.clear()
    this.coverKey.fill(0)
  }
}
