import { randomBytes } from 'node:crypto'

export class MediaRelayBatcher {
  constructor(options = {}) {
    if (typeof options.deliver !== 'function') throw new Error('A relay batch delivery function is required')
    this.deliver = options.deliver
    this.intervalMs = Math.max(5, Math.min(250, Number(options.intervalMs || 25)))
    this.maximumPackets = Math.max(8, Math.min(4096, Number(options.maximumPackets || 512)))
    this.maximumBytes = Math.max(64 * 1024, Math.min(64 * 1024 * 1024, Number(options.maximumBytes || 16 * 1024 * 1024)))
    this.queues = new Map()
    this.packetCount = 0
    this.byteCount = 0
    this.timer = null
    this.closed = false
    this.flushing = false
    this.batches = 0
    this.deliveredPackets = 0
  }

  enqueue(sender, packet, metadata) {
    if (this.closed) throw new Error('The relay batcher is closed')
    if (!sender || !Buffer.isBuffer(packet)) throw new Error('The relay batch packet is invalid')
    if (this.packetCount >= this.maximumPackets || this.byteCount + packet.length > this.maximumBytes) throw new Error('The relay batch queue reached its bounded capacity')
    let queue = this.queues.get(sender)
    if (!queue) {
      queue = []
      this.queues.set(sender, queue)
    }
    queue.push({ packet, metadata })
    this.packetCount += 1
    this.byteCount += packet.length
    if (this.timer === null) this.timer = setTimeout(() => void this.flush(), this.intervalMs)
  }

  randomizedSenders() {
    return [...this.queues.keys()]
      .map(sender => ({ sender, order: randomBytes(4).readUInt32BE(0) }))
      .sort((left, right) => left.order - right.order)
      .map(value => value.sender)
  }

  async flush() {
    if (this.closed || this.flushing) return
    if (this.timer !== null) clearTimeout(this.timer)
    this.timer = null
    this.flushing = true
    try {
      const senders = this.randomizedSenders()
      let remaining = true
      while (remaining) {
        remaining = false
        for (const sender of senders) {
          const queue = this.queues.get(sender)
          const item = queue?.shift()
          if (!item) continue
          remaining = true
          this.packetCount -= 1
          this.byteCount -= item.packet.length
          await this.deliver(sender, item.packet, item.metadata)
          this.deliveredPackets += 1
          if (!queue.length) this.queues.delete(sender)
        }
      }
      if (senders.length) this.batches += 1
    } finally {
      this.flushing = false
      if (this.packetCount && !this.closed && this.timer === null) this.timer = setTimeout(() => void this.flush(), this.intervalMs)
    }
  }

  stats() {
    return Object.freeze({ batches: this.batches, deliveredPackets: this.deliveredPackets, queuedPackets: this.packetCount, queuedBytes: this.byteCount })
  }

  async close() {
    if (this.timer !== null) clearTimeout(this.timer)
    this.timer = null
    await this.flush()
    this.closed = true
    this.queues.clear()
    this.packetCount = 0
    this.byteCount = 0
  }
}
