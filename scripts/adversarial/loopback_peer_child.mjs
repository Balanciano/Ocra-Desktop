import net from 'node:net'
import { decodeProtocolMessage, encodeProtocolMessage } from '../../electron/protocolSerialization.mjs'

const peerId = String(process.argv[2] || '')
const replayIds = new Set()
const sequences = new Map()

function frame(value) {
  const output = Buffer.allocUnsafe(value.length + 4)
  output.writeUInt32BE(value.length, 0)
  value.copy(output, 4)
  return output
}

function consume(socket, chunk) {
  socket.buffer = Buffer.concat([socket.buffer || Buffer.alloc(0), chunk])
  while (socket.buffer.length >= 4) {
    const length = socket.buffer.readUInt32BE(0)
    if (length < 1 || length > 1024 * 1024) return socket.destroy(new Error('invalid frame length'))
    if (socket.buffer.length < length + 4) return
    const packet = socket.buffer.subarray(4, length + 4)
    socket.buffer = socket.buffer.subarray(length + 4)
    try {
      const decoded = decodeProtocolMessage('full_data_message', packet, { rejectExpired: false, maximumClockSkewMs: false })
      const body = decoded.body
      const source = String(body.payload?.source || '')
      const destination = String(body.payload?.destination || '')
      const previous = sequences.get(source) || 0
      if (destination !== peerId || body.sequence <= previous || replayIds.has(body.replayId)) throw new Error('replay or destination mismatch')
      sequences.set(source, body.sequence)
      replayIds.add(body.replayId)
      process.send?.({ type: 'received', peerId, source, sequence: body.sequence, replayId: body.replayId })
    } catch (error) {
      process.send?.({ type: 'rejected', peerId, error: String(error?.message || error) })
    }
  }
}

const server = net.createServer(socket => {
  socket.buffer = Buffer.alloc(0)
  socket.on('data', chunk => consume(socket, chunk))
})
await new Promise((resolve, reject) => {
  server.once('error', reject)
  server.listen(0, '127.0.0.1', resolve)
})
process.send?.({ type: 'listening', peerId, port: server.address().port })

process.on('message', message => {
  if (message?.type === 'send') {
    const now = Date.now()
    const body = {
      kind: 'loopback_probe',
      payload: { source: peerId, destination: message.destination, nonce: message.nonce },
      replayId: message.replayId,
      sequence: message.sequence,
      createdAt: now,
      expiresAt: now + 60000
    }
    const packet = encodeProtocolMessage('full_data_message', body, { sequence: message.sequence, createdAt: now, expiresAt: now + 60000, replayId: message.replayId })
    const socket = net.createConnection({ host: '127.0.0.1', port: message.port }, () => socket.end(frame(packet)))
    socket.on('error', error => process.send?.({ type: 'sendError', peerId, error: String(error?.message || error) }))
  } else if (message?.type === 'stop') {
    server.close(() => process.exit(0))
  }
})
