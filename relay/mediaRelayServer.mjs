import http from 'node:http'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { WebSocket, WebSocketServer } from 'ws'
import { decodeAnyProtocolMessage, encodeProtocolMessage } from '../electron/protocolSerialization.mjs'
import { MediaRelayBatcher } from './mediaRelayBatcher.mjs'
import { HighPrivacyRelayBatcher } from './highPrivacyRelayBatcher.mjs'
import {
  decodeHighPrivacyBatch,
  deriveRelayCoverKey,
  highPrivacyRelayConstants,
  participantCapability,
  parseHighPrivacyRecord,
  reshuffleHighPrivacyBatch,
  verifyParticipantCapability,
} from './highPrivacyRelayProtocol.mjs'

const protocol = 'GPQ-MediaRelay/2'
const host = String(process.env.GPQ_MEDIA_RELAY_HOST || '127.1.0.1')
const port = Math.max(1, Math.min(65535, Number(process.env.GPQ_MEDIA_RELAY_PORT || 17656)))
const splitPeerUrl = sanitizeSplitPeer(process.env.GPQ_MEDIA_RELAY_SPLIT_PEER_URL || '')
const maximumPacketBytes = 1024 * 1024
const maximumPayloadBytes = highPrivacyRelayConstants.maximumBatchBytes
const maximumRoomClients = 64
const maximumRooms = 2048
const softBackpressureBytes = 2 * 1024 * 1024
const hardBackpressureBytes = 24 * 1024 * 1024
const maximumLegacyBytesPerSecond = 24 * 1024 * 1024
const roomPattern = /^[0-9a-f]{64}$/
const clientPattern = /^[0-9a-f]{32}$/
const tokenPattern = /^[A-Za-z0-9_-]{43}$/
const capabilityPattern = /^[A-Za-z0-9_-]{43}$/
const rooms = new Map()
const controlPrefix = 'GPQCBOR1:'
const clientControlNames = ['media_relay_hello', 'media_relay_subscription']
const serverControlNames = ['media_relay_welcome', 'media_relay_drop', 'media_relay_error']

function sanitizeSplitPeer(value) {
  const text = String(value || '').trim()
  if (!text) return ''
  let url
  try { url = new URL(text) } catch { throw new Error('GPQ_MEDIA_RELAY_SPLIT_PEER_URL is invalid') }
  const loopback = ['127.0.0.1', '127.1.0.1', 'localhost', '::1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'wss:' && !(url.protocol === 'ws:' && loopback)) throw new Error('The split-trust peer must use wss:// or a loopback ws:// URL')
  url.hash = ''
  url.username = ''
  url.password = ''
  return url.toString()
}

function tokenDigest(value) {
  if (!tokenPattern.test(String(value || ''))) return null
  const token = Buffer.from(String(value), 'base64url')
  if (token.length !== 32 || token.toString('base64url') !== value) {
    token.fill(0)
    return null
  }
  const digest = createHash('sha256').update(token).digest()
  token.fill(0)
  return digest
}

function sameDigest(left, right) {
  return Buffer.isBuffer(left) && Buffer.isBuffer(right) && left.length === right.length && timingSafeEqual(left, right)
}

function controlBody(fields, sequence) {
  const createdAt = Date.now()
  return { version: 1, ...fields, sequence, createdAt, expiresAt: createdAt + 30000, replayId: randomBytes(16).toString('hex') }
}

function encodeControl(name, fields, sequence) {
  return `${controlPrefix}${encodeProtocolMessage(name, controlBody(fields, sequence)).toString('base64url')}`
}

function sendControl(socket, name, fields) {
  if (socket.readyState !== 1) return
  socket.outgoingSequence += 1
  socket.send(encodeControl(name, fields, socket.outgoingSequence))
}

function decodeControl(value, names = clientControlNames) {
  const text = String(value || '')
  if (!text.startsWith(controlPrefix)) throw new Error('Legacy or malformed media-relay control framing was rejected')
  const encoded = text.slice(controlPrefix.length)
  const packet = Buffer.from(encoded, 'base64url')
  if (!packet.length || packet.toString('base64url') !== encoded) throw new Error('The media-relay control packet is not canonical base64url')
  return decodeAnyProtocolMessage(packet, names)
}

function privacyConfiguration(value = {}) {
  if (value.privacyMode !== 'fixed-batch') return Object.freeze({ mode: 'off' })
  const relayMode = value.relayMode === 'split-trust' ? 'split-trust' : 'one-relay'
  const role = ['single', 'split-ingress', 'split-egress', 'split-bridge'].includes(value.relayRole) ? value.relayRole : ''
  const recordBytes = Number(value.recordBytes)
  const intervalMs = Number(value.intervalMs)
  const batchSlots = Number(value.batchSlots)
  const lifecycleEpochMs = Number(value.lifecycleEpochMs)
  const identifierRotationEpochs = Number(value.identifierRotationEpochs)
  const activationEpoch = Number(value.activationEpoch)
  const participantCapabilityValue = String(value.participantCapability || '')
  if (!role || ![65536, 262144, 1048576].includes(recordBytes) || ![50, 100, 250, 500].includes(intervalMs) || !Number.isSafeInteger(batchSlots) || batchSlots < 2 || batchSlots > 16 || ![1000, 2000, 4000].includes(lifecycleEpochMs) || !Number.isSafeInteger(identifierRotationEpochs) || identifierRotationEpochs < 1 || identifierRotationEpochs > 16 || !Number.isSafeInteger(activationEpoch) || activationEpoch < 0 || !capabilityPattern.test(participantCapabilityValue)) throw new Error('The high-privacy relay profile is invalid')
  if (relayMode === 'one-relay' && role !== 'single') throw new Error('The one-relay profile has an invalid role')
  if (relayMode === 'split-trust' && !['split-ingress', 'split-egress', 'split-bridge'].includes(role)) throw new Error('The split-trust profile has an invalid role')
  return Object.freeze({ mode: 'fixed-batch', relayMode, role, recordBytes, intervalMs, batchSlots, lifecycleEpochMs, identifierRotationEpochs, activationEpoch, participantCapability: participantCapabilityValue })
}

function samePrivacyProfile(left, right) {
  if (left.mode !== right.mode) return false
  if (left.mode === 'off') return true
  return left.relayMode === right.relayMode && left.recordBytes === right.recordBytes && left.intervalMs === right.intervalMs && left.batchSlots === right.batchSlots && left.lifecycleEpochMs === right.lifecycleEpochMs && left.identifierRotationEpochs === right.identifierRotationEpochs
}

function createRoom(value, digest, privacy) {
  const accessToken = Buffer.from(String(value.accessToken), 'base64url')
  const room = {
    tokenDigest: digest,
    accessToken,
    coverKey: privacy.mode === 'fixed-batch' ? deriveRelayCoverKey(value.accessToken, value.roomId) : Buffer.alloc(0),
    privacy: Object.freeze({ ...privacy, role: undefined, activationEpoch: undefined, participantCapability: undefined }),
    clients: new Set(),
    lastActiveAt: Date.now(),
    legacyBatcher: null,
    privacyBatcher: null,
    splitBridge: null,
    bridgeRetryTimer: null,
    bridgeRetryMs: 500,
  }
  if (privacy.mode === 'off') room.legacyBatcher = new MediaRelayBatcher({ deliver: async (sender, packet, metadata) => deliverLegacyPacket(sender, packet, metadata.kind, metadata.layer) })
  return room
}

function ensurePrivacyBatcher(room) {
  if (room.privacy.mode !== 'fixed-batch' || room.privacyBatcher) return
  room.privacyBatcher = new HighPrivacyRelayBatcher({
    recordBytes: room.privacy.recordBytes,
    intervalMs: room.privacy.intervalMs,
    batchSlots: room.privacy.batchSlots,
    lifecycleEpochMs: room.privacy.lifecycleEpochMs,
    identifierRotationEpochs: room.privacy.identifierRotationEpochs,
    coverKey: room.coverKey,
    deliverBatch: async batch => deliverPrivacyBatch(room, batch),
  })
}

function roomFor(value, privacy) {
  let room = rooms.get(value.roomId)
  const digest = tokenDigest(value.accessToken)
  if (!digest || digest.toString('hex') !== String(value.roomId || '')) {
    digest?.fill(0)
    throw new Error('The room capability is invalid')
  }
  if (!room) {
    if (rooms.size >= maximumRooms) throw new Error('The relay room limit has been reached')
    room = createRoom(value, digest, privacy)
    rooms.set(value.roomId, room)
  } else {
    if (!sameDigest(room.tokenDigest, digest) || !samePrivacyProfile(room.privacy, privacy)) {
      digest.fill(0)
      throw new Error('The room capability or privacy profile was rejected')
    }
    digest.fill(0)
  }
  return room
}

function parseLegacyPacket(data) {
  const packet = Buffer.isBuffer(data) ? data : Buffer.from(data)
  if (packet.length < 52 || packet.length > maximumPacketBytes) throw new Error('The encrypted packet is outside the safe size bound')
  if (packet.toString('ascii', 0, 4) !== 'GMR1' || packet[4] !== 1) throw new Error('The encrypted packet format is unsupported')
  const kind = packet[5]
  const layer = packet[6]
  if (kind > 3 || layer > 2) throw new Error('The packet priority metadata is invalid')
  return { packet, kind, layer }
}

function privacyRateLimit(privacy) {
  if (privacy?.mode !== 'fixed-batch') return maximumLegacyBytesPerSecond
  const unitBytes = privacy.role === 'split-bridge'
    ? highPrivacyRelayConstants.batchHeaderBytes + privacy.batchSlots * privacy.recordBytes
    : privacy.recordBytes
  return Math.ceil(unitBytes * 1000 / privacy.intervalMs) + unitBytes * 2
}

function allowRate(socket, bytes) {
  const now = Date.now()
  if (!socket.rateWindowAt || now - socket.rateWindowAt >= 1000) {
    socket.rateWindowAt = now
    socket.rateBytes = 0
  }
  socket.rateBytes += bytes
  return socket.rateBytes <= Math.max(1, Number(socket.rateLimitBytesPerSecond || maximumLegacyBytesPerSecond))
}

function deliverLegacyPacket(sender, packet, kind, layer) {
  const room = sender.room
  if (!room) return
  let dropped = 0
  for (const peer of room.clients) {
    if (peer === sender || peer.readyState !== 1) continue
    if (kind !== 1 && layer > peer.maximumLayer) continue
    if (peer.bufferedAmount >= hardBackpressureBytes || (peer.bufferedAmount >= softBackpressureBytes && kind !== 1)) {
      dropped += 1
      continue
    }
    peer.send(packet, { binary: true })
  }
  if (dropped) sendControl(sender, 'media_relay_drop', { count: dropped })
}

function broadcastPrivacyBatch(room, batch, role) {
  let dropped = 0
  for (const peer of room.clients) {
    if (peer.readyState !== 1 || !peer.welcomed || peer.privacyRole !== role) continue
    if (peer.bufferedAmount >= hardBackpressureBytes) {
      dropped += 1
      continue
    }
    peer.send(batch, { binary: true })
  }
  if (dropped) for (const peer of room.clients) if (peer.privacyRole === role) sendControl(peer, 'media_relay_drop', { count: dropped })
}

async function deliverPrivacyBatch(room, batch) {
  room.lastActiveAt = Date.now()
  if (room.privacy.relayMode === 'one-relay') {
    broadcastPrivacyBatch(room, batch, 'single')
    return
  }
  await ensureSplitBridge(room)
  const bridge = room.splitBridge
  if (!bridge?.ready || bridge.socket.readyState !== 1 || bridge.socket.bufferedAmount >= hardBackpressureBytes) {
    for (const peer of room.clients) if (peer.privacyRole === 'split-ingress') sendControl(peer, 'media_relay_drop', { count: 1 })
    return
  }
  bridge.socket.send(batch, { binary: true })
}

function splitBridgeHello(room, socket) {
  const clientId = createHash('sha256').update(room.tokenDigest).update('split-bridge').digest('hex').slice(0, 32)
  const activationEpoch = Math.floor(Date.now() / room.privacy.intervalMs) >>> 0
  const accessToken = room.accessToken.toString('base64url')
  const capability = participantCapability(accessToken, room.tokenDigest.toString('hex'), clientId, activationEpoch, 'split-trust', 'split-bridge')
  socket.outgoingSequence += 1
  socket.send(encodeControl('media_relay_hello', {
    roomId: room.tokenDigest.toString('hex'),
    accessToken,
    clientId,
    maximumLayer: 2,
    privacyMode: 'fixed-batch',
    relayMode: 'split-trust',
    relayRole: 'split-bridge',
    recordBytes: room.privacy.recordBytes,
    intervalMs: room.privacy.intervalMs,
    batchSlots: room.privacy.batchSlots,
    lifecycleEpochMs: room.privacy.lifecycleEpochMs,
    identifierRotationEpochs: room.privacy.identifierRotationEpochs,
    activationEpoch,
    participantCapability: capability,
  }, socket.outgoingSequence))
}

async function ensureSplitBridge(room) {
  if (room.privacy.relayMode !== 'split-trust') return
  if (!splitPeerUrl) throw new Error('This ingress relay has no configured split-trust egress peer')
  if (room.splitBridge?.socket?.readyState === 0 || room.splitBridge?.socket?.readyState === 1) return
  clearTimeout(room.bridgeRetryTimer)
  const socket = new WebSocket(splitPeerUrl, { maxPayload: maximumPayloadBytes, perMessageDeflate: false, handshakeTimeout: 10000 })
  socket.outgoingSequence = 0
  socket.incomingSequence = -1
  socket.controlReplay = new Set()
  const bridge = { socket, ready: false }
  room.splitBridge = bridge
  socket.on('open', () => splitBridgeHello(room, socket))
  socket.on('message', (data, isBinary) => {
    if (isBinary) return
    try {
      const decoded = decodeControl(data.toString(), serverControlNames)
      if (decoded.header.sequence <= socket.incomingSequence || socket.controlReplay.has(decoded.header.replayId)) return
      socket.incomingSequence = decoded.header.sequence
      socket.controlReplay.add(decoded.header.replayId)
      if (decoded.name === 'media_relay_welcome') {
        bridge.ready = true
        room.bridgeRetryMs = 500
      }
    } catch {}
  })
  socket.on('close', () => {
    bridge.ready = false
    if (room.splitBridge === bridge) room.splitBridge = null
    if (!rooms.has(room.tokenDigest.toString('hex')) || !room.clients.size) return
    const delay = room.bridgeRetryMs
    room.bridgeRetryMs = Math.min(15000, Math.max(500, Math.round(room.bridgeRetryMs * 1.8)))
    room.bridgeRetryTimer = setTimeout(() => void ensureSplitBridge(room).catch(() => {}), delay)
  })
  socket.on('error', () => {})
}

function acceptPrivacyHello(socket, room, value, privacy) {
  if (!verifyParticipantCapability({
    accessToken: value.accessToken,
    roomId: value.roomId,
    clientId: value.clientId,
    activationEpoch: privacy.activationEpoch,
    relayMode: privacy.relayMode,
    role: privacy.role,
    capability: privacy.participantCapability,
  })) throw new Error('The group-scoped participant capability is invalid')
  for (const peer of room.clients) {
    if (peer.readyState === 1 && peer.clientId === value.clientId && peer.privacyRole === privacy.role) throw new Error('This participant already has an active relay role')
  }
  socket.privacyRole = privacy.role
  socket.activationEpoch = privacy.activationEpoch
  socket.rateLimitBytesPerSecond = privacyRateLimit(privacy)
  if (privacy.role === 'single' || privacy.role === 'split-ingress') {
    ensurePrivacyBatcher(room)
    room.privacyBatcher.register(socket, privacy.activationEpoch)
  }
  if (privacy.role === 'split-ingress') void ensureSplitBridge(room).catch(error => sendControl(socket, 'media_relay_error', { message: String(error.message || error).slice(0, 240) }))
}

function broadcastLegacy(sender, data) {
  const { packet, kind, layer } = parseLegacyPacket(data)
  if (!allowRate(sender, packet.length)) throw new Error('The sender exceeded the media-relay rate limit')
  const room = sender.room
  room.lastActiveAt = Date.now()
  room.legacyBatcher.enqueue(sender, packet, { kind, layer })
}

function acceptPrivacyBinary(socket, data) {
  const room = socket.room
  const packet = Buffer.isBuffer(data) ? data : Buffer.from(data)
  if (!allowRate(socket, packet.length)) throw new Error('The sender exceeded the high-privacy relay rate limit')
  room.lastActiveAt = Date.now()
  if (socket.privacyRole === 'split-bridge') {
    const decoded = decodeHighPrivacyBatch(packet, { slots: room.privacy.batchSlots, recordBytes: room.privacy.recordBytes, intervalMs: room.privacy.intervalMs })
    if (decoded.pass !== 1) throw new Error('The split-trust ingress batch has an invalid pass')
    const output = reshuffleHighPrivacyBatch(packet, { slots: room.privacy.batchSlots, recordBytes: room.privacy.recordBytes, intervalMs: room.privacy.intervalMs })
    broadcastPrivacyBatch(room, output, 'split-egress')
    output.fill(0)
    return
  }
  if (!['single', 'split-ingress'].includes(socket.privacyRole)) throw new Error('This high-privacy relay role cannot publish sender records')
  parseHighPrivacyRecord(packet, room.privacy.recordBytes)
  room.privacyBatcher.enqueue(socket, packet)
}

const server = http.createServer((request, response) => {
  if (request.url === '/health') {
    const privacyRooms = [...rooms.values()].filter(room => room.privacy.mode === 'fixed-batch')
    response.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
    response.end(JSON.stringify({
      ok: true,
      protocol,
      rooms: rooms.size,
      privacyRooms: privacyRooms.length,
      splitPeerConfigured: Boolean(splitPeerUrl),
      legacyBatches: [...rooms.values()].reduce((sum, room) => sum + Number(room.legacyBatcher?.stats().batches || 0), 0),
      privacyBatches: privacyRooms.reduce((sum, room) => sum + Number(room.privacyBatcher?.stats().batches || 0), 0),
    }))
    return
  }
  response.writeHead(404, { 'content-type': 'text/plain', 'cache-control': 'no-store' })
  response.end('Not found')
})

const wss = new WebSocketServer({ server, maxPayload: maximumPayloadBytes, perMessageDeflate: false, clientTracking: true })

wss.on('connection', socket => {
  socket.isAlive = true
  socket.room = null
  socket.clientId = ''
  socket.maximumLayer = 2
  socket.rateWindowAt = Date.now()
  socket.rateBytes = 0
  socket.rateLimitBytesPerSecond = maximumLegacyBytesPerSecond
  socket.outgoingSequence = 0
  socket.incomingSequence = -1
  socket.controlReplay = new Set()
  socket.privacyRole = ''
  socket.activationEpoch = 0
  socket.welcomed = false
  socket.on('pong', () => { socket.isAlive = true })
  socket.on('message', (data, isBinary) => {
    try {
      if (!socket.room) {
        if (isBinary) throw new Error('Authenticate before sending encrypted packets')
        const decoded = decodeControl(data)
        if (decoded.name !== 'media_relay_hello' || decoded.header.sequence <= socket.incomingSequence || socket.controlReplay.has(decoded.header.replayId)) throw new Error('The media-relay hello is invalid or replayed')
        const value = decoded.body
        if (!roomPattern.test(value.roomId) || !clientPattern.test(value.clientId)) throw new Error('The media-relay hello is invalid')
        socket.incomingSequence = decoded.header.sequence
        socket.controlReplay.add(decoded.header.replayId)
        const privacy = privacyConfiguration(value)
        const room = roomFor(value, privacy)
        if (room.clients.size >= maximumRoomClients) throw new Error('The media-relay room is full')
        socket.room = room
        socket.clientId = value.clientId
        socket.maximumLayer = value.maximumLayer
        try {
          if (privacy.mode === 'fixed-batch') acceptPrivacyHello(socket, room, value, privacy)
          room.clients.add(socket)
        } catch (error) {
          room.privacyBatcher?.unregister(socket)
          socket.room = null
          socket.clientId = ''
          socket.privacyRole = ''
          throw error
        }
        socket.welcomed = true
        sendControl(socket, 'media_relay_welcome', {
          maximumLayer: socket.maximumLayer,
          privacyMode: privacy.mode,
          relayMode: privacy.mode === 'fixed-batch' ? privacy.relayMode : 'off',
          relayRole: privacy.mode === 'fixed-batch' ? privacy.role : 'single',
          serverEpoch: privacy.mode === 'fixed-batch' ? Math.floor(Date.now() / privacy.intervalMs) >>> 0 : 0,
          recordBytes: privacy.mode === 'fixed-batch' ? privacy.recordBytes : 0,
          intervalMs: privacy.mode === 'fixed-batch' ? privacy.intervalMs : 0,
          batchSlots: privacy.mode === 'fixed-batch' ? privacy.batchSlots : 0,
        })
        return
      }
      if (!isBinary) {
        const decoded = decodeControl(data)
        if (decoded.name !== 'media_relay_subscription' || decoded.header.sequence <= socket.incomingSequence || socket.controlReplay.has(decoded.header.replayId)) throw new Error('The media-relay subscription is invalid or replayed')
        socket.incomingSequence = decoded.header.sequence
        socket.controlReplay.add(decoded.header.replayId)
        while (socket.controlReplay.size > 256) socket.controlReplay.delete(socket.controlReplay.values().next().value)
        socket.maximumLayer = decoded.body.maximumLayer
        return
      }
      if (socket.room.privacy.mode === 'fixed-batch') acceptPrivacyBinary(socket, data)
      else broadcastLegacy(socket, data)
    } catch (error) {
      sendControl(socket, 'media_relay_error', { message: String(error?.message || error).slice(0, 240) })
      if (!socket.room) socket.close(1008, 'invalid authentication')
    }
  })
  socket.on('close', () => {
    const room = socket.room
    if (!room) return
    room.privacyBatcher?.unregister(socket)
    room.clients.delete(socket)
    room.lastActiveAt = Date.now()
  })
})

const heartbeat = setInterval(() => {
  const now = Date.now()
  for (const socket of wss.clients) {
    if (!socket.isAlive) {
      socket.terminate()
      continue
    }
    socket.isAlive = false
    socket.ping()
  }
  for (const [id, room] of rooms) {
    if (!room.clients.size && now - room.lastActiveAt > 60000) {
      room.tokenDigest.fill(0)
      room.accessToken.fill(0)
      room.coverKey.fill(0)
      clearTimeout(room.bridgeRetryTimer)
      try { room.splitBridge?.socket?.close(1001, 'room expired') } catch {}
      void room.legacyBatcher?.close()
      void room.privacyBatcher?.close()
      rooms.delete(id)
    }
  }
}, 30000)

server.listen(port, host, () => process.stdout.write(`${protocol} listening on ws://${host}:${port}\n`))

async function shutdown() {
  clearInterval(heartbeat)
  for (const socket of wss.clients) socket.close(1001, 'relay shutdown')
  await Promise.allSettled([...rooms.values()].flatMap(room => [room.legacyBatcher?.close(), room.privacyBatcher?.close()].filter(Boolean)))
  for (const room of rooms.values()) {
    room.tokenDigest.fill(0)
    room.accessToken.fill(0)
    room.coverKey.fill(0)
    clearTimeout(room.bridgeRetryTimer)
    try { room.splitBridge?.socket?.close(1001, 'relay shutdown') } catch {}
  }
  await new Promise(resolve => server.close(resolve))
}

process.once('SIGINT', () => void shutdown().then(() => process.exit(0)))
process.once('SIGTERM', () => void shutdown().then(() => process.exit(0)))
