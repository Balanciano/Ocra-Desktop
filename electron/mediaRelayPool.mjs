import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { createPolicyWebSocket } from './torNetwork.mjs'
import { decodeAnyProtocolMessage, encodeProtocolMessage } from './protocolSerialization.mjs'
import { decodeHighPrivacyBatch, highPrivacyRelayConstants, participantCapability, parseHighPrivacyRecord } from '../relay/highPrivacyRelayProtocol.mjs'

const protocol = 'GPQ-MediaRelay/2'
const roomPattern = /^[0-9a-f]{64}$/
const clientPattern = /^[0-9a-f]{32}$/
const tokenPattern = /^[A-Za-z0-9_-]{43}$/
const maximumPacketBytes = 1024 * 1024
const maximumPayloadBytes = highPrivacyRelayConstants.maximumBatchBytes
const reconnectMinimumMs = 500
const reconnectMaximumMs = 15000
const senderSoftBackpressureBytes = 1024 * 1024
const senderHardBackpressureBytes = 4 * 1024 * 1024
const controlPrefix = 'GPQCBOR1:'
const controlNames = ['media_relay_welcome', 'media_relay_drop', 'media_relay_error']

function controlBody(fields, sequence) {
  const createdAt = Date.now()
  return { version: 1, ...fields, sequence, createdAt, expiresAt: createdAt + 30000, replayId: randomBytes(16).toString('hex') }
}

export function encodeMediaRelayControl(name, fields, sequence = 0) {
  return `${controlPrefix}${encodeProtocolMessage(name, controlBody(fields, sequence)).toString('base64url')}`
}

export function decodeMediaRelayControl(text, allowedNames = controlNames, options = {}) {
  const value = String(text || '')
  if (!value.startsWith(controlPrefix)) throw new Error('Legacy or malformed media-relay control framing was rejected')
  const packet = Buffer.from(value.slice(controlPrefix.length), 'base64url')
  if (!packet.length || packet.toString('base64url') !== value.slice(controlPrefix.length)) throw new Error('The media-relay control packet is not canonical base64url')
  return decodeAnyProtocolMessage(packet, allowedNames, options)
}

function cleanRelay(value) {
  return String(value || '').trim().slice(0, 2048)
}

function uniqueRelays(values) {
  return [...new Set((Array.isArray(values) ? values : []).map(cleanRelay).filter(Boolean))].slice(0, 4)
}

function validToken(value) {
  const text = String(value || '')
  if (!tokenPattern.test(text)) return false
  const bytes = Buffer.from(text, 'base64url')
  const valid = bytes.length === 32 && bytes.toString('base64url') === text
  bytes.fill(0)
  return valid
}

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value)
  if (!Number.isSafeInteger(number)) return fallback
  return Math.min(maximum, Math.max(minimum, number))
}

function normalizePrivacy(value = {}) {
  if (value?.mode !== 'fixed-batch') return Object.freeze({ mode: 'off' })
  const relayMode = value.relayMode === 'split-trust' ? 'split-trust' : 'one-relay'
  const recordBytes = [65536, 262144, 1048576].includes(Number(value.recordBytes)) ? Number(value.recordBytes) : 262144
  const intervalMs = [50, 100, 250, 500].includes(Number(value.intervalMs)) ? Number(value.intervalMs) : 100
  const lifecycleEpochMs = [1000, 2000, 4000].includes(Number(value.lifecycleEpochMs)) ? Number(value.lifecycleEpochMs) : 2000
  const batchSlots = boundedInteger(value.batchSlots, 2, 16, 4)
  const identifierRotationEpochs = boundedInteger(value.identifierRotationEpochs, 1, 16, 4)
  const activationEpoch = boundedInteger(value.activationEpoch, 0, 0xffffffff, Math.ceil(Date.now() / intervalMs))
  return Object.freeze({ mode: 'fixed-batch', relayMode, recordBytes, intervalMs, lifecycleEpochMs, batchSlots, identifierRotationEpochs, activationEpoch })
}

function packetBuffer(value, allowBatch = false) {
  const packet = Buffer.isBuffer(value)
    ? Buffer.from(value)
    : value instanceof Uint8Array
      ? Buffer.from(value.buffer, value.byteOffset, value.byteLength)
      : value instanceof ArrayBuffer
        ? Buffer.from(value)
        : Buffer.alloc(0)
  const magic = packet.toString('ascii', 0, 4)
  if (magic === 'GMR1') {
    if (packet.length < 52 || packet.length > maximumPacketBytes || packet[4] !== 1 || packet[5] > 3 || packet[6] > 2) throw new Error('The encrypted media-relay packet has an unsupported format')
    return packet
  }
  if (magic === 'GHP2') {
    parseHighPrivacyRecord(packet)
    return packet
  }
  if (allowBatch && magic === 'GHB2') {
    decodeHighPrivacyBatch(packet)
    return packet
  }
  throw new Error('The encrypted media-relay packet has an unsupported format')
}

function socketOpen(socket) {
  return socket && socket.readyState === 1
}

function emitSocket(socket, event, handler) {
  if (typeof socket.on === 'function') socket.on(event, handler)
  else socket.addEventListener(event, handler)
}

function closeSocket(socket) {
  try { socket?.close(1000, 'client shutdown') } catch {}
  try { socket?.terminate?.() } catch {}
}

export class MediaRelayPool {
  constructor(options = {}) {
    this.options = options
    this.configuration = null
    this.connections = new Map()
    this.primary = ''
    this.receiver = ''
    this.closed = true
    this.generation = 0
    this.failoverTimer = null
    this.statsValue = this.emptyStats()
  }

  emptyStats() {
    return {
      protocol,
      state: 'idle',
      primary: '',
      receiver: '',
      configured: [],
      connected: [],
      bytesSent: 0,
      bytesReceived: 0,
      packetsSent: 0,
      packetsReceived: 0,
      droppedPackets: 0,
      failovers: 0,
      lastError: '',
      connectedAt: 0,
      privacyMode: 'off',
      relayMode: 'off',
      recordBytes: 0,
      intervalMs: 0,
      batchSlots: 0,
      failoverAt: 0,
    }
  }

  status() {
    return {
      ...this.statsValue,
      primary: this.primary,
      receiver: this.receiver,
      configured: [...(this.configuration?.relays || [])],
      connected: [...this.connections.entries()].filter(([, entry]) => entry.ready).map(([url]) => url),
    }
  }

  emitStatus() {
    this.options.onStatus?.(this.status())
  }

  roleForIndex(index) {
    const privacy = this.configuration?.privacy
    if (privacy?.mode !== 'fixed-batch' || privacy.relayMode === 'one-relay') return 'single'
    return index % 2 === 0 ? 'split-ingress' : 'split-egress'
  }

  async connect(value = {}) {
    await this.disconnect()
    const roomId = String(value.roomId || '').toLowerCase()
    const accessToken = String(value.accessToken || '')
    const clientId = String(value.clientId || '').toLowerCase()
    const relays = uniqueRelays(value.relays)
    const maximumLayer = Math.max(0, Math.min(2, Math.floor(Number(value.maximumLayer ?? 2))))
    const privacy = normalizePrivacy(value.privacy)
    if (!roomPattern.test(roomId)) throw new Error('The media-relay room identifier is invalid')
    if (!validToken(accessToken) || !mediaRelayRoomProof({ accessToken, expectedDigest: roomId })) throw new Error('The media-relay access capability is invalid')
    if (!clientPattern.test(clientId)) throw new Error('The media-relay client identifier is invalid')
    if (!relays.length) throw new Error('The group has no quorum-approved media relays')
    if (privacy.mode === 'fixed-batch' && privacy.relayMode === 'split-trust' && relays.length < 2) throw new Error('Split-trust high-privacy calls require at least two quorum-approved relays')
    const policy = await this.options.policyProvider?.()
    this.configuration = { roomId, accessToken, clientId, relays, maximumLayer, policy, privacy }
    this.closed = false
    this.generation += 1
    this.statsValue = {
      ...this.emptyStats(),
      state: 'connecting',
      configured: [...relays],
      privacyMode: privacy.mode,
      relayMode: privacy.mode === 'fixed-batch' ? privacy.relayMode : 'off',
      recordBytes: privacy.mode === 'fixed-batch' ? privacy.recordBytes : 0,
      intervalMs: privacy.mode === 'fixed-batch' ? privacy.intervalMs : 0,
      batchSlots: privacy.mode === 'fixed-batch' ? privacy.batchSlots : 0,
    }
    const generation = this.generation
    await Promise.allSettled(relays.map((url, index) => this.openRelay(url, index, generation)))
    if (!this.primary) {
      await new Promise(resolve => setTimeout(resolve, 1200))
      this.selectRoute(true)
    }
    if (!this.primary) throw new Error('None of the quorum-approved media relays accepted the encrypted room')
    this.statsValue.state = 'connected'
    this.statsValue.connectedAt = Date.now()
    this.emitStatus()
    return this.status()
  }

  async openRelay(url, index, generation) {
    if (this.closed || generation !== this.generation || !this.configuration) return
    let socket
    try {
      socket = this.options.socketFactory
        ? this.options.socketFactory(url, this.configuration.policy, { maxPayload: maximumPayloadBytes, handshakeTimeout: 10000 })
        : createPolicyWebSocket(url, this.configuration.policy, { maxPayload: maximumPayloadBytes, handshakeTimeout: 10000 })
    } catch (error) {
      this.recordError(error)
      return
    }
    const entry = { url, index, role: this.roleForIndex(index), socket, ready: false, welcomed: false, retryMs: reconnectMinimumMs, retryTimer: null, outgoingSequence: 0, incomingSequence: -1, seenControl: new Set() }
    this.connections.set(url, entry)
    emitSocket(socket, 'open', () => {
      if (this.closed || generation !== this.generation) return closeSocket(socket)
      entry.outgoingSequence += 1
      const privacy = this.configuration.privacy
      const fields = {
        roomId: this.configuration.roomId,
        accessToken: this.configuration.accessToken,
        clientId: this.configuration.clientId,
        maximumLayer: this.configuration.maximumLayer,
      }
      if (privacy.mode === 'fixed-batch') {
        fields.privacyMode = 'fixed-batch'
        fields.relayMode = privacy.relayMode
        fields.relayRole = entry.role
        fields.recordBytes = privacy.recordBytes
        fields.intervalMs = privacy.intervalMs
        fields.batchSlots = privacy.batchSlots
        fields.lifecycleEpochMs = privacy.lifecycleEpochMs
        fields.identifierRotationEpochs = privacy.identifierRotationEpochs
        fields.activationEpoch = privacy.activationEpoch
        fields.participantCapability = participantCapability(this.configuration.accessToken, this.configuration.roomId, this.configuration.clientId, privacy.activationEpoch, privacy.relayMode, entry.role)
      }
      socket.send(encodeMediaRelayControl('media_relay_hello', fields, entry.outgoingSequence))
    })
    emitSocket(socket, 'message', (raw, isBinary) => {
      const data = raw?.data ?? raw
      if (typeof data === 'string') return this.handleControl(entry, data)
      if (Buffer.isBuffer(data) && isBinary === false) return this.handleControl(entry, data.toString('utf8'))
      if (Buffer.isBuffer(data) || data instanceof Uint8Array || data instanceof ArrayBuffer) return this.handleBinary(entry, data)
      if (Array.isArray(data)) return this.handleBinary(entry, Buffer.concat(data))
    })
    emitSocket(socket, 'error', error => this.recordError(error))
    emitSocket(socket, 'close', () => {
      entry.ready = false
      entry.welcomed = false
      if (this.primary === url || this.receiver === url) this.schedulePaddedFailover()
      this.emitStatus()
      if (!this.closed && generation === this.generation) this.scheduleReconnect(entry, generation)
    })
  }

  handleBinary(entry, value) {
    const packet = packetBuffer(value, true)
    const privacy = this.configuration?.privacy
    if (privacy?.mode === 'fixed-batch') {
      if (packet.toString('ascii', 0, 4) !== 'GHB2') return
      if (privacy.relayMode === 'one-relay' && entry.url !== this.receiver) return
      if (privacy.relayMode === 'split-trust' && (entry.url !== this.receiver || entry.role !== 'split-egress')) return
      const decoded = decodeHighPrivacyBatch(packet, { slots: privacy.batchSlots, recordBytes: privacy.recordBytes, intervalMs: privacy.intervalMs })
      if (privacy.relayMode === 'split-trust' && decoded.pass !== 2) return
    }
    this.statsValue.bytesReceived += packet.length
    this.statsValue.packetsReceived += 1
    this.options.onPacket?.(new Uint8Array(packet))
  }

  handleControl(entry, text) {
    let decoded
    try { decoded = decodeMediaRelayControl(text, controlNames) } catch { return }
    if (decoded.header.sequence <= entry.incomingSequence || entry.seenControl.has(decoded.header.replayId)) return
    entry.incomingSequence = decoded.header.sequence
    entry.seenControl.add(decoded.header.replayId)
    while (entry.seenControl.size > 256) entry.seenControl.delete(entry.seenControl.values().next().value)
    const value = decoded.body
    if (decoded.name === 'media_relay_welcome') {
      const privacy = this.configuration?.privacy
      if (privacy?.mode === 'fixed-batch') {
        if (value.privacyMode !== 'fixed-batch' || value.relayMode !== privacy.relayMode || value.relayRole !== entry.role || Number(value.recordBytes) !== privacy.recordBytes || Number(value.intervalMs) !== privacy.intervalMs || Number(value.batchSlots) !== privacy.batchSlots) {
          this.recordError(new Error('A media relay returned a mismatched high-privacy profile'))
          closeSocket(entry.socket)
          return
        }
      }
      entry.ready = true
      entry.welcomed = true
      entry.retryMs = reconnectMinimumMs
      this.selectRoute(true)
      this.statsValue.state = 'connected'
      this.emitStatus()
      return
    }
    if (decoded.name === 'media_relay_drop') {
      this.statsValue.droppedPackets += value.count
      if (this.configuration?.privacy?.mode === 'fixed-batch') this.schedulePaddedFailover()
    }
    if (decoded.name === 'media_relay_error') this.recordError(new Error(value.message || 'Media relay rejected the request'))
  }

  scheduleReconnect(entry, generation) {
    clearTimeout(entry.retryTimer)
    const delay = entry.retryMs
    entry.retryMs = Math.min(reconnectMaximumMs, Math.max(reconnectMinimumMs, Math.round(entry.retryMs * 1.8)))
    entry.retryTimer = setTimeout(() => {
      if (this.closed || generation !== this.generation || this.connections.get(entry.url) !== entry) return
      this.connections.delete(entry.url)
      void this.openRelay(entry.url, entry.index, generation)
    }, delay)
  }

  readyEntries() {
    return [...this.connections.values()].filter(entry => entry.ready && socketOpen(entry.socket)).sort((left, right) => left.index - right.index)
  }

  candidateRoute() {
    const ready = this.readyEntries()
    const privacy = this.configuration?.privacy
    if (privacy?.mode !== 'fixed-batch' || privacy.relayMode === 'one-relay') {
      const entry = ready[0]
      return entry ? { primary: entry.url, receiver: entry.url } : null
    }
    const byIndex = new Map(ready.map(entry => [entry.index, entry]))
    for (let index = 0; index < this.configuration.relays.length - 1; index += 2) {
      const ingress = byIndex.get(index)
      const egress = byIndex.get(index + 1)
      if (ingress?.role === 'split-ingress' && egress?.role === 'split-egress') return { primary: ingress.url, receiver: egress.url }
    }
    return null
  }

  selectRoute(initial = false) {
    if (this.closed) return
    if (initial && this.primary) {
      const primary = this.connections.get(this.primary)
      const receiver = this.connections.get(this.receiver)
      if (primary?.ready && receiver?.ready && socketOpen(primary.socket) && socketOpen(receiver.socket)) return
    }
    const candidate = this.candidateRoute()
    if (!candidate) {
      if (initial) {
        this.primary = ''
        this.receiver = ''
      }
      return
    }
    const changed = Boolean(this.primary && (this.primary !== candidate.primary || this.receiver !== candidate.receiver))
    this.primary = candidate.primary
    this.receiver = candidate.receiver
    this.statsValue.failoverAt = 0
    if (changed && !initial) this.statsValue.failovers += 1
  }

  schedulePaddedFailover() {
    if (this.closed || this.failoverTimer !== null) return
    const lifecycleEpochMs = this.configuration?.privacy?.mode === 'fixed-batch' ? this.configuration.privacy.lifecycleEpochMs : 0
    const delay = lifecycleEpochMs ? (Math.floor(Date.now() / lifecycleEpochMs) + 1) * lifecycleEpochMs - Date.now() : 0
    this.statsValue.failoverAt = Date.now() + delay
    this.failoverTimer = setTimeout(() => {
      this.failoverTimer = null
      const priorPrimary = this.primary
      const priorReceiver = this.receiver
      this.primary = ''
      this.receiver = ''
      this.selectRoute(false)
      if (this.primary && (this.primary !== priorPrimary || this.receiver !== priorReceiver)) this.statsValue.failovers += 1
      this.statsValue.state = this.primary ? 'connected' : 'connecting'
      this.emitStatus()
    }, Math.max(0, delay))
  }

  recordError(error) {
    this.statsValue.lastError = String(error?.message || error || 'Media relay error').slice(0, 500)
    this.options.onStatus?.(this.status())
  }

  send(value) {
    const packet = packetBuffer(value)
    const privacy = this.configuration?.privacy
    if (privacy?.mode !== 'fixed-batch') this.selectRoute(true)
    const entry = this.connections.get(this.primary)
    if (!entry?.ready || !socketOpen(entry.socket)) throw new Error('No quorum-approved media relay is currently writable')
    const buffered = Math.max(0, Number(entry.socket.bufferedAmount || 0))
    const highPrivacy = packet.toString('ascii', 0, 4) === 'GHP2'
    const audio = !highPrivacy && packet[5] === 1
    if (buffered >= senderHardBackpressureBytes || (!audio && !highPrivacy && buffered >= senderSoftBackpressureBytes)) {
      this.statsValue.droppedPackets += 1
      this.emitStatus()
      return { ok: false, dropped: true, relay: this.primary, size: packet.length }
    }
    if (highPrivacy && buffered >= senderSoftBackpressureBytes) this.statsValue.droppedPackets += 1
    entry.socket.send(packet, { binary: true })
    this.statsValue.bytesSent += packet.length
    this.statsValue.packetsSent += 1
    return { ok: true, relay: this.primary, size: packet.length }
  }

  setMaximumLayer(value) {
    if (!this.configuration) return this.status()
    const maximumLayer = Math.max(0, Math.min(2, Math.floor(Number(value ?? 2))))
    this.configuration.maximumLayer = maximumLayer
    for (const entry of this.connections.values()) {
      if (!entry.ready || !socketOpen(entry.socket)) continue
      entry.outgoingSequence += 1
      entry.socket.send(encodeMediaRelayControl('media_relay_subscription', { maximumLayer }, entry.outgoingSequence))
    }
    return this.status()
  }

  async disconnect() {
    this.closed = true
    this.generation += 1
    clearTimeout(this.failoverTimer)
    this.failoverTimer = null
    for (const entry of this.connections.values()) {
      clearTimeout(entry.retryTimer)
      closeSocket(entry.socket)
    }
    this.connections.clear()
    this.configuration = null
    this.primary = ''
    this.receiver = ''
    this.statsValue = this.emptyStats()
    this.emitStatus()
    return this.status()
  }
}

export function mediaRelayRoomProof(value = {}) {
  const token = Buffer.from(String(value.accessToken || ''), 'base64url')
  const expected = Buffer.from(String(value.expectedDigest || ''), 'hex')
  if (token.length !== 32 || expected.length !== 32) {
    token.fill(0)
    expected.fill(0)
    return false
  }
  const digest = createHash('sha256').update(token).digest()
  const valid = timingSafeEqual(digest, expected)
  token.fill(0)
  digest.fill(0)
  expected.fill(0)
  return valid
}

export const mediaRelayConstants = { protocol, maximumPacketBytes, maximumPayloadBytes, senderSoftBackpressureBytes, senderHardBackpressureBytes }
