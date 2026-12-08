import { createHmac, timingSafeEqual } from 'node:crypto'
import net from 'node:net'
import { inflateSync } from 'node:zlib'

const headerMagic = Buffer.from('GPQMUX2\n', 'ascii')
const sessionBytes = 20
const nonceBytes = 16
const authBytes = 32
const headerBytes = headerMagic.length + sessionBytes + nonceBytes + authBytes
const inviteContext = Buffer.from('GPQ-ONION-INVITE/2|', 'utf8')
const routeContext = Buffer.from('GooglePQShare/onion-mux/v2\0', 'utf8')

function strictBase64Url(value) {
  const text = String(value || '')
  if (!/^[A-Za-z0-9_-]+$/.test(text)) throw new Error('The multiplexed onion invitation is not valid Base64URL data')
  const decoded = Buffer.from(text, 'base64url')
  if (!decoded.length || decoded.toString('base64url') !== text) throw new Error('The multiplexed onion invitation is not canonical Base64URL data')
  return decoded
}

export function decodeMultiplexOnionInvite(value) {
  const text = String(value || '').trim()
  if (!text.startsWith('GPQO2:') || text.length > 65536) throw new Error('A GPQO2 multiplexed onion invitation is required')
  const compressed = strictBase64Url(text.slice(6))
  if (compressed.length < 5) throw new Error('The multiplexed onion invitation is truncated')
  const declared = compressed.readUInt32BE(0)
  if (declared < 1 || declared > 32 * 1024) throw new Error('The multiplexed onion invitation declares an invalid size')
  const clear = inflateSync(compressed.subarray(4), { maxOutputLength: 32 * 1024 })
  try {
    if (clear.length !== declared) throw new Error('The multiplexed onion invitation size does not match')
    const object = JSON.parse(clear.toString('utf8'))
    const supplied = Buffer.from(String(object.auth || ''), 'hex')
    delete object.auth
    const canonical = Buffer.from(JSON.stringify(object), 'utf8')
    const session = String(object.session || '')
    const secret = String(object.secret || '')
    if (object.version !== 2 || object.transport !== 'onion-multiplex' || !/^[a-z2-7]{56}\.onion$/.test(String(object.onion || '')) || !Number.isSafeInteger(object.port) || object.port < 1 || object.port > 65535 || !/^[A-Z2-9]{20}$/.test(session) || !/^[A-Z2-9]{52}$/.test(secret) || supplied.length !== 32) throw new Error('The multiplexed onion invitation contains invalid routing data')
    const expected = createHmac('sha256', Buffer.from(secret, 'utf8')).update(inviteContext).update(canonical).digest()
    const valid = timingSafeEqual(supplied, expected)
    expected.fill(0)
    supplied.fill(0)
    canonical.fill(0)
    if (!valid) throw new Error('The multiplexed onion invitation failed authentication')
    return { onionAddress: object.onion, onionPort: object.port, sessionId: session, sessionSecret: secret }
  } finally {
    clear.fill(0)
    compressed.fill(0)
  }
}

export class OnionSessionGateway {
  constructor(options = {}) {
    this.maximumRoutes = Math.max(1, Math.min(64, Number(options.maximumRoutes || 24)))
    this.maximumConnections = Math.max(1, Math.min(128, Number(options.maximumConnections || 48)))
    this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : () => {}
    this.routes = new Map()
    this.connections = new Set()
    this.server = null
    this.port = 0
    this.sweepTimer = null
  }

  async listen(portValue) {
    const port = Number(portValue)
    if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error('The onion gateway port is invalid')
    if (this.server) {
      if (this.port !== port) throw new Error(`The onion session gateway is already listening on 127.1.0.1:${this.port}`)
      return { host: '127.1.0.1', port: this.port }
    }
    const server = net.createServer({ allowHalfOpen: false, pauseOnConnect: true }, socket => this.accept(socket))
    server.maxConnections = this.maximumConnections
    await new Promise((resolve, reject) => {
      const failed = error => { server.off('listening', ready); reject(error) }
      const ready = () => { server.off('error', failed); resolve() }
      server.once('error', failed)
      server.once('listening', ready)
      server.listen({ host: '127.1.0.1', port, exclusive: true })
    })
    server.on('error', error => this.onEvent('gatewayError', { message: String(error.message || error).slice(0, 240) }))
    this.server = server
    this.port = port
    this.sweepTimer = setInterval(() => this.sweep(), 5000)
    this.sweepTimer.unref?.()
    this.onEvent('gatewayListening', { host: '127.1.0.1', port })
    return { host: '127.1.0.1', port }
  }

  register(inviteCode, targetPortValue, expiresAtValue) {
    if (!this.server) throw new Error('The onion session gateway is not listening')
    const targetPort = Number(targetPortValue)
    if (!Number.isSafeInteger(targetPort) || targetPort < 1 || targetPort > 65535) throw new Error('The native onion session target port is invalid')
    const invite = decodeMultiplexOnionInvite(inviteCode)
    const expiresAt = Math.min(Date.now() + 24 * 60 * 60 * 1000, Math.max(Date.now() + 60000, Number(expiresAtValue || Date.now() + 60 * 60 * 1000)))
    const existing = this.routes.get(invite.sessionId)
    if (!existing && this.routes.size >= this.maximumRoutes) throw new Error('The simultaneous onion session limit has been reached')
    if (existing?.active) throw new Error('The multiplexed onion session is already active')
    existing?.secret.fill(0)
    this.routes.set(invite.sessionId, { targetPort, secret: Buffer.from(invite.sessionSecret, 'utf8'), expiresAt, active: false })
    return { sessionId: invite.sessionId, targetPort, expiresAt }
  }

  unregister(sessionIdValue) {
    const sessionId = String(sessionIdValue || '')
    const route = this.routes.get(sessionId)
    if (!route || route.active) return false
    route.secret.fill(0)
    this.routes.delete(sessionId)
    return true
  }

  sweep() {
    const now = Date.now()
    for (const [sessionId, route] of this.routes) {
      if (!route.active && route.expiresAt <= now) {
        route.secret.fill(0)
        this.routes.delete(sessionId)
      }
    }
  }

  accept(socket) {
    if (this.connections.size >= this.maximumConnections) {
      socket.destroy()
      return
    }
    this.connections.add(socket)
    socket.setNoDelay(true)
    socket.setTimeout(10000)
    let buffer = Buffer.alloc(0)
    let routed = false
    const cleanup = () => {
      this.connections.delete(socket)
      buffer.fill(0)
      buffer = Buffer.alloc(0)
    }
    socket.once('close', cleanup)
    socket.once('error', () => {})
    socket.on('timeout', () => socket.destroy())
    socket.on('data', chunk => {
      if (routed) return
      const combined = Buffer.concat([buffer, chunk])
      buffer.fill(0)
      buffer = combined
      if (buffer.length < headerBytes) return
      if (!buffer.subarray(0, headerMagic.length).equals(headerMagic)) {
        socket.destroy()
        return
      }
      const sessionOffset = headerMagic.length
      const nonceOffset = sessionOffset + sessionBytes
      const authOffset = nonceOffset + nonceBytes
      const sessionId = buffer.subarray(sessionOffset, nonceOffset).toString('ascii')
      const route = this.routes.get(sessionId)
      if (!route || route.active || route.expiresAt <= Date.now()) {
        socket.destroy()
        return
      }
      const nonce = buffer.subarray(nonceOffset, authOffset)
      const supplied = buffer.subarray(authOffset, authOffset + authBytes)
      const expected = createHmac('sha256', route.secret).update(routeContext).update(Buffer.from(sessionId, 'ascii')).update(nonce).digest()
      const valid = timingSafeEqual(supplied, expected)
      expected.fill(0)
      if (!valid) {
        socket.destroy()
        return
      }
      routed = true
      route.active = true
      const remainder = Buffer.from(buffer.subarray(headerBytes))
      buffer.fill(0)
      buffer = Buffer.alloc(0)
      const upstream = net.createConnection({ host: '127.1.0.1', port: route.targetPort })
      this.connections.add(upstream)
      upstream.setNoDelay(true)
      upstream.setTimeout(10000)
      const finish = () => {
        this.connections.delete(upstream)
        const current = this.routes.get(sessionId)
        if (current === route) {
          current.secret.fill(0)
          this.routes.delete(sessionId)
        }
      }
      upstream.once('close', finish)
      upstream.once('error', () => socket.destroy())
      upstream.on('timeout', () => upstream.destroy())
      upstream.once('connect', () => {
        socket.setTimeout(0)
        upstream.setTimeout(0)
        if (remainder.length) upstream.write(remainder)
        remainder.fill(0)
        socket.pipe(upstream)
        upstream.pipe(socket)
        socket.resume()
        this.onEvent('gatewayRouted', { sessionId, targetPort: route.targetPort })
      })
    })
    socket.resume()
  }

  async close() {
    clearInterval(this.sweepTimer)
    this.sweepTimer = null
    for (const socket of this.connections) socket.destroy()
    this.connections.clear()
    for (const route of this.routes.values()) route.secret.fill(0)
    this.routes.clear()
    const server = this.server
    this.server = null
    this.port = 0
    if (server) await new Promise(resolve => server.close(() => resolve()))
  }

  status() {
    return { listening: Boolean(this.server), host: '127.1.0.1', port: this.port, routes: this.routes.size, connections: this.connections.size, maximumRoutes: this.maximumRoutes }
  }
}
