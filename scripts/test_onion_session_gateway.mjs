import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import net from 'node:net'
import { deflateSync } from 'node:zlib'
import {
  decodeMultiplexOnionInvite,
  OnionSessionGateway
} from '../electron/onionSessionGateway.mjs'

const inviteContext = Buffer.from('GPQ-ONION-INVITE/2|', 'utf8')
const routeContext = Buffer.from('GooglePQShare/onion-mux/v2\0', 'utf8')

function inviteCode() {
  const object = {
    version: 2,
    transport: 'onion-multiplex',
    onion: `${'a'.repeat(56)}.onion`,
    port: 443,
    session: 'A'.repeat(20),
    secret: 'B'.repeat(52)
  }
  const canonical = Buffer.from(JSON.stringify(object), 'utf8')
  object.auth = createHmac('sha256', Buffer.from(object.secret, 'utf8'))
    .update(inviteContext)
    .update(canonical)
    .digest('hex')
  canonical.fill(0)
  const clear = Buffer.from(JSON.stringify(object), 'utf8')
  const declared = Buffer.alloc(4)
  declared.writeUInt32BE(clear.length)
  const encoded = Buffer.concat([declared, deflateSync(clear)]).toString('base64url')
  clear.fill(0)
  declared.fill(0)
  return `GPQO2:${encoded}`
}

async function listen(server, port = 0) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen({ host: '127.1.0.1', port }, resolve)
  })
  return server.address().port
}

async function close(server) {
  await new Promise(resolve => server.close(resolve))
}

async function reservePort() {
  const server = net.createServer()
  const port = await listen(server)
  await close(server)
  return port
}

function routeHeader(sessionId, secret, valid = true) {
  const magic = Buffer.from('GPQMUX2\n', 'ascii')
  const session = Buffer.from(sessionId, 'ascii')
  const nonce = randomBytes(16)
  const auth = createHmac('sha256', Buffer.from(secret, 'utf8'))
    .update(routeContext)
    .update(session)
    .update(nonce)
    .digest()
  if (!valid) auth[0] ^= 1
  return Buffer.concat([magic, session, nonce, auth])
}

async function exchange(port, bytes, expectedLength = 0) {
  return await new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: '127.1.0.1', port })
    const chunks = []
    const timer = setTimeout(() => {
      socket.destroy()
      reject(new Error('The onion gateway test timed out'))
    }, 3000)
    socket.once('connect', () => socket.write(bytes))
    socket.on('data', chunk => {
      chunks.push(chunk)
      if (expectedLength && chunks.reduce((sum, value) => sum + value.length, 0) >= expectedLength) {
        socket.end()
      }
    })
    socket.once('error', error => {
      clearTimeout(timer)
      reject(error)
    })
    socket.once('close', () => {
      clearTimeout(timer)
      resolve(Buffer.concat(chunks))
    })
  })
}

const code = inviteCode()
const decoded = decodeMultiplexOnionInvite(code)
assert.equal(decoded.sessionId, 'A'.repeat(20))
assert.equal(decoded.sessionSecret, 'B'.repeat(52))
assert.throws(
  () => decodeMultiplexOnionInvite(`${code.slice(0, -1)}${code.endsWith('A') ? 'B' : 'A'}`),
  /authentication|invalid|size|data/
)

const backend = net.createServer(socket => socket.pipe(socket))
const backendPort = await listen(backend)
const gatewayPort = await reservePort()
const events = []
const gateway = new OnionSessionGateway({
  maximumRoutes: 2,
  maximumConnections: 4,
  onEvent: (kind, details) => events.push({ kind, details })
})

try {
  await gateway.listen(gatewayPort)
  gateway.register(code, backendPort, Date.now() + 60000)
  const bad = await exchange(
    gatewayPort,
    routeHeader(decoded.sessionId, decoded.sessionSecret, false)
  )
  assert.equal(bad.length, 0)
  assert.equal(gateway.status().routes, 1)
  const payload = Buffer.from('isolated onion session payload', 'utf8')
  const response = await exchange(
    gatewayPort,
    Buffer.concat([
      routeHeader(decoded.sessionId, decoded.sessionSecret),
      payload
    ]),
    payload.length
  )
  assert.deepEqual(response, payload)
  await new Promise(resolve => setTimeout(resolve, 25))
  assert.equal(gateway.status().routes, 0)
  assert.ok(events.some(event => event.kind === 'gatewayRouted'))
} finally {
  await gateway.close()
  await close(backend)
}

process.stdout.write('Ocra authenticated onion session gateway tests passed\n')
