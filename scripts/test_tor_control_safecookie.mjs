import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { testTorControl } from '../electron/torControl.mjs'

function digest(label, cookie, clientNonce, serverNonce) {
  return createHmac('sha256', Buffer.from(label, 'ascii')).update(Buffer.concat([cookie, clientNonce, serverNonce])).digest('hex')
}

const directory = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'gpq-safe-cookie-'))
const cookiePath = path.join(directory, 'control_auth_cookie')
const cookie = randomBytes(32)
await fs.promises.writeFile(cookiePath, cookie)
let authenticated = false

const server = net.createServer(socket => {
  let buffer = ''
  socket.on('data', chunk => {
    buffer += chunk.toString('utf8')
    const lines = buffer.split(/\r?\n/)
    buffer = lines.pop() || ''
    for (const line of lines) {
      if (line === 'PROTOCOLINFO 1') {
        socket.write(`250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE COOKIEFILE="${cookiePath.replace(/\\/g, '\\\\')}"\r\n250-VERSION Tor="0.4.9.11"\r\n250 OK\r\n`)
        continue
      }
      const challenge = /^AUTHCHALLENGE SAFECOOKIE ([0-9a-f]{64})$/i.exec(line)
      if (challenge) {
        const clientNonce = Buffer.from(challenge[1], 'hex')
        const serverNonce = randomBytes(32)
        const serverHash = digest('Tor safe cookie authentication server-to-controller hash', cookie, clientNonce, serverNonce)
        socket.gpqExpectedClientHash = digest('Tor safe cookie authentication controller-to-server hash', cookie, clientNonce, serverNonce)
        socket.write(`250 AUTHCHALLENGE SERVERHASH=${serverHash} SERVERNONCE=${serverNonce.toString('hex')}\r\n`)
        continue
      }
      const authenticate = /^AUTHENTICATE ([0-9a-f]{64})$/i.exec(line)
      if (authenticate) {
        authenticated = authenticate[1].toLowerCase() === socket.gpqExpectedClientHash
        socket.write(authenticated ? '250 OK\r\n' : '515 Authentication failed\r\n')
        continue
      }
      if (line === 'GETINFO version process/pid config-file' && authenticated) {
        socket.write('250-version=0.4.9.11\r\n250-process/pid=1234\r\n250-config-file=C:/GooglePQShare/managed-tor/config/torrc\r\n250 OK\r\n')
        continue
      }
      socket.write('510 Unrecognized command\r\n')
    }
  })
})

await new Promise((resolve, reject) => {
  server.once('error', reject)
  server.listen({ host: '127.0.0.1', port: 0 }, resolve)
})

try {
  const address = server.address()
  assert.equal(typeof address, 'object')
  const result = await testTorControl({ host: '127.0.0.1', port: address.port, cookiePath, timeoutMs: 5000 })
  assert.equal(result.ok, true)
  assert.equal(result.version, '0.4.9.11')
  assert.equal(result.processId, 1234)
  assert.equal(authenticated, true)
  console.log('Tor SAFECOOKIE tests passed')
} finally {
  await new Promise(resolve => server.close(resolve))
  await fs.promises.rm(directory, { recursive: true, force: true })
}
