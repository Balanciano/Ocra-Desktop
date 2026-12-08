import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'

function loopbackHost(value, fallback = '127.0.0.1') {
  const rawHost = String(value || fallback).trim().toLowerCase()
  const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost
  const ipv4Loopback = net.isIP(host) === 4 && host.split('.')[0] === '127'
  if (host !== 'localhost' && host !== '::1' && !ipv4Loopback) throw new Error('The Tor ControlPort must listen on loopback')
  return host
}

function boundedPort(value, fallback) {
  const port = Number(value || fallback)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Tor ports must be between 1 and 65535')
  return port
}

function controlQuoted(value) {
  const text = String(value || '')
  if (/[^\x20-\x7e]/.test(text)) throw new Error('The Tor control password contains unsupported characters')
  return `"${text.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

export function parseTorControlReply(lines) {
  const values = {}
  let status = 0
  let message = ''
  let dataKey = ''
  let dataLines = []
  for (const rawLine of lines) {
    const line = String(rawLine || '')
    if (dataKey) {
      if (line === '.') {
        values[dataKey] = dataLines.join('\n')
        dataKey = ''
        dataLines = []
      } else {
        dataLines.push(line.startsWith('..') ? line.slice(1) : line)
      }
      continue
    }
    const match = /^(\d{3})([-+ ])(.*)$/.exec(line)
    if (!match) continue
    status = Number(match[1])
    message = match[3]
    const separator = message.indexOf('=')
    if (separator > 0) {
      const key = message.slice(0, separator)
      const value = message.slice(separator + 1)
      if (match[2] === '+') {
        dataKey = key
        dataLines = value ? [value] : []
      } else {
        values[key] = value
      }
    }
  }
  if (dataKey) values[dataKey] = dataLines.join('\n')
  return { status, message, values, lines: [...lines] }
}

async function readCookie(cookiePath) {
  const target = String(cookiePath || '').trim()
  if (!target) return null
  const cookie = await fs.promises.readFile(target)
  if (cookie.length !== 32) throw new Error('The Tor control cookie must be exactly 32 bytes')
  return cookie
}

function protocolAuthentication(reply) {
  const line = reply.lines.find(value => /^250-AUTH\s/i.test(value)) || ''
  const methodsMatch = /\bMETHODS=([^\s]+)/i.exec(line)
  const methods = new Set(String(methodsMatch?.[1] || '').split(',').map(value => value.trim().toUpperCase()).filter(Boolean))
  const cookieMatch = /\bCOOKIEFILE="((?:\\.|[^"])*)"/i.exec(line)
  const cookiePath = cookieMatch ? cookieMatch[1].replace(/\\([\\"])/g, '$1') : ''
  return { methods, cookiePath }
}

function safeCookieDigest(label, cookie, clientNonce, serverNonce) {
  return createHmac('sha256', Buffer.from(label, 'ascii')).update(Buffer.concat([cookie, clientNonce, serverNonce])).digest()
}

async function authenticateSafeCookie(client, cookie) {
  const clientNonce = randomBytes(32)
  const challenge = await client.command(`AUTHCHALLENGE SAFECOOKIE ${clientNonce.toString('hex')}`)
  const serverHashMatch = /\bSERVERHASH=([0-9A-F]{64})\b/i.exec(challenge.message)
  const serverNonceMatch = /\bSERVERNONCE=([0-9A-F]{64})\b/i.exec(challenge.message)
  if (!serverHashMatch || !serverNonceMatch) throw new Error('Tor returned an invalid SAFECOOKIE challenge')
  const serverHash = Buffer.from(serverHashMatch[1], 'hex')
  const serverNonce = Buffer.from(serverNonceMatch[1], 'hex')
  const expectedServerHash = safeCookieDigest('Tor safe cookie authentication server-to-controller hash', cookie, clientNonce, serverNonce)
  if (!timingSafeEqual(serverHash, expectedServerHash)) throw new Error('Tor SAFECOOKIE server authentication failed')
  const clientHash = safeCookieDigest('Tor safe cookie authentication controller-to-server hash', cookie, clientNonce, serverNonce)
  await client.command(`AUTHENTICATE ${clientHash.toString('hex')}`)
}

class TorControlClient {
  constructor(host, port, timeoutMs = 8000) {
    this.host = loopbackHost(host)
    this.port = boundedPort(port, 9051)
    this.timeoutMs = Math.max(1000, Math.min(30000, Number(timeoutMs || 8000)))
    this.socket = null
    this.buffer = ''
    this.waiter = null
    this.closed = false
    this.onClose = null
  }

  async connect() {
    if (this.socket) return
    this.socket = await new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: this.host, port: this.port })
      const timer = setTimeout(() => { socket.destroy(); reject(new Error('Timed out while connecting to the Tor ControlPort')) }, this.timeoutMs)
      socket.once('connect', () => { clearTimeout(timer); resolve(socket) })
      socket.once('error', error => { clearTimeout(timer); reject(new Error(`Tor ControlPort connection failed: ${error.message}`)) })
    })
    this.socket.setNoDelay(true)
    this.socket.on('data', chunk => this.consume(chunk))
    this.socket.on('error', error => this.fail(error))
    this.socket.on('close', () => {
      const error = new Error('The Tor ControlPort connection closed')
      this.fail(error)
      if (!this.closed && this.onClose) this.onClose(error)
    })
  }

  consume(chunk) {
    this.buffer += chunk.toString('utf8')
    if (this.buffer.length > 1024 * 1024) return this.fail(new Error('The Tor ControlPort response exceeded 1 MiB'))
    if (!this.waiter) return
    const lines = this.buffer.split(/\r?\n/)
    this.buffer = lines.pop() || ''
    for (const line of lines) {
      if (!line) continue
      this.waiter.lines.push(line)
      if (/^\d{3} /.test(line)) {
        const waiter = this.waiter
        this.waiter = null
        clearTimeout(waiter.timer)
        const reply = parseTorControlReply(waiter.lines)
        if (reply.status >= 200 && reply.status < 300) waiter.resolve(reply)
        else waiter.reject(new Error(`Tor ControlPort rejected the command: ${reply.message || reply.status}`))
        break
      }
    }
  }

  fail(error) {
    if (this.waiter) {
      const waiter = this.waiter
      this.waiter = null
      clearTimeout(waiter.timer)
      waiter.reject(error)
    }
  }

  async command(value) {
    if (!this.socket) throw new Error('The Tor ControlPort is not connected')
    if (this.waiter) throw new Error('A Tor ControlPort command is already in progress')
    const command = String(value || '')
    if (!command || command.length > 8192 || /[\r\n]/.test(command)) throw new Error('Invalid Tor ControlPort command')
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiter = null
        reject(new Error('Timed out waiting for the Tor ControlPort'))
        this.close()
      }, this.timeoutMs)
      this.waiter = { resolve, reject, timer, lines: [] }
      this.socket.write(`${command}\r\n`, 'utf8', error => {
        if (error) this.fail(error)
      })
    })
  }

  close() {
    this.closed = true
    if (this.socket) {
      this.socket.destroy()
      this.socket = null
    }
  }
}

async function authenticate(client, options) {
  let protocol = null
  try { protocol = protocolAuthentication(await client.command('PROTOCOLINFO 1')) } catch {}
  const cookie = await readCookie(options.cookiePath || protocol?.cookiePath)
  if (cookie && protocol?.methods.has('SAFECOOKIE')) return await authenticateSafeCookie(client, cookie)
  if (cookie && (!protocol || protocol.methods.has('COOKIE'))) return await client.command(`AUTHENTICATE ${cookie.toString('hex')}`)
  if (options.password && (!protocol || protocol.methods.has('HASHEDPASSWORD'))) return await client.command(`AUTHENTICATE ${controlQuoted(options.password)}`)
  if (!protocol || protocol.methods.has('NULL')) return await client.command('AUTHENTICATE')
  throw new Error('Tor ControlPort did not offer a supported authentication method')
}

export async function withTorControl(options, action) {
  const client = new TorControlClient(options.host, options.port, options.timeoutMs)
  try {
    await client.connect()
    await authenticate(client, options)
    return await action(client)
  } finally {
    client.close()
  }
}

export async function testTorControl(options) {
  const startedAt = Date.now()
  return await withTorControl(options, async client => {
    const info = await client.command('GETINFO version process/pid config-file')
    let bootstrapPhase = ''
    let networkLiveness = ''
    try {
      const readiness = await client.command('GETINFO status/bootstrap-phase network-liveness')
      bootstrapPhase = String(readiness.values['status/bootstrap-phase'] || '')
      networkLiveness = String(readiness.values['network-liveness'] || '')
    } catch {}
    const progressMatch = /(?:^|\s)PROGRESS=(\d{1,3})(?:\s|$)/i.exec(bootstrapPhase)
    const bootstrapProgress = progressMatch ? Math.max(0, Math.min(100, Number(progressMatch[1]) || 0)) : null
    return {
      ok: true,
      latencyMs: Date.now() - startedAt,
      version: info.values.version || '',
      processId: Number(info.values['process/pid'] || 0) || 0,
      configFile: info.values['config-file'] || '',
      bootstrapPhase,
      bootstrapProgress,
      networkLiveness,
      detail: bootstrapProgress == null
        ? 'Tor ControlPort authentication succeeded.'
        : `Tor ControlPort authentication succeeded; bootstrap is ${bootstrapProgress}%.`
    }
  })
}

export async function listDetachedOnions(options) {
  return await withTorControl(options, async client => {
    const reply = await client.command('GETINFO onions/detached')
    return String(reply.values['onions/detached'] || '').split(/[\s,]+/).map(item => item.trim().toLowerCase()).filter(item => /^[a-z2-7]{56}$/.test(item))
  })
}

export async function addOnionService(options) {
  const virtualPort = boundedPort(options.virtualPort, 443)
  const localPort = boundedPort(options.localPort, 17654)
  const localHost = loopbackHost(options.localHost, '127.1.0.1')
  const key = String(options.privateKey || '').trim()
  if (key && !/^ED25519-V3:[A-Za-z0-9+/=]+$/.test(key)) throw new Error('The stored Tor onion private key is invalid')
  return await withTorControl(options, async client => {
    const keyArgument = key || 'NEW:ED25519-V3'
    const reply = await client.command(`ADD_ONION ${keyArgument} Flags=Detach Port=${virtualPort},${localHost}:${localPort}`)
    const serviceId = String(reply.values.ServiceID || '').trim().toLowerCase()
    const privateKey = String(reply.values.PrivateKey || key).trim()
    if (!/^[a-z2-7]{56}$/.test(serviceId)) throw new Error('Tor did not return a valid v3 onion service identifier')
    if (!/^ED25519-V3:[A-Za-z0-9+/=]+$/.test(privateKey)) throw new Error('Tor did not return a reusable v3 onion private key')
    return { serviceId, onionAddress: `${serviceId}.onion`, privateKey, virtualPort, localPort, localHost }
  })
}

export async function deleteOnionService(options, serviceIdValue) {
  const serviceId = String(serviceIdValue || '').trim().toLowerCase().replace(/\.onion$/, '')
  if (!/^[a-z2-7]{56}$/.test(serviceId)) throw new Error('The Tor onion service identifier is invalid')
  return await withTorControl(options, async client => {
    await client.command(`DEL_ONION ${serviceId}`)
    return { ok: true, serviceId }
  })
}


export async function shutdownTor(options) {
  return await withTorControl(options, async client => {
    await client.command('SIGNAL SHUTDOWN')
    return { ok: true }
  })
}

export async function openOwningTorControl(options, onClose) {
  const client = new TorControlClient(options.host, options.port, options.timeoutMs)
  await client.connect()
  try {
    await authenticate(client, options)
    await client.command('TAKEOWNERSHIP')
    await client.command('RESETCONF __OwningControllerProcess')
    client.onClose = typeof onClose === 'function' ? onClose : null
    return {
      shutdown: async () => {
        try { await client.command('SIGNAL SHUTDOWN') } finally { client.close() }
      },
      close: () => client.close()
    }
  } catch (error) {
    client.close()
    throw error
  }
}
