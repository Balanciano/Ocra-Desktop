import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import fs from 'node:fs'
import https from 'node:https'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { gunzipSync } from 'node:zlib'
import { openOwningTorControl, shutdownTor, testTorControl } from './torControl.mjs'

const downloadPage = 'https://www.torproject.org/download/tor/'
const signingFingerprint = 'EF6E286DDA85EA2A4BA7DE684E2C6E8793298290'
const allowedDownloadHosts = new Set(['www.torproject.org', 'archive.torproject.org', 'dist.torproject.org', 'keys.openpgp.org', 'openpgpkey.torproject.org'])
const fallbackBundles = {
  'win32-x64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-windows-x86_64-15.0.19.tar.gz',
  'win32-ia32': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-windows-i686-15.0.19.tar.gz',
  'win32-arm64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-windows-x86_64-15.0.19.tar.gz',
  'darwin-x64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-macos-x86_64-15.0.19.tar.gz',
  'darwin-arm64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-macos-aarch64-15.0.19.tar.gz',
  'linux-x64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-linux-x86_64-15.0.19.tar.gz',
  'linux-ia32': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-linux-i686-15.0.19.tar.gz',
  'linux-arm64': 'https://archive.torproject.org/tor-package-archive/torbrowser/15.0.19/tor-expert-bundle-linux-aarch64-15.0.19.tar.gz'
}

function cleanText(value, maximum = 4096) {
  return String(value || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maximum)
}

function normalizePath(value) {
  return path.resolve(String(value || ''))
}

export function torConfigPath(value, platform = process.platform) {
  const input = String(value || '')
  const absolute = platform === 'win32' ? path.win32.resolve(input) : normalizePath(input)
  if (platform === 'win32') {
    // Tor's Windows path classifier expects the native drive-root form (C:\\...).
    // torrc quoted strings use C-style escapes, so emit doubled backslashes.
    return absolute.replace(/\//g, '\\').replace(/\\/g, '\\\\').replace(/"/g, '\\"')
  }
  return absolute.replace(/\\/g, '/').replace(/"/g, '\\"')
}

function torPath(value) {
  return torConfigPath(value)
}

function cleanTorStartupTail(value, maximum = 8192) {
  const cleaned = String(value || '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .trim()
  if (!cleaned) return ''
  const lines = cleaned.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
  const significant = lines.filter(line => /\[(?:err|warn)\]|error|failed|failure|invalid|unrecognized|unable|could(?:n't| not)|permission|refused/i.test(line))
  const selected = (significant.length ? significant.slice(-32) : lines.slice(-48)).join('\n')
  return selected.slice(-maximum)
}

function publicTorStatusSnapshot(value) {
  const output = { ...(value || {}) }
  for (const key of ['binaryPath', 'cookiePath', 'torrcPath']) {
    const candidate = output[key]
    if (typeof candidate === 'string' && candidate && path.isAbsolute(candidate) && !fileExists(candidate)) output[key] = ''
  }
  if (typeof output.dataDirectory === 'string' && output.dataDirectory && path.isAbsolute(output.dataDirectory) && !directoryExists(output.dataDirectory)) output.dataDirectory = ''
  if (Array.isArray(output.discovered)) {
    output.discovered = output.discovered.map(item => {
      const next = { ...(item || {}) }
      if (typeof next.path === 'string' && next.path && path.isAbsolute(next.path) && !fileExists(next.path)) next.path = ''
      return next
    })
  }
  return output
}

function pathInside(root, target) {
  const base = normalizePath(root)
  const candidate = normalizePath(target)
  return candidate === base || candidate.startsWith(`${base}${path.sep}`)
}

function sleep(milliseconds) {
  return new Promise(resolve => setTimeout(resolve, milliseconds))
}

export async function renameTorManagedPath(root, source, destination, options = {}) {
  const base = normalizePath(root), from = normalizePath(source), to = normalizePath(destination)
  if (path.dirname(from) !== base || path.dirname(to) !== base || from === to)
    throw new Error('Tor installation promotion must stay inside its managed directory')
  const rename = options.rename || fs.promises.rename, pause = options.pause || sleep
  for (let attempt = 0; ; attempt += 1) {
    try { await rename(from, to); return }
    catch (error) {
      if (!['EPERM', 'EBUSY', 'EACCES'].includes(error?.code) || attempt >= 6) throw error
      await pause(Math.min(2000, 100 * 2 ** attempt))
    }
  }
}

export async function testTorSocksListener(host = '127.0.0.1', port = 9050, timeoutMs = 5000) {
  const targetHost = String(host || '127.0.0.1')
  const targetPort = Math.max(1, Math.min(65535, Number(port || 9050)))
  const deadline = Math.max(250, Math.min(30000, Number(timeoutMs) || 5000))
  const startedAt = Date.now()
  return await new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: targetHost, port: targetPort })
    let settled = false
    let buffer = Buffer.alloc(0)
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      if (error) reject(error)
      else resolve(value)
    }
    const timer = setTimeout(() => finish(new Error('Timed out while contacting the local Tor SOCKS listener')), deadline)
    timer.unref?.()
    socket.once('error', error => finish(new Error(`Local Tor SOCKS connection failed: ${cleanText(error.message, 512)}`)))
    socket.once('connect', () => socket.write(Buffer.from([0x05, 0x01, 0x00])))
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk])
      if (buffer.length < 2) return
      if (buffer[0] !== 0x05 || buffer[1] !== 0x00) return finish(new Error('The local Tor SOCKS listener did not accept SOCKS5 no-auth negotiation'))
      finish(null, { ok: true, host: targetHost, port: targetPort, latencyMs: Date.now() - startedAt, detail: 'The local Tor SOCKS5 listener is responsive.' })
    })
  })
}

function fileExists(target) {
  try {
    return fs.statSync(target).isFile()
  } catch {
    return false
  }
}

function directoryExists(target) {
  try {
    return fs.statSync(target).isDirectory()
  } catch {
    return false
  }
}

async function atomicWrite(target, value, mode = 0o600) {
  const temporary = `${target}.${randomUUID()}.tmp`
  await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 })
  try {
    await fs.promises.writeFile(temporary, value, { mode, flag: 'wx' })
    await renameTorManagedPath(path.dirname(target), temporary, target)
    await fs.promises.chmod(target, mode).catch(() => {})
  } catch (error) {
    await fs.promises.rm(temporary, { force: true }).catch(() => {})
    throw error
  }
}

async function sha256File(target) {
  return await new Promise((resolve, reject) => {
    const hash = createHash('sha256')
    const stream = fs.createReadStream(target)
    stream.on('error', reject)
    stream.on('data', chunk => hash.update(chunk))
    stream.on('end', () => resolve(hash.digest('hex')))
  })
}

async function bundleFileHashes(root, files) {
  const output = []
  for (const target of files.slice().sort()) {
    const relative = path.relative(root, target).split(path.sep).join('/')
    const stat = await fs.promises.stat(target)
    output.push({ path: relative, size: stat.size, sha256: await sha256File(target) })
  }
  return output
}

async function createTorDownloadAgent(status) {
  if (!status?.running || !status.socksHost || !status.socksPort) return null
  const { SocksProxyAgent } = await import('socks-proxy-agent')
  return new SocksProxyAgent(`socks5h://${status.socksHost}:${status.socksPort}`)
}

async function spawnCapture(executable, args, options = {}) {
  return await new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      cwd: options.cwd || path.dirname(executable),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, ...(options.env || {}) }
    })
    let stdout = ''
    let stderr = ''
    let settled = false
    const maximum = Number(options.maximumBytes || 1024 * 1024)
    const timeout = setTimeout(() => {
      if (settled) return
      settled = true
      try { child.kill('SIGKILL') } catch {}
      reject(new Error(`${path.basename(executable)} timed out`))
    }, Number(options.timeoutMs || 15000))
    child.stdout.on('data', chunk => {
      if (stdout.length < maximum) stdout += chunk.toString('utf8').slice(0, maximum - stdout.length)
    })
    child.stderr.on('data', chunk => {
      if (stderr.length < maximum) stderr += chunk.toString('utf8').slice(0, maximum - stderr.length)
    })
    child.once('error', error => {
      if (settled) return
      settled = true
      clearTimeout(timeout)
      reject(error)
    })
    // A fast --version process can exit before its stdout pipe is drained.
    // Validate the complete output only after Node closes the stdio streams.
    child.once('close', code => {
      if (settled) return
      settled = true
      clearTimeout(timeout)
      resolve({ code: Number(code ?? -1), stdout, stderr })
    })
  })
}

async function validateTorBinary(target) {
  const binaryPath = normalizePath(target)
  if (!fileExists(binaryPath)) throw new Error('Tor binary was not found')
  const result = await spawnCapture(binaryPath, ['--version'], { timeoutMs: 15000 })
  const output = `${result.stdout}\n${result.stderr}`
  const match = /Tor version\s+([0-9]+(?:\.[0-9A-Za-z-]+)+)/i.exec(output)
  if (result.code !== 0 || !match) throw new Error('The located binary did not identify itself as Tor')
  return { binaryPath, version: match[1], output: cleanText(output, 2048) }
}

function assertAllowedUrl(value) {
  const parsed = new URL(value)
  if (parsed.protocol !== 'https:' || !allowedDownloadHosts.has(parsed.hostname.toLowerCase())) throw new Error('Tor download redirected to an unapproved host')
  return parsed
}

async function requestBuffer(urlValue, options = {}, redirects = 0) {
  const parsed = assertAllowedUrl(urlValue)
  if (redirects > 6) throw new Error('Too many redirects while downloading Tor')
  const maximumBytes = Number(options.maximumBytes || 4 * 1024 * 1024)
  return await new Promise((resolve, reject) => {
    const request = https.get(parsed, {
      headers: {
        'User-Agent': 'Ocra-TorRuntime/1.0',
        Accept: options.accept || '*/*'
      },
      timeout: Number(options.timeoutMs || 30000),
      minVersion: 'TLSv1.2',
      agent: options.agent
    }, response => {
      const status = Number(response.statusCode || 0)
      if (status >= 300 && status < 400 && response.headers.location) {
        response.resume()
        const redirected = new URL(response.headers.location, parsed).toString()
        void requestBuffer(redirected, options, redirects + 1).then(resolve, reject)
        return
      }
      if (status !== 200) {
        response.resume()
        reject(new Error(`Tor download returned HTTP ${status}`))
        return
      }
      const length = Number(response.headers['content-length'] || 0)
      if (length > maximumBytes) {
        response.destroy()
        reject(new Error('Tor download exceeded the allowed size'))
        return
      }
      const chunks = []
      let received = 0
      response.on('data', chunk => {
        received += chunk.length
        if (received > maximumBytes) {
          response.destroy(new Error('Tor download exceeded the allowed size'))
          return
        }
        chunks.push(chunk)
      })
      response.on('error', reject)
      response.on('end', () => resolve({ data: Buffer.concat(chunks), finalUrl: parsed.toString(), headers: response.headers }))
    })
    request.once('timeout', () => request.destroy(new Error('Tor download timed out')))
    request.once('error', reject)
  })
}

async function downloadFile(urlValue, target, onProgress, options = {}, redirects = 0) {
  const parsed = assertAllowedUrl(urlValue)
  if (redirects > 6) throw new Error('Too many redirects while downloading Tor')
  await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 })
  return await new Promise((resolve, reject) => {
    const request = https.get(parsed, {
      headers: { 'User-Agent': 'Ocra-TorRuntime/1.0', Accept: 'application/gzip, application/octet-stream' },
      timeout: 45000,
      minVersion: 'TLSv1.2',
      agent: options.agent
    }, response => {
      const status = Number(response.statusCode || 0)
      if (status >= 300 && status < 400 && response.headers.location) {
        response.resume()
        const redirected = new URL(response.headers.location, parsed).toString()
        void downloadFile(redirected, target, onProgress, options, redirects + 1).then(resolve, reject)
        return
      }
      if (status !== 200) {
        response.resume()
        reject(new Error(`Tor bundle download returned HTTP ${status}`))
        return
      }
      const total = Number(response.headers['content-length'] || 0)
      if (total > 512 * 1024 * 1024) {
        response.destroy()
        reject(new Error('Tor bundle exceeded the 512 MiB safety limit'))
        return
      }
      const stream = fs.createWriteStream(target, { flags: 'wx', mode: 0o600 })
      let received = 0
      let lastReport = 0
      response.on('data', chunk => {
        received += chunk.length
        if (received > 512 * 1024 * 1024) response.destroy(new Error('Tor bundle exceeded the 512 MiB safety limit'))
        const now = Date.now()
        if (now - lastReport > 150) {
          lastReport = now
          onProgress?.({ received, total, progress: total ? Math.min(1, received / total) : 0 })
        }
      })
      response.once('error', error => stream.destroy(error))
      stream.once('error', reject)
      stream.once('finish', () => {
        onProgress?.({ received, total, progress: 1 })
        resolve({ finalUrl: parsed.toString(), received, total })
      })
      response.pipe(stream)
    })
    request.once('timeout', () => request.destroy(new Error('Tor bundle download timed out')))
    request.once('error', reject)
  })
}

function decodeHtml(value) {
  return String(value || '').replace(/&amp;/g, '&').replace(/&#x2F;/gi, '/').replace(/&#47;/g, '/').replace(/&quot;/g, '"')
}

function packageIdentity() {
  const platform = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : process.platform === 'linux' ? 'linux' : ''
  if (!platform) throw new Error(`Managed Tor installation is not supported on ${process.platform}`)
  let architecture = process.arch === 'x64' ? 'x86_64' : process.arch === 'ia32' ? 'i686' : process.arch === 'arm64' ? 'aarch64' : ''
  if (process.platform === 'win32' && architecture === 'aarch64') architecture = 'x86_64'
  if (!architecture) throw new Error(`Managed Tor installation is not supported on ${process.arch}`)
  return { platform, architecture }
}

async function resolveOfficialBundle(options = {}) {
  const identity = packageIdentity()
  let html = ''
  try {
    const response = await requestBuffer(downloadPage, { maximumBytes: 2 * 1024 * 1024, accept: 'text/html', agent: options.agent })
    html = response.data.toString('utf8')
  } catch {}
  const escapedPlatform = identity.platform.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const escapedArchitecture = identity.architecture.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pattern = new RegExp(`https:\\/\\/archive\\.torproject\\.org\\/[^"'<>\\s]+tor-expert-bundle-${escapedPlatform}-${escapedArchitecture}-([0-9A-Za-z.]+)\\.tar\\.gz`, 'gi')
  const candidates = []
  for (const match of html.matchAll(pattern)) {
    const url = decodeHtml(match[0])
    const version = match[1]
    if (!candidates.some(item => item.url === url)) candidates.push({ url, version })
  }
  const stable = candidates.find(item => !/[a-z]/i.test(item.version)) || candidates[0]
  const fallback = fallbackBundles[`${process.platform}-${process.arch}`]
  const bundleUrl = stable?.url || fallback
  if (!bundleUrl) throw new Error('The official Tor download page did not provide a compatible Expert Bundle')
  assertAllowedUrl(bundleUrl)
  return {
    bundleUrl,
    signatureUrl: `${bundleUrl}.asc`,
    releaseVersion: stable?.version || /-([0-9][0-9A-Za-z.]*)\.tar\.gz$/i.exec(bundleUrl)?.[1] || '',
    platform: identity.platform,
    architecture: identity.architecture,
    metadataSource: stable ? downloadPage : 'built-in-current-stable-fallback'
  }
}

async function readOpenPgpKey(buffer) {
  const openpgp = await import('openpgp')
  try {
    return await openpgp.readKey({ binaryKey: new Uint8Array(buffer) })
  } catch {
    return await openpgp.readKey({ armoredKey: buffer.toString('utf8') })
  }
}

async function fetchSigningKey(agent) {
  const sources = [
    `https://keys.openpgp.org/vks/v1/by-fingerprint/${signingFingerprint}`,
    'https://openpgpkey.torproject.org/.well-known/openpgpkey/torproject.org/hu/kounek7zrdx745qydx6p59t9mqjpuhdf'
  ]
  let lastError = null
  for (const source of sources) {
    try {
      const response = await requestBuffer(source, { maximumBytes: 2 * 1024 * 1024, accept: 'application/pgp-keys, application/octet-stream, text/plain', agent })
      const key = await readOpenPgpKey(response.data)
      const fingerprint = String(key.getFingerprint() || '').toUpperCase()
      if (fingerprint !== signingFingerprint) throw new Error('The Tor signing key fingerprint did not match the pinned fingerprint')
      return key
    } catch (error) {
      lastError = error
    }
  }
  throw lastError || new Error('Unable to retrieve the Tor Browser Developers signing key')
}

async function verifyBundleSignature(bundlePath, signatureBuffer, agent) {
  const openpgp = await import('openpgp')
  const verificationKey = await fetchSigningKey(agent)
  const signatureText = signatureBuffer.toString('utf8')
  const signature = signatureText.includes('BEGIN PGP SIGNATURE')
    ? await openpgp.readSignature({ armoredSignature: signatureText })
    : await openpgp.readSignature({ binarySignature: new Uint8Array(signatureBuffer) })
  const message = await openpgp.createMessage({ binary: new Uint8Array(await fs.promises.readFile(bundlePath)) })
  const verification = await openpgp.verify({ message, signature, verificationKeys: verificationKey })
  if (!verification.signatures.length) throw new Error('The Tor bundle did not contain a verifiable signature')
  for (const item of verification.signatures) await item.verified
  return { fingerprint: signingFingerprint, signatures: verification.signatures.length }
}

function parseTarName(header) {
  const name = header.subarray(0, 100).toString('utf8').replace(/\0.*$/s, '')
  const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/s, '')
  return prefix ? `${prefix}/${name}` : name
}

function parseTarOctal(buffer) {
  const text = buffer.toString('ascii').replace(/\0.*$/s, '').trim()
  if (!text) return 0
  const value = Number.parseInt(text, 8)
  if (!Number.isFinite(value) || value < 0) throw new Error('The Tor bundle contained an invalid tar size')
  return value
}

function validateTarHeaderChecksum(header) {
  const stored = parseTarOctal(header.subarray(148, 156))
  let calculated = 0
  for (let index = 0; index < 512; index += 1) calculated += index >= 148 && index < 156 ? 32 : header[index]
  if (stored !== calculated) throw new Error('The Tor bundle contained a tar header with an invalid checksum')
}

async function extractTar(bundlePath, destination) {
  const compressed = await fs.promises.readFile(bundlePath)
  if (compressed.length > 512 * 1024 * 1024) throw new Error('The Tor bundle exceeded the compressed size limit')
  let unpacked
  try {
    unpacked = gunzipSync(compressed, { maxOutputLength: 1024 * 1024 * 1024 })
  } finally {
    compressed.fill(0)
  }
  await fs.promises.mkdir(destination, { recursive: true, mode: 0o700 })
  let offset = 0
  let entries = 0
  let totalBytes = 0
  try {
    while (offset + 512 <= unpacked.length) {
      const header = unpacked.subarray(offset, offset + 512)
      if (header.every(value => value === 0)) break
      validateTarHeaderChecksum(header)
      const name = parseTarName(header).replace(/\\/g, '/')
      const type = String.fromCharCode(header[156] || 48)
      const size = parseTarOctal(header.subarray(124, 136))
      const mode = parseTarOctal(header.subarray(100, 108)) & 0o777
      if (!name || name.startsWith('/') || /^[A-Za-z]:/.test(name) || name.split('/').some(part => part === '..')) throw new Error('The Tor bundle contained an unsafe path')
      if (!['0', '\0', '5'].includes(type)) throw new Error('The Tor bundle contained links or unsupported special entries')
      if (size > 512 * 1024 * 1024 || offset + 512 + size > unpacked.length) throw new Error('The Tor bundle contained an oversized or truncated entry')
      entries += 1
      totalBytes += size
      if (entries > 20000 || totalBytes > 1024 * 1024 * 1024) throw new Error('The Tor bundle exceeded extraction limits')
      const target = path.resolve(destination, name.split('/').join(path.sep))
      if (!target.startsWith(`${path.resolve(destination)}${path.sep}`)) throw new Error('The Tor bundle contained an unsafe extraction path')
      if (type === '5') {
        await fs.promises.mkdir(target, { recursive: true, mode: mode || 0o700 })
      } else {
        await fs.promises.mkdir(path.dirname(target), { recursive: true, mode: 0o700 })
        await fs.promises.writeFile(target, unpacked.subarray(offset + 512, offset + 512 + size), { flag: 'wx', mode: mode || 0o600 })
        await fs.promises.chmod(target, mode || 0o600).catch(() => {})
      }
      offset += 512 + Math.ceil(size / 512) * 512
    }
  } finally {
    unpacked.fill(0)
  }
  if (!entries) throw new Error('The Tor bundle was empty')
  return { entries, totalBytes }
}

async function walkFiles(root, maximum = 20000) {
  const result = []
  const queue = [root]
  while (queue.length) {
    const current = queue.shift()
    const entries = await fs.promises.readdir(current, { withFileTypes: true })
    for (const entry of entries) {
      const target = path.join(current, entry.name)
      if (entry.isDirectory()) queue.push(target)
      else if (entry.isFile()) result.push(target)
      if (result.length + queue.length > maximum) throw new Error('The Tor bundle contained too many files')
    }
  }
  return result
}

function chooseBinary(files) {
  const name = process.platform === 'win32' ? 'tor.exe' : 'tor'
  const matches = files.filter(item => path.basename(item).toLowerCase() === name)
  matches.sort((left, right) => {
    const leftScore = /[/\\]tor[/\\]tor(?:\.exe)?$/i.test(left) ? 0 : 1
    const rightScore = /[/\\]tor[/\\]tor(?:\.exe)?$/i.test(right) ? 0 : 1
    return leftScore - rightScore || left.length - right.length
  })
  if (!matches.length) throw new Error('The verified Expert Bundle did not contain the Tor executable')
  return matches[0]
}

function chooseDataFile(files, name) {
  const matches = files.filter(item => path.basename(item).toLowerCase() === name.toLowerCase())
  matches.sort((left, right) => left.length - right.length)
  return matches[0] || ''
}

async function freePort(portValue) {
  const port = Number(portValue)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false
  return await new Promise(resolve => {
    const server = net.createServer()
    server.unref()
    server.once('error', () => resolve(false))
    server.listen({ host: '127.0.0.1', port, exclusive: true }, () => server.close(() => resolve(true)))
  })
}

async function choosePort(preferred, excluded = new Set()) {
  const candidates = [Number(preferred), 9050, 9051, 9150, 9151, 29050, 29051, 39050, 39051].filter(value => Number.isInteger(value) && value > 0 && value <= 65535 && !excluded.has(value))
  for (const candidate of candidates) if (await freePort(candidate)) return candidate
  return await new Promise((resolve, reject) => {
    const server = net.createServer()
    server.unref()
    server.once('error', reject)
    server.listen({ host: '127.0.0.1', port: 0, exclusive: true }, () => {
      const address = server.address()
      const port = typeof address === 'object' && address ? address.port : 0
      server.close(error => error ? reject(error) : resolve(port))
    })
  })
}

async function commandPaths(command) {
  const locator = process.platform === 'win32' ? 'where.exe' : 'which'
  try {
    const result = await spawnCapture(locator, [command], { cwd: os.homedir(), timeoutMs: 5000 })
    if (result.code !== 0) return []
    return result.stdout.split(/\r?\n/).map(item => item.trim()).filter(Boolean)
  } catch {
    return []
  }
}

function commonTorPaths() {
  const home = os.homedir()
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local')
    const roaming = process.env.APPDATA || path.join(home, 'AppData', 'Roaming')
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files'
    const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)'
    return [
      process.env.TOR_BINARY,
      path.join(local, 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(local, 'Programs', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(programFiles, 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(programFilesX86, 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(programFiles, 'Tor', 'Tor', 'tor.exe'),
      path.join(programFilesX86, 'Tor', 'Tor', 'tor.exe'),
      path.join(home, 'Desktop', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(home, 'Downloads', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
      path.join(home, 'Desktop', 'Tor', 'Tor', 'tor.exe'),
      path.join(home, 'Tor', 'Tor', 'tor.exe'),
      path.join(home, 'scoop', 'apps', 'tor', 'current', 'tor.exe'),
      path.join(process.env.ProgramData || 'C:\\ProgramData', 'chocolatey', 'lib', 'tor', 'tools', 'tor', 'tor.exe'),
      path.join(roaming, 'tor', 'tor.exe')
    ].filter(Boolean)
  }
  if (process.platform === 'darwin') {
    return [
      process.env.TOR_BINARY,
      '/opt/homebrew/bin/tor',
      '/usr/local/bin/tor',
      '/usr/bin/tor',
      '/Applications/Tor Browser.app/Contents/MacOS/Tor/tor',
      path.join(home, 'Applications', 'Tor Browser.app', 'Contents', 'MacOS', 'Tor', 'tor')
    ].filter(Boolean)
  }
  return [
    process.env.TOR_BINARY,
    '/usr/bin/tor',
    '/usr/local/bin/tor',
    '/snap/bin/tor',
    path.join(home, '.local', 'bin', 'tor'),
    path.join(home, 'tor-browser', 'Browser', 'TorBrowser', 'Tor', 'tor')
  ].filter(Boolean)
}

export { extractTar }

export class ManagedTorRuntime {
  constructor(options) {
    this.rootDir = normalizePath(options.rootDir)
    this.bundleDir = path.join(this.rootDir, 'bundle')
    this.dataDir = path.join(this.rootDir, 'data')
    this.configDir = path.join(this.rootDir, 'config')
    this.logDir = path.join(this.rootDir, 'logs')
    this.downloadDir = path.join(this.rootDir, 'downloads')
    this.torrcPath = path.join(this.configDir, 'torrc')
    this.cookiePath = path.join(this.dataDir, 'control_auth_cookie')
    this.logPath = path.join(this.logDir, 'notices.log')
    this.pidPath = path.join(this.dataDir, 'tor.pid')
    this.manifestPath = path.join(this.rootDir, 'manifest.json')
    this.onStatus = typeof options.onStatus === 'function' ? options.onStatus : () => {}
    this.onDiagnostic = typeof options.onDiagnostic === 'function' ? options.onDiagnostic : () => {}
    this.testSocks = options.testSocks
    this.testLocalSocks = typeof options.testLocalSocks === 'function' ? options.testLocalSocks : testTorSocksListener
    this.validateBinary = typeof options.validateBinary === 'function' ? options.validateBinary : validateTorBinary
    this.testControl = typeof options.testControl === 'function' ? options.testControl : testTorControl
    this.openOwningControl = typeof options.openOwningControl === 'function' ? options.openOwningControl : openOwningTorControl
    this.shutdownControl = typeof options.shutdownControl === 'function' ? options.shutdownControl : shutdownTor
    this.spawnProcess = typeof options.spawnProcess === 'function' ? options.spawnProcess : spawn
    this.restartDelays = Array.isArray(options.restartDelays) && options.restartDelays.length ? options.restartDelays.map(value => Math.max(0, Number(value) || 0)) : [1000, 2500, 5000, 10000, 30000, 60000]
    this.startupTimeoutMs = Math.max(250, Number(options.startupTimeoutMs) || 120000)
    this.readinessPollMs = Math.max(10, Number(options.readinessPollMs) || 500)
    this.healthIntervalMs = Math.max(100, Number(options.healthIntervalMs) || 30000)
    this.child = null
    this.owner = null
    this.healthTimer = null
    this.restartTimer = null
    this.installPromise = null
    this.startPromise = null
    this.stopping = false
    this.quitting = false
    this.healthFailures = 0
    this.restartAttempts = 0
    this.current = {
      state: 'idle',
      installed: false,
      running: false,
      managed: false,
      progress: 0,
      detail: 'Tor runtime has not been inspected yet.',
      binaryPath: '',
      version: '',
      socksHost: '127.0.0.1',
      socksPort: 9050,
      controlHost: '127.0.0.1',
      controlPort: 9051,
      cookiePath: '',
      discovered: []
    }
  }

  emit(patch) {
    this.current = { ...this.current, ...patch, updatedAt: new Date().toISOString() }
    const visible = publicTorStatusSnapshot(this.current)
    this.onStatus(visible)
    return visible
  }

  async ensureRuntimeFilesystem() {
    for (const directory of [this.rootDir, this.dataDir, this.configDir, this.logDir, this.downloadDir]) {
      await fs.promises.mkdir(directory, { recursive: true, mode: 0o700 })
    }
    const handle = await fs.promises.open(this.logPath, 'a', 0o600)
    await handle.close()
    await fs.promises.chmod(this.logPath, 0o600).catch(() => {})
  }

  async readManifest() {
    try {
      const parsed = JSON.parse(await fs.promises.readFile(this.manifestPath, 'utf8'))
      if (parsed?.version !== 2 || typeof parsed.torBinaryRelative !== 'string' || !Array.isArray(parsed.files)) return null
      return parsed
    } catch {
      return null
    }
  }

  async recoverInterruptedInstall() {
    await fs.promises.mkdir(this.rootDir, { recursive: true, mode: 0o700 })
    const entries = await fs.promises.readdir(this.rootDir, { withFileTypes: true }).catch(() => [])
    const staging = entries.filter(entry => entry.isDirectory() && entry.name.startsWith('bundle-staging-')).map(entry => path.join(this.rootDir, entry.name))
    for (const target of staging) await fs.promises.rm(target, { recursive: true, force: true }).catch(() => {})
    if (directoryExists(this.bundleDir)) return false
    const oldBundles = []
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith('bundle-old-')) continue
      const target = path.join(this.rootDir, entry.name)
      const stat = await fs.promises.stat(target).catch(() => null)
      if (stat) oldBundles.push({ target, modified: stat.mtimeMs, manifest: `${target}.manifest.json` })
    }
    oldBundles.sort((left, right) => right.modified - left.modified)
    for (const candidate of oldBundles) {
      if (!fileExists(candidate.manifest)) continue
      try {
        await fs.promises.rename(candidate.target, this.bundleDir)
        await fs.promises.copyFile(candidate.manifest, this.manifestPath)
        await fs.promises.chmod(this.manifestPath, 0o600).catch(() => {})
        const verified = await this.verifyManagedInstall()
        if (!verified) throw new Error('Recovered Tor bundle did not verify')
        await fs.promises.rm(candidate.manifest, { force: true }).catch(() => {})
        return true
      } catch {
        if (directoryExists(this.bundleDir) && !directoryExists(candidate.target)) await fs.promises.rename(this.bundleDir, candidate.target).catch(() => {})
      }
    }
    return false
  }

  async cleanupObsoleteBundles() {
    const entries = await fs.promises.readdir(this.rootDir, { withFileTypes: true }).catch(() => [])
    for (const entry of entries) {
      if ((entry.isDirectory() && (entry.name.startsWith('bundle-old-') || entry.name.startsWith('bundle-staging-'))) || (entry.isFile() && /^bundle-old-.*\.manifest\.json$/.test(entry.name))) {
        await fs.promises.rm(path.join(this.rootDir, entry.name), { recursive: true, force: true }).catch(() => {})
      }
    }
    const downloads = await fs.promises.readdir(this.downloadDir, { withFileTypes: true }).catch(() => [])
    for (const entry of downloads) await fs.promises.rm(path.join(this.downloadDir, entry.name), { recursive: true, force: true }).catch(() => {})
  }

  async managedBinary() {
    const manifest = await this.readManifest()
    if (!manifest) return null
    const binaryPath = path.resolve(this.bundleDir, manifest.torBinaryRelative)
    if (!binaryPath.startsWith(`${path.resolve(this.bundleDir)}${path.sep}`) && binaryPath !== path.resolve(this.bundleDir)) return null
    return { manifest, binaryPath }
  }

  async verifyManagedInstall() {
    const managed = await this.managedBinary()
    if (!managed || !fileExists(managed.binaryPath)) return null
    if (managed.manifest.signingKeyFingerprint !== signingFingerprint) throw new Error('The managed Tor signing fingerprint is invalid')
    assertAllowedUrl(managed.manifest.sourceUrl)
    assertAllowedUrl(managed.manifest.signatureUrl)
    const actualFiles = await walkFiles(this.bundleDir)
    const expectedPaths = new Set(managed.manifest.files.map(entry => String(entry?.path || '')))
    const actualPaths = new Set(actualFiles.map(target => path.relative(this.bundleDir, target).split(path.sep).join('/')))
    if (expectedPaths.size !== actualPaths.size || [...actualPaths].some(value => !expectedPaths.has(value))) throw new Error('The managed Tor installation contains unexpected or untracked files')
    for (const entry of managed.manifest.files) {
      if (!entry || typeof entry.path !== 'string' || !/^[0-9a-f]{64}$/i.test(String(entry.sha256 || '')) || !Number.isSafeInteger(entry.size) || entry.size < 0) throw new Error('The managed Tor manifest is invalid')
      const target = path.resolve(this.bundleDir, entry.path.split('/').join(path.sep))
      if (!target.startsWith(`${path.resolve(this.bundleDir)}${path.sep}`)) throw new Error('The managed Tor manifest contained an unsafe path')
      if (!fileExists(target)) throw new Error(`A managed Tor file is missing: ${entry.path}`)
      const stat = await fs.promises.stat(target)
      if (stat.size !== entry.size || await sha256File(target) !== entry.sha256) throw new Error(`A managed Tor file failed its integrity check: ${entry.path}`)
    }
    const hash = await sha256File(managed.binaryPath)
    if (hash !== managed.manifest.torBinarySha256) throw new Error('The managed Tor executable failed its stored integrity check')
    const validated = await this.validateBinary(managed.binaryPath)
    if (managed.manifest.torVersion && validated.version !== managed.manifest.torVersion) throw new Error('The managed Tor version no longer matches its verified manifest')
    return { ...validated, manifest: managed.manifest }
  }

  async discover() {
    await this.recoverInterruptedInstall()
    const operating = () => Boolean(this.startPromise) || ['downloading', 'verifying', 'extracting', 'configuring', 'repairing', 'starting'].includes(this.current.state)
    if (!operating()) this.emit({ state: 'discovering', detail: 'Searching for managed and existing Tor installations…', progress: 0 })
    const candidates = []
    const managed = await this.managedBinary()
    if (managed?.binaryPath) candidates.push({ path: managed.binaryPath, source: 'Ocra managed runtime', managed: true })
    const pathCandidates = [...commonTorPaths(), ...(await commandPaths(process.platform === 'win32' ? 'tor.exe' : 'tor'))]
    const unique = new Set()
    for (const item of candidates) unique.add(path.resolve(item.path).toLowerCase())
    for (const item of pathCandidates) {
      if (!item) continue
      const resolved = path.resolve(item)
      const key = resolved.toLowerCase()
      if (unique.has(key) || !fileExists(resolved)) continue
      unique.add(key)
      candidates.push({ path: resolved, source: 'Existing installation', managed: false })
    }
    const discovered = []
    const probes = candidates.slice(0, 24)
    let cursor = 0
    const discoveryDeadline = Date.now() + 15000
    await Promise.all(Array.from({ length: Math.min(4, probes.length) }, async () => {
      while (cursor < probes.length && Date.now() < discoveryDeadline) {
        const candidate = probes[cursor++]
        try {
          const valid = candidate.managed ? await this.verifyManagedInstall() : await this.validateBinary(candidate.path)
          discovered.push({ path: valid.binaryPath, version: valid.version, source: candidate.source, managed: candidate.managed, usable: true })
        } catch (error) {
          discovered.push({ path: candidate.path, version: '', source: candidate.source, managed: candidate.managed, usable: false, error: cleanText(error.message, 512) })
        }
      }
    }))
    const verifiedManaged = discovered.find(item => item.managed && item.usable)
    if (operating()) return this.emit({ discovered })
    return this.emit({
      state: ['downloading', 'verifying', 'extracting', 'configuring', 'repairing', 'starting'].includes(this.current.state) ? this.current.state : this.startPromise ? 'starting' : this.child && this.current.running ? 'ready' : verifiedManaged ? 'installed' : discovered.some(item => item.usable) ? 'located' : 'not-installed',
      installed: Boolean(verifiedManaged),
      managed: Boolean(verifiedManaged),
      binaryPath: verifiedManaged?.path || discovered.find(item => item.usable)?.path || '',
      version: verifiedManaged?.version || discovered.find(item => item.usable)?.version || '',
      discovered,
      detail: verifiedManaged ? `Verified managed Tor ${verifiedManaged.version} is installed.` : discovered.some(item => item.usable) ? 'An existing Tor binary was located. Ocra can install its own verified Expert Bundle without modifying it.' : 'No usable Tor installation was found.',
      progress: 0
    })
  }

  async installOrRepair(options = {}) {
    if (this.installPromise) return await this.installPromise
    this.installPromise = this.performInstallOrRepair(options).finally(() => { this.installPromise = null })
    return await this.installPromise
  }

  async performInstallOrRepair(options = {}) {
    this.stopping = false
    await fs.promises.mkdir(this.rootDir, { recursive: true, mode: 0o700 })
    await this.recoverInterruptedInstall()
    let existing = null
    try { existing = await this.verifyManagedInstall() } catch (error) { await this.onDiagnostic('tor_integrity_failure', { message: cleanText(error.message) }) }
    if (existing && !options.forceDownload) {
      this.emit({ state: 'repairing', installed: true, managed: true, binaryPath: existing.binaryPath, version: existing.version, detail: 'Verified Tor is installed. Repairing configuration and restarting it…', progress: 0.2 })
      try {
        const started = await this.start({ ...options, binaryPath: existing.binaryPath, version: existing.version, reconfigure: true, forceRestart: true })
        return { ...started, repaired: true, downloaded: false }
      } catch (error) {
        await this.onDiagnostic('tor_runtime_repair_restart_failed', { message: cleanText(error.message) })
        existing = null
      }
    }
    const downloadAgent = this.current.running ? await createTorDownloadAgent(this.current) : null
    const metadata = await resolveOfficialBundle({ agent: downloadAgent })
    const operationDir = path.join(this.downloadDir, randomUUID())
    const bundlePath = path.join(operationDir, 'tor-expert-bundle.tar.gz')
    const signaturePath = path.join(operationDir, 'tor-expert-bundle.tar.gz.asc')
    const stagingDir = path.join(this.rootDir, `bundle-staging-${randomUUID()}`)
    const oldBundleDir = path.join(this.rootDir, `bundle-old-${randomUUID()}`)
    const oldManifestPath = `${oldBundleDir}.manifest.json`
    let promoted = false
    await fs.promises.mkdir(operationDir, { recursive: true, mode: 0o700 })
    try {
      this.emit({ state: 'downloading', detail: `Downloading Tor Expert Bundle ${metadata.releaseVersion || ''} from Tor Project${downloadAgent ? ' through the running Tor route' : ' for signed first-run bootstrap'}…`, progress: 0.01, sourceUrl: metadata.bundleUrl, downloadRoute: downloadAgent ? 'tor' : 'bootstrap-direct' })
      await downloadFile(metadata.bundleUrl, bundlePath, ({ progress }) => this.emit({ state: 'downloading', detail: `Downloading Tor Expert Bundle… ${Math.round(progress * 100)}%`, progress: progress * 0.55 }), { agent: downloadAgent })
      const signatureResponse = await requestBuffer(metadata.signatureUrl, { maximumBytes: 2 * 1024 * 1024, accept: 'application/pgp-signature, application/octet-stream, text/plain', agent: downloadAgent })
      await atomicWrite(signaturePath, signatureResponse.data)
      this.emit({ state: 'verifying', detail: 'Verifying the Tor Project OpenPGP signature and pinned signing-key fingerprint…', progress: 0.6 })
      const signature = await verifyBundleSignature(bundlePath, signatureResponse.data, downloadAgent)
      const bundleSha256 = await sha256File(bundlePath)
      this.emit({ state: 'extracting', detail: 'Extracting the verified Tor Expert Bundle into app-scoped storage…', progress: 0.7 })
      await extractTar(bundlePath, stagingDir)
      const files = await walkFiles(stagingDir)
      const stagingBinary = chooseBinary(files)
      const geoip = chooseDataFile(files, 'geoip')
      const geoip6 = chooseDataFile(files, 'geoip6')
      const validated = await this.validateBinary(stagingBinary)
      const torBinarySha256 = await sha256File(stagingBinary)
      const fileHashes = await bundleFileHashes(stagingDir, files)
      await this.stop({ shutdown: true, suppressStatus: true }).catch(() => {})
      if (directoryExists(this.bundleDir)) {
        if (fileExists(this.manifestPath)) await fs.promises.copyFile(this.manifestPath, oldManifestPath)
        await renameTorManagedPath(this.rootDir, this.bundleDir, oldBundleDir)
      }
      await renameTorManagedPath(this.rootDir, stagingDir, this.bundleDir)
      promoted = true
      const relativeBinary = path.relative(stagingDir, stagingBinary)
      const relativeGeoip = geoip ? path.relative(stagingDir, geoip) : ''
      const relativeGeoip6 = geoip6 ? path.relative(stagingDir, geoip6) : ''
      const finalBinary = path.join(this.bundleDir, relativeBinary)
      const manifest = {
        version: 2,
        installedAt: new Date().toISOString(),
        sourceUrl: metadata.bundleUrl,
        signatureUrl: metadata.signatureUrl,
        metadataSource: metadata.metadataSource,
        releaseVersion: metadata.releaseVersion,
        platform: metadata.platform,
        architecture: metadata.architecture,
        signingKeyFingerprint: signature.fingerprint,
        bundleSha256,
        torVersion: validated.version,
        torBinaryRelative: relativeBinary,
        torBinarySha256,
        files: fileHashes,
        geoipRelative: relativeGeoip,
        geoip6Relative: relativeGeoip6
      }
      await atomicWrite(this.manifestPath, `${JSON.stringify(manifest, null, 2)}\n`)
      await fs.promises.rm(oldBundleDir, { recursive: true, force: true }).catch(() => {})
      await fs.promises.rm(oldManifestPath, { force: true }).catch(() => {})
      this.emit({ state: 'configuring', installed: true, managed: true, binaryPath: finalBinary, version: validated.version, detail: 'Configuring loopback SOCKS, authenticated ControlPort, cookie authentication, and supervision…', progress: 0.82 })
      const started = await this.start({ ...options, binaryPath: finalBinary, version: validated.version, reconfigure: true, forceRestart: true })
      await this.cleanupObsoleteBundles()
      return { ...started, downloaded: true, repaired: Boolean(existing), sourceUrl: metadata.bundleUrl, signatureFingerprint: signature.fingerprint }
    } catch (error) {
      await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {})
      if (directoryExists(oldBundleDir)) {
        if (promoted) await fs.promises.rm(this.bundleDir, { recursive: true, force: true }).catch(() => {})
        if (!directoryExists(this.bundleDir)) await fs.promises.rename(oldBundleDir, this.bundleDir).catch(() => {})
        if (fileExists(oldManifestPath)) await fs.promises.copyFile(oldManifestPath, this.manifestPath).catch(() => {})
      } else if (promoted) {
        await fs.promises.rm(this.bundleDir, { recursive: true, force: true }).catch(() => {})
      }
      await fs.promises.rm(oldManifestPath, { force: true }).catch(() => {})
      this.emit({ state: 'failed', running: false, detail: cleanText(error.message, 1024), error: cleanText(error.message, 1024), progress: 0 })
      throw error
    } finally {
      await fs.promises.rm(operationDir, { recursive: true, force: true }).catch(() => {})
    }
  }

  async writeConfiguration(binaryPath, options = {}) {
    await this.ensureRuntimeFilesystem()
    const reserved = new Set()
    const socksPort = await choosePort(options.socksPort || 9050, reserved)
    reserved.add(socksPort)
    const controlPort = await choosePort(options.controlPort || 9051, reserved)
    const manifest = await this.readManifest()
    const geoipPath = manifest?.geoipRelative ? path.join(this.bundleDir, manifest.geoipRelative) : ''
    const geoip6Path = manifest?.geoip6Relative ? path.join(this.bundleDir, manifest.geoip6Relative) : ''
    const lines = [
      `DataDirectory "${torPath(this.dataDir)}"`,
      `CacheDirectory "${torPath(this.dataDir)}"`,
      `SocksPort 127.0.0.1:${socksPort} IsolateSOCKSAuth KeepAliveIsolateSOCKSAuth`,
      'SocksPolicy accept 127.0.0.1',
            'SocksPolicy reject *',
      `ControlPort 127.0.0.1:${controlPort}`,
      'CookieAuthentication 1',
      `CookieAuthFile "${torPath(this.cookiePath)}"`,
      'CookieAuthFileGroupReadable 0',
      'ClientOnly 1',
      'ExitRelay 0',
      'AvoidDiskWrites 1',
      'SafeLogging 1',
      'RunAsDaemon 0',
      'DormantCanceledByStartup 1',
      `PidFile "${torPath(this.pidPath)}"`,
      'Log notice stdout'
    ]
    if (geoipPath && fileExists(geoipPath)) lines.push(`GeoIPFile "${torPath(geoipPath)}"`)
    if (geoip6Path && fileExists(geoip6Path)) lines.push(`GeoIPv6File "${torPath(geoip6Path)}"`)
    await atomicWrite(this.torrcPath, `${lines.join('\n')}\n`)
    await fs.promises.rm(this.cookiePath, { force: true }).catch(() => {})
    await fs.promises.rm(this.pidPath, { force: true }).catch(() => {})
    return {
      binaryPath,
      socksHost: '127.0.0.1',
      socksPort,
      controlHost: '127.0.0.1',
      controlPort,
      cookiePath: this.cookiePath,
      torrcPath: this.torrcPath
    }
  }

  async start(options = {}) {
    if (this.startPromise) return await this.startPromise
    this.startPromise = this.performStart(options).finally(() => { this.startPromise = null })
    return await this.startPromise
  }

  async performStart(options = {}) {
    this.stopping = false
    if (this.child && this.current.running && !options.forceRestart) return { ...this.current }
    if (options.forceRestart) await this.stop({ shutdown: true, suppressStatus: true }).catch(() => {})
    let binaryPath = options.binaryPath
    let version = options.version || ''
    if (!binaryPath) {
      await this.recoverInterruptedInstall()
      const verified = await this.verifyManagedInstall()
      if (!verified) throw new Error('Managed Tor is not installed')
      binaryPath = verified.binaryPath
      version = verified.version
    }
    const validated = await this.validateBinary(binaryPath)
    version = version || validated.version
    const config = await this.writeConfiguration(binaryPath, options)
    await this.ensureRuntimeFilesystem()
    this.emit({ state: 'starting', installed: true, managed: pathInside(this.bundleDir, binaryPath), running: false, binaryPath, version, detail: 'Starting Tor and waiting for authenticated control and SOCKS readiness…', progress: 0.88, ...config })
    const child = this.spawnProcess(binaryPath, ['-f', config.torrcPath, '--__OwningControllerProcess', String(process.pid)], {
      cwd: path.dirname(binaryPath),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env }
    })
    this.child = child
    let logBuffer = ''
    const consume = chunk => {
      const text = chunk.toString('utf8')
      logBuffer = `${logBuffer}${text}`.slice(-64 * 1024)
      const matches = [...text.matchAll(/Bootstrapped\s+(\d+)%[^\r\n]*/gi)]
      const latest = matches.at(-1)
      if (latest && this.child === child && this.current.state !== 'ready') {
        const percent = Math.max(0, Math.min(100, Number(latest[1] || 0)))
        this.emit({ state: 'starting', detail: cleanText(latest[0], 512), progress: 0.88 + percent * 0.0011 })
      }
    }
    child.stdout.on('data', consume)
    child.stderr.on('data', consume)
    child.once('error', error => this.handleChildFailure(error))
    child.once('exit', (code, signal) => this.handleChildExit(code, signal))
    const deadline = Date.now() + this.startupTimeoutMs
    let lastError = null
    while (Date.now() < deadline) {
      if (this.stopping || this.quitting || this.child !== child) throw new Error('Tor startup was cancelled')
      if (child.exitCode !== null) throw new Error(`Tor exited during startup: ${cleanTorStartupTail(logBuffer) || `code ${child.exitCode}`}`)
      try {
        if (!fileExists(config.cookiePath)) throw new Error('Waiting for Tor control cookie')
        const control = await this.testControl({ host: config.controlHost, port: config.controlPort, cookiePath: config.cookiePath, timeoutMs: 5000 })
        const socks = await this.testLocalSocks(config.socksHost, config.socksPort, 5000)
        this.owner = await this.openOwningControl({ host: config.controlHost, port: config.controlPort, cookiePath: config.cookiePath, timeoutMs: 8000 }, error => {
          if (!this.stopping && !this.quitting) void this.onDiagnostic('tor_ownership_lost', { message: cleanText(error?.message || 'Tor ownership connection closed') })
        })
        this.restartAttempts = 0
        this.healthFailures = 0
        this.startHealthMonitor()
        return this.emit({ state: 'ready', installed: true, managed: pathInside(this.bundleDir, binaryPath), running: true, binaryPath, version: control.version || version, pid: control.processId || child.pid, detail: `Tor ${control.version || version} is running with app-scoped SOCKS and cookie-authenticated ControlPort.`, progress: 1, socksLatencyMs: socks.latencyMs, ...config })
      } catch (error) {
        lastError = error
        await sleep(this.readinessPollMs)
      }
    }
    await this.stop({ shutdown: true, suppressStatus: true }).catch(() => {})
    const startupTail = cleanTorStartupTail(logBuffer)
    const probeFailure = cleanText(lastError?.message, 4096)
    throw new Error(`Tor did not become ready: ${[probeFailure, startupTail].filter(Boolean).join('\n') || 'unknown startup failure'}`)
  }

  async handleChildFailure(error) {
    if (this.stopping || this.quitting) return
    await this.onDiagnostic('tor_process_error', { message: cleanText(error.message) })
  }

  handleChildExit(code, signal) {
    this.child = null
    this.owner = null
    this.stopHealthMonitor()
    if (this.stopping || this.quitting) return
    this.emit({ state: 'crashed', running: false, detail: `Tor stopped unexpectedly${code !== null ? ` with code ${code}` : ''}${signal ? ` (${signal})` : ''}.`, progress: 0 })
    this.scheduleRestart()
  }

  scheduleRestart() {
    if (this.restartTimer || this.stopping || this.quitting) return
    const delay = this.restartDelays[Math.min(this.restartAttempts, this.restartDelays.length - 1)]
    this.restartAttempts += 1
    this.restartTimer = setTimeout(() => {
      this.restartTimer = null
      void this.start({ binaryPath: this.current.binaryPath, version: this.current.version, socksPort: this.current.socksPort, controlPort: this.current.controlPort, forceRestart: false }).catch(error => {
        this.emit({ state: 'failed', running: false, detail: `Tor restart failed: ${cleanText(error.message, 1024)}`, error: cleanText(error.message, 1024), progress: 0 })
        this.scheduleRestart()
      })
    }, delay)
    this.restartTimer.unref?.()
  }

  startHealthMonitor() {
    this.stopHealthMonitor()
    this.healthTimer = setInterval(() => {
      void this.healthCheck()
    }, this.healthIntervalMs)
    this.healthTimer.unref?.()
  }

  stopHealthMonitor() {
    if (this.healthTimer) clearInterval(this.healthTimer)
    this.healthTimer = null
  }

  async healthCheck() {
    if (!this.current.running || this.stopping || this.quitting) return
    try {
      await this.testControl({ host: this.current.controlHost, port: this.current.controlPort, cookiePath: this.current.cookiePath, timeoutMs: 6000 })
      await this.testLocalSocks(this.current.socksHost, this.current.socksPort, 5000)
      this.healthFailures = 0
    } catch (error) {
      this.healthFailures += 1
      await this.onDiagnostic('tor_health_failure', { failures: this.healthFailures, message: cleanText(error.message) })
      if (this.healthFailures >= 3) {
        this.healthFailures = 0
        await this.stop({ shutdown: true, suppressStatus: true }).catch(() => {})
        this.scheduleRestart()
      }
    }
  }

  async stop(options = {}) {
    this.stopping = true
    if (this.restartTimer) clearTimeout(this.restartTimer)
    this.restartTimer = null
    this.stopHealthMonitor()
    const child = this.child
    const owner = this.owner
    this.owner = null
    if (owner) {
      try { await owner.shutdown() } catch {}
      try { owner.close() } catch {}
    } else if (options.shutdown !== false && this.current.controlPort && this.current.cookiePath && fileExists(this.current.cookiePath)) {
      try { await this.shutdownControl({ host: this.current.controlHost, port: this.current.controlPort, cookiePath: this.current.cookiePath, timeoutMs: 6000 }) } catch {}
    }
    if (child && child.exitCode === null) {
      await Promise.race([
        new Promise(resolve => child.once('exit', resolve)),
        sleep(5000)
      ])
      if (child.exitCode === null) {
        try { child.kill('SIGTERM') } catch {}
        await sleep(1500)
      }
      if (child.exitCode === null) try { child.kill('SIGKILL') } catch {}
    }
    this.child = null
    this.stopping = false
    this.current = { ...this.current, running: false, pid: 0, updatedAt: new Date().toISOString() }
    if (!options.suppressStatus) this.emit({ state: 'stopped', running: false, pid: 0, detail: 'The app-managed Tor process is stopped.', progress: 0 })
    return { ...this.current }
  }

  async repair(options = {}) {
    try {
      const verified = await this.verifyManagedInstall()
      if (verified) return await this.installOrRepair({ ...options, forceDownload: false })
    } catch {}
    return await this.installOrRepair({ ...options, forceDownload: true })
  }

  async status(options = {}) {
    if (options.refresh) await this.discover()
    return publicTorStatusSnapshot(this.current)
  }

  async shutdown() {
    this.quitting = true
    await this.stop({ shutdown: true, suppressStatus: true }).catch(() => {})
  }
}
