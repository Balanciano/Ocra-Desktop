import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { nativeEnvironment } from './nativeEnvironment.mjs'

class NativeSession {
  constructor(options) {
    this.id = options.id
    this.label = String(options.label || '').slice(0, 80)
    this.expectedFingerprint = String(options.expectedFingerprint || '').slice(0, 256)
    this.executable = options.executable
    this.cwd = options.cwd
    this.cleanupDirectory = options.cleanupDirectory || (() => {})
    this.spawnProcess = options.spawnProcess || spawn
    this.onEvent = options.onEvent
    this.onDiagnostic = options.onDiagnostic
    this.onClosed = options.onClosed || (() => {})
    this.pending = new Map()
    this.buffer = ''
    this.ready = false
    this.closed = false
    this.child = null
    this.readyPromise = null
  }

  start() {
    if (this.readyPromise) return this.readyPromise
    this.readyPromise = new Promise((resolve, reject) => {
      fs.mkdirSync(this.cwd, { recursive: true })
      const child = this.spawnProcess(this.executable, [], { cwd: this.cwd, env: nativeEnvironment(this.executable), windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] })
      this.child = child
      const timer = setTimeout(() => {
        reject(new Error('The auxiliary secure backend did not become ready'))
        this.close(false)
      }, 15000)
      child.stdout.setEncoding('utf8')
      child.stderr.setEncoding('utf8')
      child.stdout.on('data', chunk => {
        this.buffer += chunk
        if (this.buffer.length > 4 * 1024 * 1024) {
          this.buffer = ''
          this.onDiagnostic('auxiliary_backend_protocol_overflow', { nativeSessionId: this.id })
          child.kill()
          return
        }
        while (true) {
          const index = this.buffer.indexOf('\n')
          if (index < 0) break
          const line = this.buffer.slice(0, index).replace(/\r$/, '')
          this.buffer = this.buffer.slice(index + 1)
          this.handleLine(line, startupError => {
            clearTimeout(timer)
            clearTimeout(this.vaultFailureTimer)
            if (startupError) {
              reject(startupError)
              this.close(false)
              return
            }
            resolve(this.summary())
          })
        }
      })
      child.stderr.on('data', chunk => this.onDiagnostic('auxiliary_backend_stderr', { nativeSessionId: this.id, message: String(chunk || '').slice(-1000) }))
      child.on('error', error => {
        clearTimeout(timer)
        reject(error)
      })
      child.on('exit', (code, signal) => {
        clearTimeout(timer)
        clearTimeout(this.vaultFailureTimer)
        if (!this.ready) reject(new Error(`The auxiliary secure backend exited before becoming ready (code ${code}, signal ${signal || 'none'})`))
        this.ready = false
        this.closed = true
        this.child = null
        for (const request of this.pending.values()) {
          clearTimeout(request.timer)
          request.reject(new Error('The auxiliary secure backend stopped'))
        }
        this.pending.clear()
        this.onEvent('nativeSessionClosed', { nativeSessionId: this.id, code: Number.isInteger(code) ? code : -1, signal: signal || '', expectedFingerprint: this.expectedFingerprint })
        this.onClosed(this.id)
        this.cleanupDirectory(this.cwd)
      })
    })
    return this.readyPromise
  }

  handleLine(line, readyCallback) {
    if (!line.trim()) return
    let message
    try { message = JSON.parse(line) } catch {
      this.onDiagnostic('auxiliary_backend_protocol_error', { nativeSessionId: this.id })
      return
    }
    if (message.type === 'response') {
      const request = this.pending.get(message.id)
      if (!request) return
      clearTimeout(request.timer)
      this.pending.delete(message.id)
      if (message.ok) request.resolve(message.data ?? {})
      else {
        const command = String(request.command || 'unknown').slice(0, 120)
        const detail = String(message.error || `The auxiliary backend rejected ${command} without an error detail`).slice(0, 1000)
        this.onDiagnostic('auxiliary_backend_request_failed', { nativeSessionId: this.id, command, detail })
        request.reject(new Error(`${command}: ${detail}`))
      }
      return
    }
    if (message.type !== 'event') return
    const payload = { ...(message.payload ?? {}), nativeSessionId: this.id, expectedFingerprint: this.expectedFingerprint }
    if (message.event === 'ready' && !this.ready) {
      if (message.payload?.secureVault?.initialized !== true) {
        const error = new Error('The auxiliary secure backend vault did not become ready')
        this.onDiagnostic('auxiliary_backend_vault_unavailable', { nativeSessionId: this.id, secureVault: message.payload?.secureVault ?? null })
        // announceReady immediately follows this state with a detailed vault
        // failure event. Give that event a chance to preserve its actual cause.
        this.vaultFailureTimer = setTimeout(() => readyCallback(error), 25)
        return
      }
      this.ready = true
      readyCallback()
    }
    if (message.event === 'secureVaultUnavailable' && !this.ready) {
      readyCallback(new Error(String(message.payload?.message || 'The auxiliary secure backend vault is unavailable')))
      return
    }
    this.onEvent(message.event, payload)
  }

  request(command, payload = {}, timeoutMs = 60000) {
    return new Promise((resolve, reject) => {
      if (!this.child || this.child.killed || !this.child.stdin.writable || this.closed) {
        reject(new Error('The auxiliary secure backend is not running'))
        return
      }
      const id = randomUUID()
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new Error(`The auxiliary backend did not respond to ${command}`))
      }, Math.max(1000, Math.min(10 * 60 * 1000, Number(timeoutMs || 60000))))
      this.pending.set(id, { resolve, reject, timer, command: String(command || 'unknown').slice(0, 120) })
      this.child.stdin.write(`${JSON.stringify({ id, command, payload })}\n`, error => {
        if (!error) return
        clearTimeout(timer)
        this.pending.delete(id)
        reject(error)
      })
    })
  }

  async close(graceful = true) {
    if (this.closed) return
    if (graceful) await this.request('shutdown', {}, 3000).catch(() => {})
    this.closed = true
    try { this.child?.kill() } catch {}
  }

  summary() {
    return { nativeSessionId: this.id, label: this.label, expectedFingerprint: this.expectedFingerprint, ready: this.ready, closed: this.closed }
  }
}

export class NativeSessionPool {
  constructor(options = {}) {
    this.resolveExecutable = options.resolveExecutable
    this.cwd = options.cwd
    this.cleanupDirectory = options.cleanupDirectory || (() => {})
    this.onEvent = options.onEvent
    this.onDiagnostic = options.onDiagnostic || (() => {})
    this.spawnProcess = options.spawnProcess || spawn
    this.maximumSessions = Math.max(1, Math.min(24, Number(options.maximumSessions || 12)))
    this.sessions = new Map()
  }

  async create(value = {}) {
    if (this.sessions.size >= this.maximumSessions) throw new Error('The simultaneous secure-session limit has been reached')
    let lastError = null
    for (let attempt = 1; attempt <= 2; attempt += 1) {
      const id = randomUUID()
      const sessionRoot = path.join(this.cwd, 'native-sessions', id)
      fs.mkdirSync(sessionRoot, { recursive: true })
      const session = new NativeSession({
        id,
        label: value.label,
        expectedFingerprint: value.expectedFingerprint,
        executable: this.resolveExecutable(),
        cwd: sessionRoot,
        spawnProcess: this.spawnProcess,
        onEvent: (event, payload) => this.onEvent(event, payload),
        onDiagnostic: (kind, details) => this.onDiagnostic(kind, details),
        cleanupDirectory: directory => { try { fs.rmSync(directory, { recursive: true, force: true }) } catch {} },
        onClosed: nativeSessionId => this.sessions.delete(nativeSessionId)
      })
      this.sessions.set(id, session)
      try {
        await session.start()
        return session.summary()
      } catch (error) {
        this.sessions.delete(id)
        lastError = error
        const message = String(error?.message || error || '')
        const retryable = /auxiliary secure backend(?: vault)? (?:did not become ready|is unavailable)|secure backend vault did not become ready/i.test(message)
        if (!retryable || attempt >= 2) throw error
        await session.close(false).catch(() => {})
        await new Promise(resolve => setTimeout(resolve, 500))
        this.onDiagnostic('auxiliary_backend_start_retry', { attempt: attempt + 1, message: message.slice(0, 512) })
      }
    }
    throw lastError || new Error('The auxiliary secure backend did not become ready')
  }

  get(idValue) {
    const id = String(idValue || '')
    const session = this.sessions.get(id)
    if (!session) throw new Error('The requested secure session does not exist')
    return session
  }

  async request(id, command, payload = {}, timeoutMs = 60000) {
    return await this.get(id).request(command, payload, timeoutMs)
  }

  async close(idValue) {
    const id = String(idValue || '')
    const session = this.sessions.get(id)
    if (!session) return false
    this.sessions.delete(id)
    await session.close()
    return true
  }

  async closeAll() {
    const sessions = [...this.sessions.values()]
    this.sessions.clear()
    await Promise.allSettled(sessions.map(session => session.close()))
  }

  list() {
    return [...this.sessions.values()].map(session => session.summary())
  }
}
