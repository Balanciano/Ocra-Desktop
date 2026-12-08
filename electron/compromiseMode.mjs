import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

const version = 1
const minimumPasswordBytes = 12
const maximumPasswordBytes = 1024

function sanitizePassword(value) {
  const password = String(value || '')
  const size = Buffer.byteLength(password, 'utf8')
  if (size < minimumPasswordBytes) throw new Error('The local unlock password must contain at least 12 UTF-8 bytes')
  if (size > maximumPasswordBytes) throw new Error('The local unlock password is too long')
  return password
}

function verifierFor(key) {
  return createHash('sha256').update('GooglePQShare/CompromiseMode/Verifier/v1\0', 'utf8').update(key).digest()
}

function normalizeRecord(value = {}) {
  return {
    version,
    configured: Boolean(value.configured),
    locked: Boolean(value.locked),
    salt: /^[A-Za-z0-9_-]{22}$/.test(String(value.salt || '')) ? String(value.salt) : '',
    verifier: /^[A-Za-z0-9_-]{43}$/.test(String(value.verifier || '')) ? String(value.verifier) : '',
    activatedAt: Number.isFinite(Number(value.activatedAt)) ? Math.max(0, Number(value.activatedAt)) : 0,
    unlockedAt: Number.isFinite(Number(value.unlockedAt)) ? Math.max(0, Number(value.unlockedAt)) : 0,
    failedAttempts: Number.isFinite(Number(value.failedAttempts)) ? Math.max(0, Math.min(64, Math.floor(Number(value.failedAttempts)))) : 0,
    backoffUntil: Number.isFinite(Number(value.backoffUntil)) ? Math.max(0, Number(value.backoffUntil)) : 0
  }
}

export class CompromiseModeController {
  constructor(options = {}) {
    this.deriveKey = options.deriveKey
    this.loadState = typeof options.loadState === 'function' ? options.loadState : null
    this.saveState = typeof options.saveState === 'function' ? options.saveState : null
    if (typeof this.deriveKey !== 'function') throw new Error('Compromise mode requires a memory-hard local key derivation provider')
    if (!this.loadState || !this.saveState) throw new Error('Compromise mode requires transactional load and save providers')
    this.record = null
  }

  async load() {
    if (this.record) return this.record
    this.record = normalizeRecord(await this.loadState())
    return this.record
  }

  async save() {
    await this.saveState(normalizeRecord(this.record))
  }

  async derive(password, salt) {
    const key = await this.deriveKey(sanitizePassword(password), { salt, memoryKiB: 262144, iterations: 3, parallelism: 2, outputBytes: 32 })
    if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('The local key derivation provider returned an invalid authentication key')
    return key
  }

  async configure(password, currentPassword = '') {
    const record = await this.load()
    if (record.configured) await this.verify(currentPassword, true)
    const salt = randomBytes(16)
    let key = null
    let verifier = null
    try {
      key = await this.derive(password, salt.toString('base64url'))
      verifier = verifierFor(key)
      this.record = normalizeRecord({ ...record, configured: true, salt: salt.toString('base64url'), verifier: verifier.toString('base64url'), failedAttempts: 0, backoffUntil: 0 })
      await this.save()
      return this.status()
    } finally {
      salt.fill(0)
      key?.fill(0)
      verifier?.fill(0)
    }
  }

  async verify(password, ignoreBackoff = false) {
    const record = await this.load()
    if (!record.configured || !record.salt || !record.verifier) throw new Error('Local authentication is not configured')
    const now = Date.now()
    if (!ignoreBackoff && record.backoffUntil > now) throw new Error(`Local authentication is temporarily delayed until ${new Date(record.backoffUntil).toLocaleTimeString()}`)
    let key = null
    let actual = null
    const expected = Buffer.from(record.verifier, 'base64url')
    try {
      key = await this.derive(password, record.salt)
      actual = verifierFor(key)
      const valid = expected.length === actual.length && timingSafeEqual(expected, actual)
      if (!valid) {
        record.failedAttempts = Math.min(64, record.failedAttempts + 1)
        const delay = Math.min(15 * 60 * 1000, 1000 * 2 ** Math.min(10, record.failedAttempts - 1))
        record.backoffUntil = now + delay
        this.record = normalizeRecord(record)
        await this.save()
        throw new Error('Local authentication failed')
      }
      record.failedAttempts = 0
      record.backoffUntil = 0
      this.record = normalizeRecord(record)
      await this.save()
      return true
    } finally {
      key?.fill(0)
      actual?.fill(0)
      expected.fill(0)
    }
  }

  async activate() {
    const record = await this.load()
    if (!record.configured) throw new Error('Configure a local unlock password before enabling compromise mode')
    record.locked = true
    record.activatedAt = Date.now()
    this.record = normalizeRecord(record)
    await this.save()
    return this.status()
  }

  async unlock(password) {
    await this.verify(password)
    const record = await this.load()
    record.locked = false
    record.unlockedAt = Date.now()
    this.record = normalizeRecord(record)
    await this.save()
    return this.status()
  }

  async syncState() {
    const record = normalizeRecord(await this.load())
    await this.saveState(record)
    return this.status()
  }

  async status() {
    const record = await this.load()
    return {
      configured: record.configured,
      locked: record.locked,
      activatedAt: record.activatedAt,
      unlockedAt: record.unlockedAt,
      failedAttempts: record.failedAttempts,
      backoffUntil: record.backoffUntil
    }
  }
}
