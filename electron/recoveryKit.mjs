import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto'

const magic = 'GPQREC2'
const format = 'GooglePQShare-Recovery-State/2'
const maximumEnvelopeBytes = 64 * 1024 * 1024
const maximumPayloadBytes = 32 * 1024 * 1024
const defaultKdf = Object.freeze({ name: 'Argon2id', version: 19, memoryKiB: 262144, iterations: 3, parallelism: 2, outputBytes: 32 })
const base32Alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
const vaultHandlePattern = /^gpqvault:v1:[0-9a-f]{64}$/

function cleanBuffer(value) {
  if (Buffer.isBuffer(value)) value.fill(0)
}

function exactBase64Url(value, length, label) {
  const text = String(value || '')
  if (!/^[A-Za-z0-9_-]+$/.test(text)) throw new Error(`${label} is malformed`)
  const bytes = Buffer.from(text, 'base64url')
  if (bytes.length !== length || bytes.toString('base64url') !== text) {
    cleanBuffer(bytes)
    throw new Error(`${label} is malformed`)
  }
  return bytes
}

function boundedString(value, maximum, label) {
  const text = String(value || '')
  if (!text || Buffer.byteLength(text, 'utf8') > maximum) throw new Error(`${label} is invalid`)
  return text
}

function validatePassword(password) {
  const text = String(password || '')
  const size = Buffer.byteLength(text, 'utf8')
  if (size < 12) throw new Error('The recovery password must contain at least 12 UTF-8 bytes')
  if (size > 1024) throw new Error('The recovery password is too long')
  return text
}

function normalizeKdf(value = {}) {
  if (String(value.name || '') !== 'Argon2id' || Number(value.version) !== 19 || Number(value.outputBytes) !== 32) throw new Error('The recovery kit uses an unsupported password KDF')
  const memoryKiB = Number(value.memoryKiB)
  const iterations = Number(value.iterations)
  const parallelism = Number(value.parallelism)
  if (!Number.isSafeInteger(memoryKiB) || memoryKiB < 65536 || memoryKiB > 524288) throw new Error('The Argon2id memory cost is outside the accepted range')
  if (!Number.isSafeInteger(iterations) || iterations < 2 || iterations > 10) throw new Error('The Argon2id iteration count is outside the accepted range')
  if (!Number.isSafeInteger(parallelism) || parallelism < 1 || parallelism > 8) throw new Error('The Argon2id parallelism is outside the accepted range')
  return { name: 'Argon2id', version: 19, memoryKiB, iterations, parallelism, outputBytes: 32 }
}

function seal(key, plaintext, aad) {
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const tag = cipher.getAuthTag()
  return { nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url') }
}

function open(key, record, aad, maximumCiphertextBytes) {
  let nonce = null
  let ciphertext = null
  let tag = null
  try {
    nonce = exactBase64Url(record?.nonce, 12, 'The AES-GCM nonce')
    tag = exactBase64Url(record?.tag, 16, 'The AES-GCM tag')
    ciphertext = Buffer.from(String(record?.ciphertext || ''), 'base64url')
    if (!ciphertext.length || ciphertext.length > maximumCiphertextBytes || ciphertext.toString('base64url') !== String(record?.ciphertext || '')) throw new Error('The AES-GCM ciphertext is malformed or too large')
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(aad)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } finally {
    cleanBuffer(nonce)
    cleanBuffer(ciphertext)
    cleanBuffer(tag)
  }
}

function canonicalKdf(value) {
  const kdf = normalizeKdf(value)
  const salt = exactBase64Url(value?.salt, 32, 'The Argon2id salt')
  try {
    return { ...kdf, salt: salt.toString('base64url') }
  } finally {
    cleanBuffer(salt)
  }
}

function canonicalHeader(value) {
  const kdf = canonicalKdf(value.kdf)
  const sharing = value.secretSharing?.enabled ? { enabled: true, threshold: 2, total: 3, codeVersion: 2 } : { enabled: false, threshold: 0, total: 0, codeVersion: 0 }
  return Buffer.from(JSON.stringify({
    magic,
    version: 2,
    recoveryId: boundedString(value.recoveryId, 64, 'The recovery identifier'),
    createdAt: boundedString(value.createdAt, 64, 'The recovery creation time'),
    sourceVersion: boundedString(value.sourceVersion, 32, 'The source version'),
    payloadFormat: format,
    kdf,
    secretSharing: sharing,
    payloadCipher: 'AES-256-GCM',
    keyWrapCipher: 'AES-256-GCM'
  }), 'utf8')
}

function passwordWrapAad(recoveryId, kdf) {
  return Buffer.from(JSON.stringify({ magic, version: 2, recoveryId, purpose: 'password-key-wrap', kdf: canonicalKdf(kdf) }), 'utf8')
}

function gfMultiply(left, right) {
  let a = left & 0xff
  let b = right & 0xff
  let result = 0
  while (b) {
    if (b & 1) result ^= a
    const high = a & 0x80
    a = (a << 1) & 0xff
    if (high) a ^= 0x1b
    b >>>= 1
  }
  return result
}

function gfPower(value, exponent) {
  let base = value & 0xff
  let power = exponent
  let result = 1
  while (power > 0) {
    if (power & 1) result = gfMultiply(result, base)
    base = gfMultiply(base, base)
    power >>>= 1
  }
  return result
}

function gfDivide(left, right) {
  if (!right) throw new Error('A recovery-code denominator was zero')
  return gfMultiply(left, gfPower(right, 254))
}

function splitTwoOfThree(secret) {
  if (!Buffer.isBuffer(secret) || secret.length !== 32) throw new Error('The recovery data key is invalid')
  const coefficients = randomBytes(secret.length)
  try {
    return [1, 2, 3].map(x => {
      const share = Buffer.alloc(secret.length)
      for (let index = 0; index < secret.length; index += 1) share[index] = secret[index] ^ gfMultiply(coefficients[index], x)
      return { x, share }
    })
  } finally {
    cleanBuffer(coefficients)
  }
}

function combineTwoShares(left, right) {
  if (!left || !right || left.x === right.x || ![1, 2, 3].includes(left.x) || ![1, 2, 3].includes(right.x) || !Buffer.isBuffer(left.share) || !Buffer.isBuffer(right.share) || left.share.length !== 32 || right.share.length !== 32) throw new Error('Two different valid recovery codes are required')
  const denominator = left.x ^ right.x
  const leftWeight = gfDivide(right.x, denominator)
  const rightWeight = gfDivide(left.x, denominator)
  const secret = Buffer.alloc(32)
  for (let index = 0; index < secret.length; index += 1) secret[index] = gfMultiply(left.share[index], leftWeight) ^ gfMultiply(right.share[index], rightWeight)
  return secret
}

function base32Encode(value) {
  let bits = 0
  let accumulator = 0
  let output = ''
  for (const byte of value) {
    accumulator = (accumulator << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      output += base32Alphabet[(accumulator >>> bits) & 31]
    }
  }
  if (bits) output += base32Alphabet[(accumulator << (5 - bits)) & 31]
  return output
}

function base32Decode(value) {
  const text = String(value || '').toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1')
  if (!text || /[^0-9A-HJKMNP-TV-Z]/.test(text)) throw new Error('A recovery code contains invalid characters')
  let bits = 0
  let accumulator = 0
  const output = []
  for (const character of text) {
    accumulator = (accumulator << 5) | base32Alphabet.indexOf(character)
    bits += 5
    if (bits >= 8) {
      bits -= 8
      output.push((accumulator >>> bits) & 0xff)
    }
  }
  return Buffer.from(output)
}

function grouped(value, size = 5) {
  return value.match(new RegExp(`.{1,${size}}`, 'g'))?.join('-') || value
}

function encodeRecoveryCode(recoveryIdBytes, x, share) {
  const body = Buffer.concat([Buffer.from([2]), recoveryIdBytes, Buffer.from([x]), share])
  const checksum = createHash('sha256').update('GooglePQShare/recovery-code/v2').update(body).digest().subarray(0, 5)
  const encoded = base32Encode(Buffer.concat([body, checksum]))
  cleanBuffer(body)
  cleanBuffer(checksum)
  return `GPQR2-${grouped(encoded)}`
}

function decodeRecoveryCode(value) {
  const normalized = String(value || '').trim()
  if (!normalized.toUpperCase().startsWith('GPQR2-')) throw new Error('A recovery code does not use the GPQR2 format')
  const decoded = base32Decode(normalized.slice(6))
  if (decoded.length !== 55 || decoded[0] !== 2 || ![1, 2, 3].includes(decoded[17])) {
    cleanBuffer(decoded)
    throw new Error('A recovery code has an invalid length or version')
  }
  const body = Buffer.from(decoded.subarray(0, 50))
  const expected = createHash('sha256').update('GooglePQShare/recovery-code/v2').update(body).digest().subarray(0, 5)
  const actual = decoded.subarray(50)
  let difference = 0
  for (let index = 0; index < expected.length; index += 1) difference |= expected[index] ^ actual[index]
  cleanBuffer(decoded)
  cleanBuffer(expected)
  if (difference) {
    cleanBuffer(body)
    throw new Error('A recovery code checksum is invalid')
  }
  const recoveryIdBytes = Buffer.from(body.subarray(1, 17))
  const x = body[17]
  const share = Buffer.from(body.subarray(18, 50))
  cleanBuffer(body)
  return { recoveryIdBytes, x, share }
}

function validatePayload(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value.format !== format || Number(value.version) !== 2) throw new Error('The decrypted recovery payload has an unsupported format')
  if (!value.exclusions || value.exclusions.volatileHistory !== true || value.exclusions.chatMessages !== true || value.exclusions.files !== true || value.exclusions.transferQueue !== true || value.exclusions.deletionLedger !== true || value.exclusions.diagnostics !== true) throw new Error('The recovery payload does not prove exclusion of volatile or delivery data')
  if (!value.nativeIdentity || typeof value.nativeIdentity !== 'object' || !Array.isArray(value.contacts) || !Array.isArray(value.groups) || value.contacts.length > 2048 || value.groups.length > 256) throw new Error('The recovery payload is incomplete or exceeds the supported limits')
  return value
}

export async function createRecoveryKit(payload, password, options = {}) {
  const deriveKey = options.deriveKey
  if (typeof deriveKey !== 'function') throw new Error('Argon2id is unavailable')
  const passwordText = validatePassword(password)
  const createdAt = new Date().toISOString()
  const recoveryIdBytes = randomBytes(16)
  const recoveryId = recoveryIdBytes.toString('base64url')
  const salt = randomBytes(32)
  const dataKey = randomBytes(32)
  const kdf = normalizeKdf(options.kdf || defaultKdf)
  const envelope = {
    magic,
    version: 2,
    recoveryId,
    createdAt,
    sourceVersion: boundedString(options.sourceVersion || 'unknown', 32, 'The source version'),
    payloadFormat: format,
    kdf: { ...kdf, salt: salt.toString('base64url') },
    secretSharing: options.includeRecoveryCodes ? { enabled: true, threshold: 2, total: 3, codeVersion: 2 } : { enabled: false, threshold: 0, total: 0, codeVersion: 0 },
    passwordWrap: null,
    payload: null
  }
  let passwordKey = null
  let recoveryHandle = ''
  let clear = null
  let header = null
  let wrapAad = null
  let shares = []
  try {
    passwordKey = await deriveKey(passwordText, { ...kdf, salt: salt.toString('base64url') })
    if (!vaultHandlePattern.test(String(passwordKey || ''))) throw new Error('Argon2id did not return an opaque native recovery handle')
    if (typeof options.wrapRecoveryRecord !== 'function') throw new Error('Native recovery-record wrapping is unavailable')
    if (typeof options.createRecoveryHandle !== 'function' || typeof options.destroyRecoveryHandle !== 'function') throw new Error('Native recovery-handle management is unavailable')
    recoveryHandle = await options.createRecoveryHandle(dataKey, { recoveryId, createdAt: Date.parse(createdAt) })
    if (!vaultHandlePattern.test(String(recoveryHandle || ''))) throw new Error('The native vault did not create a recovery-record handle')
    const wrapped = await options.wrapRecoveryRecord(passwordKey, dataKey, { recoveryId, format: 'GPQ-Recovery/2', createdAt: Date.parse(createdAt), recordType: 'vault-capabilities' })
    envelope.passwordWrap = { cipher: 'AES-256-GCM-NATIVE-VAULT', nonce: String(wrapped.nonce || ''), ciphertext: String(wrapped.ciphertext || ''), tag: String(wrapped.tag || '') }
    header = canonicalHeader(envelope)
    const resolvedPayload = typeof payload === 'function' ? await payload({ recoveryHandle, recoveryId, createdAt }) : payload
    clear = Buffer.from(JSON.stringify({ ...resolvedPayload, format, version: 2, recoveryId, createdAt, exclusions: { volatileHistory: true, chatMessages: true, files: true, transferQueue: true, deletionLedger: true, diagnostics: true } }), 'utf8')
    if (clear.length > maximumPayloadBytes) throw new Error('The recovery payload is too large')
    envelope.payload = { cipher: 'AES-256-GCM', ...seal(dataKey, clear, header) }
    const recoveryCodes = []
    if (envelope.secretSharing.enabled) {
      shares = splitTwoOfThree(dataKey)
      for (const item of shares) recoveryCodes.push(encodeRecoveryCode(recoveryIdBytes, item.x, item.share))
    }
    const serialized = JSON.stringify(envelope, null, 2)
    if (Buffer.byteLength(serialized, 'utf8') > maximumEnvelopeBytes) throw new Error('The recovery kit is too large')
    return { serialized, recoveryId, createdAt, recoveryCodes, metadata: inspectRecoveryKit(serialized) }
  } finally {
    if (recoveryHandle && typeof options.destroyRecoveryHandle === 'function') await options.destroyRecoveryHandle(recoveryHandle).catch(() => {})
    if (vaultHandlePattern.test(String(passwordKey || '')) && typeof options.destroyRecoveryHandle === 'function') await options.destroyRecoveryHandle(passwordKey).catch(() => {})
    cleanBuffer(recoveryIdBytes)
    cleanBuffer(salt)
    cleanBuffer(dataKey)
    cleanBuffer(passwordKey)
    cleanBuffer(clear)
    cleanBuffer(header)
    cleanBuffer(wrapAad)
    for (const item of shares) cleanBuffer(item.share)
  }
}

export function inspectRecoveryKit(serialized) {
  const text = typeof serialized === 'string' ? serialized : Buffer.isBuffer(serialized) ? serialized.toString('utf8') : ''
  if (!text || Buffer.byteLength(text, 'utf8') > maximumEnvelopeBytes) throw new Error('The recovery kit is empty or too large')
  let envelope
  try { envelope = JSON.parse(text) } catch { throw new Error('The recovery kit is not valid JSON') }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || envelope.magic !== magic || Number(envelope.version) !== 2 || envelope.payloadFormat !== format) throw new Error('The file is not a supported Ocra recovery kit')
  const kdf = normalizeKdf(envelope.kdf)
  const salt = exactBase64Url(envelope.kdf?.salt, 32, 'The Argon2id salt')
  const recoveryIdBytes = exactBase64Url(envelope.recoveryId, 16, 'The recovery identifier')
  cleanBuffer(salt)
  cleanBuffer(recoveryIdBytes)
  canonicalHeader(envelope).fill(0)
  return {
    magic,
    version: 2,
    recoveryId: envelope.recoveryId,
    createdAt: boundedString(envelope.createdAt, 64, 'The recovery creation time'),
    sourceVersion: boundedString(envelope.sourceVersion, 32, 'The source version'),
    kdf,
    recoveryCodesEnabled: Boolean(envelope.secretSharing?.enabled),
    threshold: envelope.secretSharing?.enabled ? 2 : 0,
    totalCodes: envelope.secretSharing?.enabled ? 3 : 0
  }
}

export async function openRecoveryKit(serialized, credentials = {}, options = {}) {
  const metadata = inspectRecoveryKit(serialized)
  const envelope = JSON.parse(typeof serialized === 'string' ? serialized : serialized.toString('utf8'))
  let dataKey = null
  let passwordKey = null
  let recoveryHandle = ''
  let clear = null
  let header = null
  let wrapAad = null
  const decodedCodes = []
  try {
    const codes = Array.isArray(credentials.recoveryCodes) ? credentials.recoveryCodes.map(value => String(value || '').trim()).filter(Boolean) : String(credentials.recoveryCodes || '').split(/\r?\n/).map(value => value.trim()).filter(Boolean)
    if (codes.length > 0 && codes.length < 2) throw new Error('Provide two different recovery codes belonging to this recovery kit')
    if (codes.length >= 2) {
      if (!metadata.recoveryCodesEnabled) throw new Error('This recovery kit was not created with recovery codes')
      for (const code of codes.slice(0, 3)) decodedCodes.push(decodeRecoveryCode(code))
      const matching = decodedCodes.filter(item => item.recoveryIdBytes.toString('base64url') === metadata.recoveryId)
      const unique = []
      for (const item of matching) if (!unique.some(existing => existing.x === item.x)) unique.push(item)
      if (unique.length < 2) throw new Error('Provide two different recovery codes belonging to this recovery kit')
      dataKey = combineTwoShares(unique[0], unique[1])
    } else {
      const deriveKey = options.deriveKey
      if (typeof deriveKey !== 'function') throw new Error('Argon2id is unavailable')
      const password = validatePassword(credentials.password)
      passwordKey = await deriveKey(password, envelope.kdf)
      if (!vaultHandlePattern.test(String(passwordKey || ''))) throw new Error('Argon2id did not return an opaque native recovery handle')
      if (envelope.passwordWrap?.cipher === 'AES-256-GCM-NATIVE-VAULT') {
        if (typeof options.openRecoveryRecord !== 'function') throw new Error('Native recovery-record opening is unavailable')
        dataKey = await options.openRecoveryRecord(passwordKey, envelope.passwordWrap, { recoveryId: metadata.recoveryId, format: 'GPQ-Recovery/2', createdAt: Date.parse(metadata.createdAt), recordType: 'vault-capabilities' })
      } else {
        if (typeof options.openLegacyRecoveryRecord !== 'function') throw new Error('Legacy recovery-record opening is unavailable')
        wrapAad = passwordWrapAad(metadata.recoveryId, envelope.kdf)
        dataKey = await options.openLegacyRecoveryRecord(passwordKey, envelope.passwordWrap, wrapAad)
      }
      if (!Buffer.isBuffer(dataKey) || dataKey.length !== 32) throw new Error('The wrapped recovery data key is invalid')
    }
    header = canonicalHeader(envelope)
    clear = open(dataKey, envelope.payload, header, maximumPayloadBytes)
    let payload
    try { payload = JSON.parse(clear.toString('utf8')) } catch { throw new Error('The decrypted recovery payload is malformed') }
    validatePayload(payload)
    if (payload.recoveryId !== metadata.recoveryId) throw new Error('The recovery payload identifier does not match its envelope')
    if (typeof options.createRecoveryHandle === 'function') {
      if (typeof options.destroyRecoveryHandle !== 'function') throw new Error('Native recovery-handle cleanup is unavailable')
      recoveryHandle = await options.createRecoveryHandle(dataKey, { recoveryId: metadata.recoveryId, createdAt: Date.parse(metadata.createdAt) })
      if (!vaultHandlePattern.test(String(recoveryHandle || ''))) throw new Error('The native vault did not recreate the recovery-record handle')
    }
    const processedPayload = typeof options.processPayload === 'function' ? await options.processPayload(payload, { recoveryHandle, metadata }) : payload
    validatePayload(processedPayload)
    return { metadata, payload: processedPayload }
  } catch (error) {
    if (/authenticate data|Unsupported state|bad decrypt/i.test(String(error?.message || ''))) throw new Error('The recovery password or recovery codes are incorrect, or the kit was modified')
    throw error
  } finally {
    if (recoveryHandle && typeof options.destroyRecoveryHandle === 'function') await options.destroyRecoveryHandle(recoveryHandle).catch(() => {})
    if (vaultHandlePattern.test(String(passwordKey || '')) && typeof options.destroyRecoveryHandle === 'function') await options.destroyRecoveryHandle(passwordKey).catch(() => {})
    cleanBuffer(dataKey)
    cleanBuffer(passwordKey)
    cleanBuffer(clear)
    cleanBuffer(header)
    cleanBuffer(wrapAad)
    for (const item of decodedCodes) {
      cleanBuffer(item.recoveryIdBytes)
      cleanBuffer(item.share)
    }
  }
}

export function formatPrintableRecoveryCodes(value = {}) {
  const recoveryId = boundedString(value.recoveryId, 64, 'The recovery identifier')
  const recoveryIdBytes = exactBase64Url(recoveryId, 16, 'The recovery identifier')
  const codes = Array.isArray(value.codes) ? value.codes.map(code => String(code || '').trim()).filter(Boolean) : []
  const decoded = []
  try {
    if (codes.length !== 3) throw new Error('Exactly three GPQR2 recovery codes are required')
    for (const code of codes) decoded.push(decodeRecoveryCode(code))
    if (decoded.some(item => item.recoveryIdBytes.toString('base64url') !== recoveryId) || new Set(decoded.map(item => item.x)).size !== 3) throw new Error('The three recovery codes must be unique and belong to the specified kit')
  } finally {
    cleanBuffer(recoveryIdBytes)
    for (const item of decoded) {
      cleanBuffer(item.recoveryIdBytes)
      cleanBuffer(item.share)
    }
  }
  return [
    'Ocra 2-of-3 Recovery Codes',
    '',
    `Recovery kit ID: ${recoveryId}`,
    `Generated: ${boundedString(value.createdAt || new Date().toISOString(), 64, 'The creation time')}`,
    '',
    'Any two different codes can unlock the matching recovery kit without its password.',
    'Store each code in a different secure physical location. Never store two codes beside the recovery-kit file.',
    '',
    ...codes.flatMap((code, index) => [`Code ${index + 1}:`, code, '']),
    'These codes do not contain chat history, transferred files, diagnostics, deletion records, or transfer queues.',
    ''
  ].join('\n')
}

export const recoveryKitConstants = Object.freeze({ magic, format, maximumEnvelopeBytes, maximumPayloadBytes, defaultKdf })
