import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const recordMagic = Buffer.from('GHP2')
const batchMagic = Buffer.from('GHB2')
const recordHeaderBytes = 52
const batchHeaderBytes = 32
const participantDomain = 'GooglePQShare/HighPrivacyRelay/Participant/v2'
const coverDomain = 'GooglePQShare/HighPrivacyRelay/Cover/v2'
const recordSizes = new Set([65536, 262144, 1048576])
const intervals = new Set([50, 100, 250, 500])

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value)
  if (!Number.isSafeInteger(number)) return fallback
  return Math.min(maximum, Math.max(minimum, number))
}

function buffer(value) {
  if (Buffer.isBuffer(value)) return value
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength)
  if (value instanceof ArrayBuffer) return Buffer.from(value)
  return Buffer.from(value || [])
}

function shuffle(values) {
  const output = [...values]
  for (let index = output.length - 1; index > 0; index -= 1) {
    const swap = randomBytes(4).readUInt32BE(0) % (index + 1)
    const prior = output[index]
    output[index] = output[swap]
    output[swap] = prior
  }
  return output
}

export function deriveRelayCoverKey(accessToken, roomId) {
  const token = Buffer.from(String(accessToken || ''), 'base64url')
  if (token.length !== 32 || token.toString('base64url') !== accessToken) {
    token.fill(0)
    throw new Error('The high-privacy relay room capability is invalid')
  }
  try {
    return createHmac('sha256', token).update(`${coverDomain}\0${String(roomId || '')}`, 'utf8').digest()
  } finally {
    token.fill(0)
  }
}

export function participantCapability(accessToken, roomId, clientId, activationEpoch, relayMode, role) {
  const token = Buffer.from(String(accessToken || ''), 'base64url')
  if (token.length !== 32 || token.toString('base64url') !== accessToken) {
    token.fill(0)
    throw new Error('The high-privacy relay room capability is invalid')
  }
  try {
    return createHmac('sha256', token)
      .update(`${participantDomain}\0${String(roomId || '')}\0${String(clientId || '')}\0${Number(activationEpoch || 0)}\0${String(relayMode || '')}\0${String(role || '')}`, 'utf8')
      .digest('base64url')
  } finally {
    token.fill(0)
  }
}

export function verifyParticipantCapability(value = {}) {
  let expected
  let provided
  try {
    expected = Buffer.from(participantCapability(value.accessToken, value.roomId, value.clientId, value.activationEpoch, value.relayMode, value.role), 'base64url')
    provided = Buffer.from(String(value.capability || ''), 'base64url')
    return provided.length === expected.length && timingSafeEqual(provided, expected)
  } catch {
    return false
  } finally {
    expected?.fill(0)
    provided?.fill(0)
  }
}

export function parseHighPrivacyRecord(value, expectedRecordBytes = 0) {
  const record = buffer(value)
  if (!recordSizes.has(record.length) || (expectedRecordBytes && record.length !== expectedRecordBytes) || !record.subarray(0, 4).equals(recordMagic) || record[4] !== 2) throw new Error('The high-privacy relay record is invalid')
  return Object.freeze({
    record,
    epoch: record.readUInt32BE(8),
    sequence: record.readUInt32BE(12),
    identifierEpoch: record.readUInt32BE(16),
  })
}

export function createAuthenticatedRelayCover(options = {}) {
  const recordBytes = Number(options.recordBytes || 0)
  const coverKey = buffer(options.coverKey)
  if (!recordSizes.has(recordBytes) || coverKey.length !== 32) throw new Error('The high-privacy relay cover configuration is invalid')
  const record = randomBytes(recordBytes)
  recordMagic.copy(record, 0)
  record[4] = 2
  record.writeUInt32BE(Number(options.epoch || 0) >>> 0, 8)
  record.writeUInt32BE(randomBytes(4).readUInt32BE(0), 12)
  record.writeUInt32BE(Number(options.identifierEpoch || 0) >>> 0, 16)
  const macOffset = record.length - 32
  const mac = createHmac('sha256', coverKey).update(record.subarray(0, macOffset)).digest()
  mac.copy(record, macOffset)
  mac.fill(0)
  return record
}

export function isAuthenticatedRelayCover(value, coverKeyValue) {
  const record = buffer(value)
  const coverKey = buffer(coverKeyValue)
  if (!recordSizes.has(record.length) || coverKey.length !== 32) return false
  const macOffset = record.length - 32
  const calculated = createHmac('sha256', coverKey).update(record.subarray(0, macOffset)).digest()
  const valid = timingSafeEqual(calculated, record.subarray(macOffset))
  calculated.fill(0)
  return valid
}

export function encodeHighPrivacyBatch(options = {}) {
  const records = Array.isArray(options.records) ? options.records.map(buffer) : []
  const slots = boundedInteger(options.slots, 2, 16, records.length)
  const recordBytes = Number(options.recordBytes || records[0]?.length || 0)
  const intervalMs = Number(options.intervalMs || 0)
  if (!recordSizes.has(recordBytes) || !intervals.has(intervalMs) || records.length !== slots || records.some(record => record.length !== recordBytes)) throw new Error('The high-privacy relay batch dimensions are invalid')
  const output = randomBytes(batchHeaderBytes + slots * recordBytes)
  batchMagic.copy(output, 0)
  output[4] = 2
  output[5] = boundedInteger(options.pass, 1, 2, 1)
  output.writeUInt16BE(slots, 6)
  output.writeUInt32BE(recordBytes, 8)
  output.writeUInt32BE(Number(options.epoch || 0) >>> 0, 12)
  output.writeUInt32BE(intervalMs, 16)
  output.writeUInt32BE(Number(options.identifierEpoch || 0) >>> 0, 20)
  records.forEach((record, index) => record.copy(output, batchHeaderBytes + index * recordBytes))
  return output
}

export function decodeHighPrivacyBatch(value, expected = {}) {
  const batch = buffer(value)
  if (batch.length < batchHeaderBytes || !batch.subarray(0, 4).equals(batchMagic) || batch[4] !== 2) throw new Error('The high-privacy relay batch header is invalid')
  const pass = batch[5]
  const slots = batch.readUInt16BE(6)
  const recordBytes = batch.readUInt32BE(8)
  const epoch = batch.readUInt32BE(12)
  const intervalMs = batch.readUInt32BE(16)
  const identifierEpoch = batch.readUInt32BE(20)
  if (![1, 2].includes(pass) || slots < 2 || slots > 16 || !recordSizes.has(recordBytes) || !intervals.has(intervalMs) || batch.length !== batchHeaderBytes + slots * recordBytes) throw new Error('The high-privacy relay batch dimensions are invalid')
  if (expected.slots && slots !== expected.slots) throw new Error('The high-privacy relay batch slot count changed')
  if (expected.recordBytes && recordBytes !== expected.recordBytes) throw new Error('The high-privacy relay record size changed')
  if (expected.intervalMs && intervalMs !== expected.intervalMs) throw new Error('The high-privacy relay interval changed')
  const records = []
  for (let index = 0; index < slots; index += 1) records.push(Buffer.from(batch.subarray(batchHeaderBytes + index * recordBytes, batchHeaderBytes + (index + 1) * recordBytes)))
  return Object.freeze({ batch, pass, slots, recordBytes, epoch, intervalMs, identifierEpoch, records: Object.freeze(records) })
}

export function reshuffleHighPrivacyBatch(value, expected = {}) {
  const decoded = decodeHighPrivacyBatch(value, expected)
  return encodeHighPrivacyBatch({
    pass: 2,
    slots: decoded.slots,
    recordBytes: decoded.recordBytes,
    epoch: decoded.epoch,
    intervalMs: decoded.intervalMs,
    identifierEpoch: decoded.identifierEpoch,
    records: shuffle(decoded.records),
  })
}

export const highPrivacyRelayConstants = Object.freeze({
  protocol: 'GPQ-HighPrivacyRelay/2',
  recordMagic: 'GHP2',
  batchMagic: 'GHB2',
  recordHeaderBytes,
  batchHeaderBytes,
  maximumBatchBytes: batchHeaderBytes + 16 * 1048576,
  recordSizes: Object.freeze([...recordSizes]),
  intervals: Object.freeze([...intervals]),
})

export const highPrivacyRelayTestHooks = Object.freeze({ buffer, shuffle })
