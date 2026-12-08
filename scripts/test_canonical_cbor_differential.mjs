import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { decodeCanonicalCbor, encodeCanonicalCbor, encodeProtocolMessage } from '../electron/protocolSerialization.mjs'
import { decodeCanonicalCborBrowser, encodeBrowserProtocolMessage, encodeCanonicalCborBrowser } from '../ui/src/browserProtocolSerialization.js'
import { DeterministicRandom } from './adversarial/prng.mjs'
import { metadataForFixture, protocolFixtures } from './protocol_fixtures.mjs'

if (!globalThis.crypto) globalThis.crypto = webcrypto
const rng = new DeterministicRandom(0xcb0f7130)

function randomScalar() {
  return rng.pick([
    null,
    rng.boolean(),
    rng.integer(-1_000_000, 1_000_000),
    rng.ascii(rng.integer(0, 48)),
    rng.bytes(rng.integer(0, 64))
  ])
}

function randomValue(depth = 0) {
  if (depth >= 5 || rng.integer(0, 3) === 0) return randomScalar()
  if (rng.boolean()) return Array.from({ length: rng.integer(0, 6) }, () => randomValue(depth + 1))
  const output = {}
  const count = rng.integer(0, 6)
  for (let index = 0; index < count; index += 1) output[`k${index}_${rng.ascii(4)}`] = randomValue(depth + 1)
  return output
}

function normalize(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return { $bytes: Buffer.from(value).toString('hex') }
  if (Array.isArray(value)) return value.map(normalize)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, normalize(item)]))
  return value
}

let values = 0
for (let index = 0; index < 3000; index += 1) {
  const value = randomValue()
  const nodeBytes = encodeCanonicalCbor(value)
  const browserBytes = Buffer.from(encodeCanonicalCborBrowser(value))
  assert.equal(browserBytes.toString('hex'), nodeBytes.toString('hex'))
  assert.deepEqual(normalize(decodeCanonicalCbor(nodeBytes)), normalize(value))
  assert.deepEqual(normalize(decodeCanonicalCborBrowser(browserBytes)), normalize(value))
  const reordered = value && !Array.isArray(value) && typeof value === 'object' && !Buffer.isBuffer(value) ? Object.fromEntries(Object.entries(value).reverse()) : value
  assert.equal(encodeCanonicalCbor(reordered).toString('hex'), nodeBytes.toString('hex'))
  values += 1
}

const nonCanonical = [
  Buffer.from('1817', 'hex'),
  Buffer.from('190017', 'hex'),
  Buffer.from('a2616202616101', 'hex'),
  Buffer.from('bf616101ff', 'hex'),
  Buffer.from('c001', 'hex'),
  Buffer.from('f93c00', 'hex')
]
for (const bytes of nonCanonical) {
  assert.throws(() => decodeCanonicalCbor(bytes))
  assert.throws(() => decodeCanonicalCborBrowser(bytes))
}

let protocols = 0
for (const [name, body] of Object.entries(protocolFixtures)) {
  const metadata = metadataForFixture(name, body)
  const nodePacket = encodeProtocolMessage(name, body, metadata)
  let browserPacket
  try {
    browserPacket = Buffer.from(await encodeBrowserProtocolMessage(name, body, metadata))
  } catch (error) {
    if (String(error?.message || error) === 'Invalid protocol body') continue
    throw error
  }
  assert.equal(browserPacket.toString('hex'), nodePacket.toString('hex'), `${name} differed between Node and browser codecs`)
  protocols += 1
}
assert.ok(protocols >= 2)

process.stdout.write(`canonical CBOR differential tests passed (${values} generated values, ${protocols} shared protocol messages)\n`)
