import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n
const G = {
  x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
  y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n
}

function mod(value, modulus = P) {
  const result = value % modulus
  return result >= 0n ? result : result + modulus
}

function powMod(base, exponent, modulus = P) {
  let result = 1n
  let factor = mod(base, modulus)
  let power = exponent
  while (power > 0n) {
    if (power & 1n) result = mod(result * factor, modulus)
    factor = mod(factor * factor, modulus)
    power >>= 1n
  }
  return result
}

function invert(value, modulus = P) {
  if (mod(value, modulus) === 0n) throw new Error('Cannot invert zero')
  return powMod(value, modulus - 2n, modulus)
}

function pointAdd(left, right) {
  if (!left) return right
  if (!right) return left
  if (left.x === right.x) {
    if (mod(left.y + right.y) === 0n) return null
    const slope = mod((3n * left.x * left.x) * invert(2n * left.y))
    const x = mod(slope * slope - 2n * left.x)
    return { x, y: mod(slope * (left.x - x) - left.y) }
  }
  const slope = mod((right.y - left.y) * invert(right.x - left.x))
  const x = mod(slope * slope - left.x - right.x)
  return { x, y: mod(slope * (left.x - x) - left.y) }
}

function jacobianDouble(point) {
  if (!point || point.z === 0n || point.y === 0n) return { x: 0n, y: 1n, z: 0n }
  const xx = mod(point.x * point.x)
  const yy = mod(point.y * point.y)
  const yyyy = mod(yy * yy)
  const s = mod(2n * (mod((point.x + yy) * (point.x + yy)) - xx - yyyy))
  const m = mod(3n * xx)
  const x = mod(m * m - 2n * s)
  const y = mod(m * (s - x) - 8n * yyyy)
  const z = mod(2n * point.y * point.z)
  return { x, y, z }
}

function jacobianAdd(left, right) {
  if (!left || left.z === 0n) return right
  if (!right || right.z === 0n) return left
  const z1z1 = mod(left.z * left.z)
  const z2z2 = mod(right.z * right.z)
  const u1 = mod(left.x * z2z2)
  const u2 = mod(right.x * z1z1)
  const s1 = mod(left.y * right.z * z2z2)
  const s2 = mod(right.y * left.z * z1z1)
  if (u1 === u2) return s1 === s2 ? jacobianDouble(left) : { x: 0n, y: 1n, z: 0n }
  const h = mod(u2 - u1)
  const i = mod((2n * h) * (2n * h))
  const j = mod(h * i)
  const r = mod(2n * (s2 - s1))
  const v = mod(u1 * i)
  const x = mod(r * r - j - 2n * v)
  const y = mod(r * (v - x) - 2n * s1 * j)
  const z = mod((mod((left.z + right.z) * (left.z + right.z)) - z1z1 - z2z2) * h)
  return { x, y, z }
}

function jacobianToAffine(point) {
  if (!point || point.z === 0n) return null
  const inverseZ = invert(point.z)
  const inverseZ2 = mod(inverseZ * inverseZ)
  return {
    x: mod(point.x * inverseZ2),
    y: mod(point.y * inverseZ2 * inverseZ)
  }
}

function pointMultiply(scalar, point = G) {
  let amount = mod(scalar, N)
  if (amount === 0n || !point) return null
  let result = { x: 0n, y: 1n, z: 0n }
  let addend = { x: point.x, y: point.y, z: 1n }
  while (amount > 0n) {
    if (amount & 1n) result = jacobianAdd(result, addend)
    addend = jacobianDouble(addend)
    amount >>= 1n
  }
  return jacobianToAffine(result)
}

function bytesToNumber(bytes) {
  return BigInt(`0x${Buffer.from(bytes).toString('hex') || '0'}`)
}

function numberToBytes(value, size = 32) {
  const hex = value.toString(16).padStart(size * 2, '0')
  return Buffer.from(hex, 'hex')
}

function sha256(...parts) {
  const hash = createHash('sha256')
  for (const part of parts) hash.update(part)
  return hash.digest()
}

function taggedHash(tag, ...parts) {
  const tagHash = sha256(Buffer.from(tag, 'utf8'))
  return sha256(tagHash, tagHash, ...parts)
}

function liftX(x) {
  if (x < 0n || x >= P) return null
  const ySquared = mod(x * x * x + 7n)
  let y = powMod(ySquared, (P + 1n) / 4n)
  if (mod(y * y) !== ySquared) return null
  if (y & 1n) y = P - y
  return { x, y }
}

function normalizePrivateKey(value) {
  const bytes = Buffer.isBuffer(value) ? Buffer.from(value) : Buffer.from(String(value || ''), 'hex')
  if (bytes.length !== 32) throw new Error('Nostr private key must contain 32 bytes')
  const scalar = bytesToNumber(bytes)
  if (scalar <= 0n || scalar >= N) throw new Error('Nostr private key is outside the secp256k1 range')
  return { bytes, scalar }
}



function hkdfExtract(salt, ikm) {
  return createHmac('sha256', salt).update(ikm).digest()
}

function hkdfExpand(prk, info, length) {
  if (!Number.isInteger(length) || length < 1 || length > 255 * 32) throw new Error('HKDF output length is invalid')
  const chunks = []
  let previous = Buffer.alloc(0)
  let counter = 1
  let total = 0
  try {
    while (total < length) {
      const block = createHmac('sha256', prk).update(previous).update(info).update(Buffer.from([counter])).digest()
      chunks.push(block)
      previous = block
      total += block.length
      counter += 1
    }
    const output = Buffer.concat(chunks, total).subarray(0, length)
    return Buffer.from(output)
  } finally {
    for (const chunk of chunks) chunk.fill(0)
  }
}

function nip44ConversationKey(privateKey, publicKeyValue) {
  const { scalar } = normalizePrivateKey(privateKey)
  const publicKey = Buffer.isBuffer(publicKeyValue) ? Buffer.from(publicKeyValue) : Buffer.from(String(publicKeyValue || ''), 'hex')
  if (publicKey.length !== 32) throw new Error('NIP-44 public key must contain 32 bytes')
  const point = liftX(bytesToNumber(publicKey))
  if (!point) throw new Error('NIP-44 public key is not a valid secp256k1 x-coordinate')
  const sharedPoint = pointMultiply(scalar, point)
  if (!sharedPoint) throw new Error('NIP-44 ECDH produced the point at infinity')
  const sharedX = numberToBytes(sharedPoint.x)
  const salt = Buffer.from('nip44-v2', 'utf8')
  try {
    return hkdfExtract(salt, sharedX)
  } finally {
    publicKey.fill(0)
    sharedX.fill(0)
    salt.fill(0)
  }
}

function nip44PaddedLength(length) {
  if (!Number.isSafeInteger(length) || length < 1 || length > 0xffffffff) throw new Error('NIP-44 plaintext length is invalid')
  if (length <= 32) return 32
  const nextPower = 2 ** Math.floor(Math.log2(length - 1) + 1)
  const chunk = nextPower <= 256 ? 32 : nextPower / 8
  return chunk * (Math.floor((length - 1) / chunk) + 1)
}

function nip44Pad(plaintext) {
  const clear = Buffer.isBuffer(plaintext) ? Buffer.from(plaintext) : Buffer.from(String(plaintext || ''), 'utf8')
  if (!clear.length || clear.length > 4 * 1024 * 1024) {
    clear.fill(0)
    throw new Error('NIP-44 plaintext must contain between 1 byte and 4 MiB')
  }
  const prefixLength = clear.length < 65536 ? 2 : 6
  const paddedLength = nip44PaddedLength(clear.length)
  const output = Buffer.alloc(prefixLength + paddedLength)
  if (prefixLength === 2) output.writeUInt16BE(clear.length, 0)
  else { output.writeUInt16BE(0, 0); output.writeUInt32BE(clear.length, 2) }
  clear.copy(output, prefixLength)
  clear.fill(0)
  return output
}

function nip44Unpad(padded) {
  if (!Buffer.isBuffer(padded) || padded.length < 34) throw new Error('NIP-44 padded plaintext is malformed')
  const shortLength = padded.readUInt16BE(0)
  const prefixLength = shortLength === 0 ? 6 : 2
  const length = shortLength === 0 ? padded.readUInt32BE(2) : shortLength
  if (length < 1 || length > 4 * 1024 * 1024 || prefixLength + nip44PaddedLength(length) !== padded.length || prefixLength + length > padded.length) throw new Error('NIP-44 padding is invalid')
  for (let index = prefixLength + length; index < padded.length; index += 1) if (padded[index] !== 0) throw new Error('NIP-44 padding contains non-zero bytes')
  return Buffer.from(padded.subarray(prefixLength, prefixLength + length))
}

function nip44MessageKeys(conversationKey, nonce) {
  if (!Buffer.isBuffer(conversationKey) || conversationKey.length !== 32 || !Buffer.isBuffer(nonce) || nonce.length !== 32) throw new Error('NIP-44 key material is invalid')
  const expanded = hkdfExpand(conversationKey, nonce, 76)
  return {
    chachaKey: Buffer.from(expanded.subarray(0, 32)),
    chachaNonce: Buffer.from(expanded.subarray(32, 44)),
    hmacKey: Buffer.from(expanded.subarray(44, 76)),
    expanded
  }
}

function chacha20Crypt(key, nonce12, input) {
  const iv = Buffer.alloc(16)
  nonce12.copy(iv, 4)
  try {
    const cipher = createCipheriv('chacha20', key, iv)
    return Buffer.concat([cipher.update(input), cipher.final()])
  } finally { iv.fill(0) }
}

export function nip44Encrypt(plaintext, privateKey, recipientPublicKey, nonceValue = randomBytes(32)) {
  const nonce = Buffer.isBuffer(nonceValue) ? Buffer.from(nonceValue) : Buffer.from(String(nonceValue || ''), 'hex')
  if (nonce.length !== 32) throw new Error('NIP-44 nonce must contain 32 bytes')
  const conversationKey = nip44ConversationKey(privateKey, recipientPublicKey)
  const padded = nip44Pad(plaintext)
  const keys = nip44MessageKeys(conversationKey, nonce)
  let ciphertext = null
  let mac = null
  try {
    ciphertext = chacha20Crypt(keys.chachaKey, keys.chachaNonce, padded)
    mac = createHmac('sha256', keys.hmacKey).update(nonce).update(ciphertext).digest()
    return Buffer.concat([Buffer.from([2]), nonce, ciphertext, mac]).toString('base64')
  } finally {
    nonce.fill(0)
    conversationKey.fill(0)
    padded.fill(0)
    keys.chachaKey.fill(0)
    keys.chachaNonce.fill(0)
    keys.hmacKey.fill(0)
    keys.expanded.fill(0)
    ciphertext?.fill(0)
    mac?.fill(0)
  }
}

export function nip44Decrypt(payloadValue, privateKey, senderPublicKey) {
  const payload = String(payloadValue || '')
  if (!payload || payload[0] === '#' || payload.length < 132 || payload.length > 8 * 1024 * 1024) throw new Error('NIP-44 payload size or encoding is invalid')
  const raw = Buffer.from(payload, 'base64')
  if (raw.length < 99 || raw[0] !== 2 || raw.toString('base64') !== payload) {
    raw.fill(0)
    throw new Error('NIP-44 payload is malformed or unsupported')
  }
  const nonce = Buffer.from(raw.subarray(1, 33))
  const ciphertext = Buffer.from(raw.subarray(33, raw.length - 32))
  const mac = Buffer.from(raw.subarray(raw.length - 32))
  const conversationKey = nip44ConversationKey(privateKey, senderPublicKey)
  const keys = nip44MessageKeys(conversationKey, nonce)
  let expected = null
  let padded = null
  let clear = null
  try {
    expected = createHmac('sha256', keys.hmacKey).update(nonce).update(ciphertext).digest()
    if (!timingSafeEqual(expected, mac)) throw new Error('NIP-44 authentication failed')
    padded = chacha20Crypt(keys.chachaKey, keys.chachaNonce, ciphertext)
    clear = nip44Unpad(padded)
    return clear.toString('utf8')
  } finally {
    raw.fill(0)
    nonce.fill(0)
    ciphertext.fill(0)
    mac.fill(0)
    conversationKey.fill(0)
    keys.chachaKey.fill(0)
    keys.chachaNonce.fill(0)
    keys.hmacKey.fill(0)
    keys.expanded.fill(0)
    expected?.fill(0)
    padded?.fill(0)
    clear?.fill(0)
  }
}

export function deriveRendezvousCapability(rootSecretValue, targetFingerprint = '') {
  const text = String(rootSecretValue || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('The rendezvous root secret is invalid')
  const root = Buffer.from(text, 'base64url')
  if (root.length !== 32 || root.toString('base64url') !== text) {
    root.fill(0)
    throw new Error('The rendezvous root secret is invalid')
  }
  const target = String(targetFingerprint || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256) || 'MANUAL-SHARE'
  const capability = createHmac('sha256', root).update('GooglePQShare/Nostr/contact-capability/v1\0', 'utf8').update(target, 'utf8').digest()
  root.fill(0)
  const encoded = capability.toString('base64url')
  capability.fill(0)
  return encoded
}


export function deriveNostrAuthorPrivateKey(rootPrivateKey, targetFingerprint = '') {
  const { bytes: root } = normalizePrivateKey(rootPrivateKey)
  const target = String(targetFingerprint || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256) || 'MANUAL-SHARE'
  try {
    for (let counter = 0; counter < 256; counter += 1) {
      const candidate = createHmac('sha256', root).update('GooglePQShare/Nostr/contact-author/v1\0', 'utf8').update(target, 'utf8').update(Buffer.from([counter])).digest()
      const scalar = bytesToNumber(candidate)
      if (scalar > 0n && scalar < N) {
        const result = candidate.toString('hex')
        candidate.fill(0)
        return result
      }
      candidate.fill(0)
    }
  } finally {
    root.fill(0)
  }
  throw new Error('Unable to derive a valid per-contact Nostr author key')
}

export function generateNostrPrivateKey() {
  for (;;) {
    const key = randomBytes(32)
    const scalar = bytesToNumber(key)
    if (scalar > 0n && scalar < N) return key.toString('hex')
  }
}

export function getNostrPublicKey(privateKey) {
  const { scalar } = normalizePrivateKey(privateKey)
  const point = pointMultiply(scalar)
  if (!point) throw new Error('Unable to derive the Nostr public key')
  return numberToBytes(point.x).toString('hex')
}

export function schnorrSign(messageHash, privateKey, auxiliaryRandom = randomBytes(32)) {
  const message = Buffer.isBuffer(messageHash) ? Buffer.from(messageHash) : Buffer.from(String(messageHash || ''), 'hex')
  const auxiliary = Buffer.isBuffer(auxiliaryRandom) ? Buffer.from(auxiliaryRandom) : Buffer.from(String(auxiliaryRandom || ''), 'hex')
  if (message.length !== 32 || auxiliary.length !== 32) throw new Error('BIP340 requires 32-byte message and auxiliary inputs')
  const { scalar: d0 } = normalizePrivateKey(privateKey)
  const publicPoint = pointMultiply(d0)
  if (!publicPoint) throw new Error('Unable to derive the signing point')
  const d = publicPoint.y & 1n ? N - d0 : d0
  const publicX = numberToBytes(publicPoint.x)
  const mask = taggedHash('BIP0340/aux', auxiliary)
  const dBytes = numberToBytes(d)
  const t = Buffer.alloc(32)
  for (let index = 0; index < 32; index += 1) t[index] = dBytes[index] ^ mask[index]
  const k0 = mod(bytesToNumber(taggedHash('BIP0340/nonce', t, publicX, message)), N)
  if (k0 === 0n) throw new Error('BIP340 generated an invalid zero nonce')
  const noncePoint = pointMultiply(k0)
  if (!noncePoint) throw new Error('Unable to derive the nonce point')
  const k = noncePoint.y & 1n ? N - k0 : k0
  const nonceX = numberToBytes(noncePoint.x)
  const challenge = mod(bytesToNumber(taggedHash('BIP0340/challenge', nonceX, publicX, message)), N)
  const signature = Buffer.concat([nonceX, numberToBytes(mod(k + challenge * d, N))])
  if (!schnorrVerify(signature, message, publicX)) throw new Error('BIP340 self-verification failed')
  t.fill(0)
  dBytes.fill(0)
  return signature.toString('hex')
}

export function schnorrVerify(signatureValue, messageHash, publicKeyValue) {
  try {
    const signature = Buffer.isBuffer(signatureValue) ? Buffer.from(signatureValue) : Buffer.from(String(signatureValue || ''), 'hex')
    const message = Buffer.isBuffer(messageHash) ? Buffer.from(messageHash) : Buffer.from(String(messageHash || ''), 'hex')
    const publicKey = Buffer.isBuffer(publicKeyValue) ? Buffer.from(publicKeyValue) : Buffer.from(String(publicKeyValue || ''), 'hex')
    if (signature.length !== 64 || message.length !== 32 || publicKey.length !== 32) return false
    const r = bytesToNumber(signature.subarray(0, 32))
    const s = bytesToNumber(signature.subarray(32, 64))
    if (r >= P || s >= N) return false
    const publicPoint = liftX(bytesToNumber(publicKey))
    if (!publicPoint) return false
    const challenge = mod(bytesToNumber(taggedHash('BIP0340/challenge', signature.subarray(0, 32), publicKey, message)), N)
    const negative = { x: publicPoint.x, y: mod(-publicPoint.y) }
    const result = pointAdd(pointMultiply(s), pointMultiply(challenge, negative))
    return Boolean(result && !(result.y & 1n) && result.x === r)
  } catch {
    return false
  }
}

export function nostrEventId(event) {
  const serialized = JSON.stringify([0, String(event.pubkey || ''), Number(event.created_at || 0), Number(event.kind || 0), Array.isArray(event.tags) ? event.tags : [], String(event.content || '')])
  return sha256(Buffer.from(serialized, 'utf8')).toString('hex')
}

export function signNostrEvent(unsignedEvent, privateKey) {
  const pubkey = getNostrPublicKey(privateKey)
  const event = {
    pubkey,
    created_at: Math.floor(Number(unsignedEvent.created_at || Date.now() / 1000)),
    kind: Math.floor(Number(unsignedEvent.kind || 0)),
    tags: Array.isArray(unsignedEvent.tags) ? unsignedEvent.tags : [],
    content: String(unsignedEvent.content || '')
  }
  event.id = nostrEventId(event)
  event.sig = schnorrSign(Buffer.from(event.id, 'hex'), privateKey)
  return event
}

export async function signNostrEventWithSigner(unsignedEvent, signerHandle, operations = {}) {
  if (!/^gpqvault:v1:[0-9a-f]{64}$/.test(String(signerHandle || ''))) throw new Error('An opaque native Nostr signer handle is required')
  if (typeof operations.publicKey !== 'function' || typeof operations.signDigest !== 'function') throw new Error('Native Nostr signing operations are unavailable')
  const pubkey = String(await operations.publicKey(signerHandle) || '').toLowerCase()
  if (!/^[0-9a-f]{64}$/.test(pubkey)) throw new Error('The native Nostr signer returned an invalid public key')
  const event = {
    pubkey,
    created_at: Math.floor(Number(unsignedEvent.created_at || Date.now() / 1000)),
    kind: Math.floor(Number(unsignedEvent.kind || 0)),
    tags: Array.isArray(unsignedEvent.tags) ? unsignedEvent.tags : [],
    content: String(unsignedEvent.content || '')
  }
  event.id = nostrEventId(event)
  const digest = Buffer.from(event.id, 'hex')
  try {
    const result = await operations.signDigest(signerHandle, digest)
    if (String(result?.publicKey || '').toLowerCase() !== pubkey || !/^[0-9a-f]{128}$/.test(String(result?.signature || ''))) throw new Error('The native Nostr signer returned an invalid signature')
    event.sig = String(result.signature).toLowerCase()
    if (!verifyNostrEvent(event)) throw new Error('The native Nostr signature failed verification')
    return event
  } finally {
    digest.fill(0)
  }
}

export function verifyNostrEvent(event) {
  if (!event || typeof event !== 'object') return false
  if (!/^[0-9a-f]{64}$/.test(String(event.id || '')) || !/^[0-9a-f]{64}$/.test(String(event.pubkey || '')) || !/^[0-9a-f]{128}$/.test(String(event.sig || ''))) return false
  const expected = nostrEventId(event)
  if (expected !== event.id) return false
  return schnorrVerify(event.sig, Buffer.from(event.id, 'hex'), event.pubkey)
}
