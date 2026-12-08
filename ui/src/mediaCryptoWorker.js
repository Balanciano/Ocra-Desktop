const MAGIC = new Uint8Array([0x47, 0x50, 0x51, 0x4d])
const VERSION = 2
const HEADER_BYTES = 22
const MAX_ENCODED_FRAME_BYTES = 8 * 1024 * 1024
const GRACE_MS = 15000
const REPLAY_WINDOW = 512n
const REPLAY_MASK = (1n << REPLAY_WINDOW) - 1n
const MAX_COUNTER = (1n << 64n) - 1n

const state = {
  operation: '',
  kind: '',
  kindCode: 0,
  counter: 0n,
  current: null,
  previous: null,
  ready: Promise.resolve(),
  retirementTimer: null,
  wiped: false,
  lastErrorAt: 0
}

function decodeBase64(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function wipeMaterial(material) {
  if (!material) return
  material.noncePrefix?.fill(0)
  material.key = null
  material.replayBits = 0n
  material.highest = -1n
}

async function buildKey(keyBase64, noncePrefixBase64, epoch) {
  const raw = decodeBase64(keyBase64)
  const noncePrefix = decodeBase64(noncePrefixBase64)
  if (raw.byteLength !== 32 || noncePrefix.byteLength !== 4) {
    raw.fill(0)
    noncePrefix.fill(0)
    throw new Error('Invalid GPQ-Media/2 key or nonce-prefix length')
  }
  try {
    const usages = state.operation ? [state.operation] : ['encrypt', 'decrypt']
    const key = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, usages)
    return { key, epoch, noncePrefix, expiresAt: Number.POSITIVE_INFINITY, highest: -1n, replayBits: 0n }
  } catch (error) {
    noncePrefix.fill(0)
    throw error
  } finally {
    raw.fill(0)
  }
}

function installKey(keyBase64, noncePrefixBase64, epoch) {
  state.ready = state.ready.then(async () => {
    if (state.wiped) return
    const nextEpoch = BigInt(String(epoch))
    if (nextEpoch < 0n || nextEpoch > MAX_COUNTER) throw new Error('Invalid GPQ-Media/2 key epoch')
    // Each worker belongs to one call. Duplicate or delayed updates must never
    // replace its key material or reset its counter and replay window.
    if (state.current && nextEpoch <= state.current.epoch) return
    const next = await buildKey(keyBase64, noncePrefixBase64, nextEpoch)
    if (state.wiped) {
      wipeMaterial(next)
      return
    }
    clearTimeout(state.retirementTimer)
    wipeMaterial(state.previous)
    state.previous = null
    if (state.current && state.operation !== 'encrypt') {
      state.previous = state.current
      state.previous.expiresAt = Date.now() + GRACE_MS
      state.retirementTimer = setTimeout(() => {
        wipeMaterial(state.previous)
        state.previous = null
      }, GRACE_MS + 100)
    } else {
      wipeMaterial(state.current)
    }
    state.current = next
    state.counter = 0n
    self.postMessage({ type: 'media-crypto-key-ready', epoch: String(next.epoch), kind: state.kind, operation: state.operation })
  }).catch(error => {
    reportError(error)
    throw error
  })
  // Event handlers intentionally start installation without awaiting it.
  void state.ready.catch(() => {})
  return state.ready
}

function buildHeader(epoch, counter) {
  const header = new Uint8Array(HEADER_BYTES)
  header.set(MAGIC, 0)
  header[4] = VERSION
  header[5] = state.kindCode
  const view = new DataView(header.buffer)
  view.setBigUint64(6, epoch, false)
  view.setBigUint64(14, counter, false)
  return header
}

function nonceFor(material, counter) {
  const nonce = new Uint8Array(12)
  nonce.set(material.noncePrefix, 0)
  new DataView(nonce.buffer).setBigUint64(4, counter, false)
  return nonce
}

function materialForEpoch(epoch) {
  if (state.current?.epoch === epoch) return state.current
  if (state.previous?.epoch === epoch && state.previous.expiresAt >= Date.now()) return state.previous
  return null
}

function counterAcceptable(material, counter) {
  if (counter <= 0n || counter > MAX_COUNTER) return false
  if (material.highest < 0n || counter > material.highest) return true
  const delta = material.highest - counter
  if (delta >= REPLAY_WINDOW) return false
  return (material.replayBits & (1n << delta)) === 0n
}

function commitCounter(material, counter) {
  if (material.highest < 0n) {
    material.highest = counter
    material.replayBits = 1n
    return
  }
  if (counter > material.highest) {
    const shift = counter - material.highest
    material.replayBits = shift >= REPLAY_WINDOW ? 1n : ((material.replayBits << shift) | 1n) & REPLAY_MASK
    material.highest = counter
    return
  }
  material.replayBits |= 1n << (material.highest - counter)
}

async function encryptFrame(frame) {
  await state.ready
  if (!state.current) throw new Error('GPQ-Media/2 send key is unavailable')
  const plaintext = new Uint8Array(frame.data)
  if (!plaintext.byteLength || plaintext.byteLength > MAX_ENCODED_FRAME_BYTES) throw new Error('Encoded media frame exceeds the GPQ-Media/2 safety bound')
  if (state.counter >= MAX_COUNTER) throw new Error('GPQ-Media/2 packet counter exhausted; rekey required')
  state.counter += 1n
  const header = buildHeader(state.current.epoch, state.counter)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonceFor(state.current, state.counter), additionalData: header, tagLength: 128 }, state.current.key, plaintext))
  if (state.wiped) return null
  const wrapped = new Uint8Array(HEADER_BYTES + ciphertext.byteLength)
  wrapped.set(header, 0)
  wrapped.set(ciphertext, HEADER_BYTES)
  frame.data = wrapped.buffer
  return frame
}

async function decryptFrame(frame) {
  await state.ready
  const wrapped = new Uint8Array(frame.data)
  if (wrapped.byteLength < HEADER_BYTES + 16 || wrapped.byteLength > MAX_ENCODED_FRAME_BYTES + HEADER_BYTES + 16) throw new Error('Invalid GPQ-Media/2 frame length')
  for (let i = 0; i < MAGIC.length; i += 1) if (wrapped[i] !== MAGIC[i]) throw new Error('Unwrapped media packet rejected')
  if (wrapped[4] !== VERSION || wrapped[5] !== state.kindCode) throw new Error('Wrong GPQ-Media/2 frame version or media kind')
  const view = new DataView(wrapped.buffer, wrapped.byteOffset, HEADER_BYTES)
  const epoch = view.getBigUint64(6, false)
  const counter = view.getBigUint64(14, false)
  const material = materialForEpoch(epoch)
  if (!material) throw new Error('Unknown GPQ-Media/2 key epoch')
  // RTP retransmission and layered video can repeat an authenticated frame.
  // Reject replay delivery without tearing down an otherwise healthy call.
  if (!counterAcceptable(material, counter)) return null
  const header = wrapped.subarray(0, HEADER_BYTES)
  const ciphertext = wrapped.subarray(HEADER_BYTES)
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonceFor(material, counter), additionalData: header, tagLength: 128 }, material.key, ciphertext)
  if (state.wiped || material !== materialForEpoch(epoch)) return null
  commitCounter(material, counter)
  frame.data = plaintext
  return frame
}

function reportError(error) {
  if (state.wiped) return
  const now = Date.now()
  if (now - state.lastErrorAt < 1000) return
  state.lastErrorAt = now
  self.postMessage({ type: 'media-crypto-error', message: String(error?.message || error).slice(0, 240), kind: state.kind, operation: state.operation })
}

self.onmessage = event => {
  const message = event.data || {}
  if (message.type === 'update-key') void installKey(message.keyBase64, message.noncePrefixBase64, message.epoch)
  if (message.type === 'wipe') {
    state.wiped = true
    clearTimeout(state.retirementTimer)
    wipeMaterial(state.current)
    wipeMaterial(state.previous)
    state.current = null
    state.previous = null
    state.counter = 0n
  }
}

self.onrtctransform = event => {
  const options = event.transformer.options || {}
  state.operation = options.operation === 'decrypt' ? 'decrypt' : 'encrypt'
  state.kind = options.kind === 'audio' ? 'audio' : 'video'
  state.kindCode = state.kind === 'audio' ? 1 : 2
  void installKey(options.keyBase64, options.noncePrefixBase64, options.epoch)
  const transform = new TransformStream({
    transform: async (frame, controller) => {
      try {
        const transformed = state.operation === 'encrypt' ? await encryptFrame(frame) : await decryptFrame(frame)
        if (transformed) controller.enqueue(transformed)
      } catch (error) {
        reportError(error)
      }
    }
  })
  event.transformer.readable.pipeThrough(transform).pipeTo(event.transformer.writable).catch(reportError)
}
