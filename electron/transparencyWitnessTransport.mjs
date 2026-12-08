import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'
import { lookupDhtValue, publishDhtValue } from './dhtRendezvous.mjs'
import { signNostrEvent, signNostrEventWithSigner, verifyNostrEvent } from './nostrCrypto.mjs'
import { createPolicyWebSocket, validateNostrRelay } from './torNetwork.mjs'

const nostrKind = 30079
const maximumPayloadBytes = 256 * 1024
const maximumRelayBytes = 512 * 1024
const maximumRelays = 8

function capabilityBuffer(value) {
  const text = String(value || '').trim()
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) throw new Error('The transparency witness capability is invalid')
  const result = Buffer.from(text, 'base64url')
  if (result.length !== 32 || result.toString('base64url') !== text) {
    result.fill(0)
    throw new Error('The transparency witness capability is invalid')
  }
  return result
}

function normalizeLookup(value = {}) {
  const epoch = String(value.epoch || '').slice(0, 32)
  const tag = String(value.tag || '').toLowerCase()
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2})?$/.test(epoch) || !/^[0-9a-f]{64}$/.test(tag)) throw new Error('The blinded transparency lookup is invalid')
  return { epoch, tag }
}

function transportMaterial(capabilityValue, lookupValue) {
  const lookup = normalizeLookup(lookupValue)
  const capability = capabilityBuffer(capabilityValue)
  const topic = createHmac('sha256', capability).update('GooglePQShare/Transparency/Nostr/topic/v1\0').update(lookup.epoch, 'utf8').update('\0').update(lookup.tag, 'utf8').digest('hex')
  const key = createHmac('sha256', capability).update('GooglePQShare/Transparency/payload-key/v1\0').update(lookup.epoch, 'utf8').update('\0').update(lookup.tag, 'utf8').digest()
  capability.fill(0)
  return { lookup, topic, key }
}

function encodePayload(value) {
  const clear = Buffer.from(JSON.stringify(value), 'utf8')
  if (!clear.length || clear.length > maximumPayloadBytes) {
    clear.fill(0)
    throw new Error('The transparency witness payload exceeds 256 KiB')
  }
  return clear
}

function sealPayload(value, capabilityValue, lookupValue) {
  const { lookup, topic, key } = transportMaterial(capabilityValue, lookupValue)
  const clear = encodePayload(value)
  const nonce = randomBytes(12)
  const aad = Buffer.from(`GooglePQShare/Transparency/payload/v1\0${lookup.epoch}\0${topic}`, 'utf8')
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(clear), cipher.final()])
  const tag = cipher.getAuthTag()
  clear.fill(0)
  key.fill(0)
  aad.fill(0)
  const result = JSON.stringify({ version: 1, epoch: lookup.epoch, topic, nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url') })
  nonce.fill(0)
  ciphertext.fill(0)
  tag.fill(0)
  if (Buffer.byteLength(result, 'utf8') > maximumRelayBytes) throw new Error('The encrypted transparency witness envelope is too large')
  return { topic, envelope: result }
}

function openPayload(envelopeValue, capabilityValue, lookupValue) {
  const envelopeText = Buffer.isBuffer(envelopeValue) ? envelopeValue.toString('utf8') : String(envelopeValue || '')
  if (!envelopeText || Buffer.byteLength(envelopeText, 'utf8') > maximumRelayBytes) throw new Error('The transparency witness envelope is invalid')
  const envelope = JSON.parse(envelopeText)
  const { lookup, topic, key } = transportMaterial(capabilityValue, lookupValue)
  if (envelope?.version !== 1 || envelope?.epoch !== lookup.epoch || envelope?.topic !== topic) {
    key.fill(0)
    throw new Error('The transparency witness envelope does not match the blinded lookup')
  }
  const nonce = Buffer.from(String(envelope.nonce || ''), 'base64url')
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64url')
  const tag = Buffer.from(String(envelope.tag || ''), 'base64url')
  if (nonce.length !== 12 || tag.length !== 16 || !ciphertext.length || ciphertext.length > maximumPayloadBytes) {
    for (const value of [key, nonce, ciphertext, tag]) value.fill(0)
    throw new Error('The transparency witness envelope is malformed')
  }
  const aad = Buffer.from(`GooglePQShare/Transparency/payload/v1\0${lookup.epoch}\0${topic}`, 'utf8')
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAAD(aad)
  decipher.setAuthTag(tag)
  const clear = Buffer.concat([decipher.update(ciphertext), decipher.final()])
  for (const value of [key, nonce, ciphertext, tag, aad]) value.fill(0)
  try {
    if (!clear.length || clear.length > maximumPayloadBytes) throw new Error('The decrypted transparency witness payload is invalid')
    return JSON.parse(clear.toString('utf8'))
  } finally {
    clear.fill(0)
  }
}

function sanitizeRelays(relaysValue, policy) {
  const relays = []
  for (const relay of Array.isArray(relaysValue) ? relaysValue.slice(0, maximumRelays) : []) {
    try { relays.push(validateNostrRelay(relay, policy)) } catch {}
  }
  return [...new Set(relays)]
}

async function publishRelay(relayValue, event, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumRelayBytes })
    let settled = false
    const finish = (ok, detail) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.close() } catch {}
      if (ok) resolve({ relay, accepted: true, detail: String(detail || '').slice(0, 240) })
      else reject(new Error(String(detail || 'The Nostr relay rejected the witnessed checkpoint').slice(0, 240)))
    }
    const timer = setTimeout(() => finish(false, 'Timed out while publishing the witnessed checkpoint'), 12000)
    socket.onopen = () => socket.send(JSON.stringify(['EVENT', event]))
    socket.onerror = () => finish(false, 'The Nostr witness relay connection failed')
    socket.onmessage = message => {
      try {
        const text = typeof message.data === 'string' ? message.data : String(message.data || '')
        if (Buffer.byteLength(text, 'utf8') > maximumRelayBytes) throw new Error('The Nostr witness response exceeded its safety bound')
        const value = JSON.parse(text)
        if (Array.isArray(value) && value[0] === 'OK' && value[1] === event.id) finish(Boolean(value[2]), value[3])
        else if (Array.isArray(value) && value[0] === 'NOTICE') finish(false, value[1])
      } catch (error) {
        finish(false, error.message)
      }
    }
  })
}

async function queryRelay(relayValue, topic, expectedAuthor, policy) {
  const relay = new URL(relayValue).toString()
  return await new Promise((resolve, reject) => {
    const socket = createPolicyWebSocket(relay, policy, { maxPayload: maximumRelayBytes })
    const subscription = randomBytes(8).toString('hex')
    const events = []
    let settled = false
    const finish = error => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { socket.send(JSON.stringify(['CLOSE', subscription])); socket.close() } catch {}
      if (error) reject(error)
      else resolve({ relay, events })
    }
    const timer = setTimeout(() => finish(), 10000)
    socket.onopen = () => socket.send(JSON.stringify(['REQ', subscription, { kinds: [nostrKind], authors: expectedAuthor ? [expectedAuthor] : undefined, '#d': [topic], limit: 16 }]))
    socket.onerror = () => finish(new Error('The Nostr witness relay query failed'))
    socket.onmessage = message => {
      try {
        const text = typeof message.data === 'string' ? message.data : String(message.data || '')
        if (Buffer.byteLength(text, 'utf8') > maximumRelayBytes) throw new Error('The Nostr witness response exceeded its safety bound')
        const value = JSON.parse(text)
        if (!Array.isArray(value)) return
        if (value[0] === 'EVENT' && value[1] === subscription && value[2] && events.length < 16) events.push(value[2])
        else if (value[0] === 'EOSE' && value[1] === subscription) finish()
        else if (value[0] === 'CLOSED' && value[1] === subscription) finish(new Error(String(value[2] || 'The Nostr witness subscription was closed')))
      } catch (error) {
        finish(error)
      }
    }
  })
}

export async function publishWitnessNostr(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No valid Nostr witness relay is configured')
  const privateKey = String(value.privateKey || '').toLowerCase()
  const signerHandle = String(value.signerHandle || '')
  if (!/^[0-9a-f]{64}$/.test(privateKey) && !/^gpqvault:v1:[0-9a-f]{64}$/.test(signerHandle)) throw new Error('The Nostr witness publisher identity is invalid')
  const sealed = sealPayload(value.payload, value.capability, value.lookup)
  const expiresAt = Math.floor((Date.now() + Math.max(60 * 60 * 1000, Math.min(30 * 24 * 60 * 60 * 1000, Number(value.expiresMs || 7 * 24 * 60 * 60 * 1000)))) / 1000)
  const unsigned = { created_at: Math.floor(Date.now() / 1000), kind: nostrKind, tags: [['d', sealed.topic], ['t', 'googlepqshare-transparency-witness-v1'], ['expiration', String(expiresAt)]], content: sealed.envelope }
  const event = signerHandle ? await signNostrEventWithSigner(unsigned, signerHandle, value.signer || {}) : signNostrEvent(unsigned, privateKey)
  const results = await Promise.allSettled(relays.map(relay => publishRelay(relay, event, value.networkPolicy)))
  const accepted = results.filter(result => result.status === 'fulfilled').map(result => result.value)
  if (!accepted.length) throw new Error(results.map(result => result.status === 'rejected' ? result.reason?.message : '').filter(Boolean).join('; ') || 'No Nostr relay accepted the witnessed checkpoint')
  return { transport: 'nostr', topic: sealed.topic, eventId: event.id, author: event.pubkey, accepted, failed: results.length - accepted.length }
}

export async function lookupWitnessNostr(value = {}) {
  const relays = sanitizeRelays(value.relays, value.networkPolicy)
  if (!relays.length) throw new Error('No valid Nostr witness relay is configured')
  const expectedAuthor = String(value.expectedAuthor || '').toLowerCase()
  if (expectedAuthor && !/^[0-9a-f]{64}$/.test(expectedAuthor)) throw new Error('The expected Nostr witness author is invalid')
  const { topic, key } = transportMaterial(value.capability, value.lookup)
  key.fill(0)
  const responses = await Promise.allSettled(relays.map(relay => queryRelay(relay, topic, expectedAuthor, value.networkPolicy)))
  const candidates = []
  for (const response of responses) {
    if (response.status !== 'fulfilled') continue
    for (const event of response.value.events) {
      try {
        if (!verifyNostrEvent(event) || event.kind !== nostrKind || (expectedAuthor && event.pubkey !== expectedAuthor)) continue
        if (!Array.isArray(event.tags) || !event.tags.some(tag => Array.isArray(tag) && tag[0] === 'd' && tag[1] === topic)) continue
        const payload = openPayload(event.content, value.capability, value.lookup)
        candidates.push({ payload, transport: 'nostr', relay: response.value.relay, eventId: event.id, createdAt: Number(event.created_at || 0) })
      } catch {}
    }
  }
  candidates.sort((left, right) => right.createdAt - left.createdAt)
  if (!candidates.length) throw new Error('No valid witnessed checkpoint was found on the configured Nostr relays')
  return candidates[0]
}

export async function publishWitnessDht(value = {}) {
  if (!value.magnet || (!value.privateSeed && !value.signerHandle)) throw new Error('The DHT witness publication identity is unavailable')
  const sealed = sealPayload(value.payload, value.capability, value.lookup)
  const wrapper = Buffer.from(sealed.envelope, 'utf8')
  try {
    const published = await publishDhtValue(value.magnet, value.signerHandle || value.privateSeed, wrapper, { ...(value.options || {}), signMutableRecord: value.signMutableRecord })
    return { transport: 'dht', topic: sealed.topic, magnet: value.magnet, published }
  } finally {
    wrapper.fill(0)
  }
}

export async function lookupWitnessDht(value = {}) {
  if (!value.magnet) throw new Error('The DHT witness magnet is unavailable')
  const found = await lookupDhtValue(value.magnet, value.options || {})
  if (!found?.payload || found.payload.length > maximumRelayBytes) throw new Error('No bounded witnessed checkpoint was found in the DHT')
  const payload = openPayload(found.payload, value.capability, value.lookup)
  return { payload, transport: 'dht', magnet: value.magnet, sequence: found.sequence }
}

export const transparencyWitnessTransportConstants = Object.freeze({ nostrKind, maximumPayloadBytes, maximumRelayBytes, maximumRelays })
