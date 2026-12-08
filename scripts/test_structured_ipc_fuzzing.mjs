import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { ipcEndpoints, ipcEvents } from '../electron/ipc/registry.mjs'
import { TypedIpcRouter, typedIpcTransportNames } from '../electron/ipc/TypedIpcRouter.mjs'
import { DeterministicRandom } from './adversarial/prng.mjs'
import { mutateStructuredValue, valueForSchema } from './adversarial/schemaGenerator.mjs'

const require = createRequire(import.meta.url)
const codec = require('../electron/ipc/codec.cjs')
const rng = new DeterministicRandom(0x1f2e3d4c)
const installed = new Map()
const ipcMain = { handle(name, handler) { if (installed.has(name)) throw new Error('duplicate transport'); installed.set(name, handler) } }
const authorizations = []
const router = new TypedIpcRouter({ ipcMain, authorize: async details => { authorizations.push(details) }, maximumInflightPerRenderer: 8 })
const handlers = Object.fromEntries(ipcEndpoints.map(endpoint => [endpoint.channel, async () => valueForSchema(endpoint.response, rng)]))
router.registerController('adversarial-generated', handlers).install()
const invoke = installed.get(typedIpcTransportNames.invokeTransport)
assert.equal(typeof invoke, 'function')
const event = { sender: { id: 713 } }

let validInvocations = 0
let rejectedMutations = 0
for (const endpoint of ipcEndpoints) {
  const request = valueForSchema(endpoint.request, rng)
  const encoded = codec.encodePayload(request)
  const response = await invoke(event, endpoint.channel, encoded)
  assert.equal(typeof response, 'string')
  validInvocations += 1
  for (const mutation of mutateStructuredValue(endpoint.request, request, rng)) {
    await assert.rejects(() => invoke(event, endpoint.channel, codec.encodePayload(mutation)), /IPC schema violation/)
    rejectedMutations += 1
  }
}

assert.equal(authorizations.length, validInvocations)
assert.equal(authorizations.every(item => item.policy?.operation === item.channel), true)
await assert.rejects(() => invoke(event, 'unknown:channel', '{}'), /not registered/)
await assert.rejects(() => invoke(event, '../escape', '{}'), /channel name is invalid/)
await assert.rejects(() => invoke(event, 'system:rendererReady', '{'), /could not be decoded/)
await assert.rejects(() => invoke(event, 'system:rendererReady', null), /serialized string/)
const smallEndpoint = ipcEndpoints.reduce((left, right) => left.requestBytes <= right.requestBytes ? left : right)
await assert.rejects(() => invoke(event, smallEndpoint.channel, ' '.repeat(smallEndpoint.requestBytes + 1)), /channel limit/)

const brokered = ipcEndpoints.find(item => item.filesystem === 'brokered' && item.request.kind === 'object' && Object.keys(item.request.required || {}).some(key => /path|directory|target/i.test(key)))
if (brokered) {
  const request = valueForSchema(brokered.request, rng)
  const key = Object.keys(brokered.request.required).find(name => /path|directory|target/i.test(name))
  request[key] = process.platform === 'win32' ? 'C:\\secret.txt' : '/tmp/secret.txt'
  await assert.rejects(() => invoke(event, brokered.channel, codec.encodePayload(request)), /renderer-controlled filesystem path|schema violation/)
}

let emitted = 0
const webContents = { sent: [], isDestroyed: () => false, send(channel, payload) { this.sent.push({ channel, payload }) } }
for (const definition of ipcEvents) {
  const payload = valueForSchema(definition.payload, rng)
  assert.equal(router.emit(webContents, definition.channel, payload), true)
  const decoded = codec.decodePayload(webContents.sent.at(-1).payload)
  assert.equal(decoded.channel, definition.channel)
  emitted += 1
  for (const mutation of mutateStructuredValue(definition.payload, payload, rng)) assert.throws(() => router.emit(webContents, definition.channel, mutation), /IPC schema violation/)
}
assert.equal(emitted, ipcEvents.length)
assert.throws(() => router.emit(webContents, 'event:notRegistered', {}), /not registered/)

const oversizedEvent = ipcEvents.reduce((left, right) => left.maximumBytes <= right.maximumBytes ? left : right)
const oversizedPayload = valueForSchema(oversizedEvent.payload, rng)
if (oversizedPayload && typeof oversizedPayload === 'object' && !Buffer.isBuffer(oversizedPayload) && !Array.isArray(oversizedPayload)) {
  const candidate = { ...oversizedPayload, padding: 'x'.repeat(oversizedEvent.maximumBytes) }
  assert.throws(() => router.emit(webContents, oversizedEvent.channel, candidate), /schema violation|channel limit/)
}

process.stdout.write(`structured IPC fuzzing passed (${validInvocations} valid invocations, ${rejectedMutations} rejected structural mutations, ${emitted} event channels)\n`)
