import assert from 'node:assert/strict'
import { ipcEndpoints, ipcEvents } from '../electron/ipc/registry.mjs'
import { schema, validateSchema } from '../electron/ipc/schemas.mjs'
import { DeterministicRandom } from './adversarial/prng.mjs'
import { invalidValueForSchema, mutateStructuredValue, valueForSchema } from './adversarial/schemaGenerator.mjs'

const rng = new DeterministicRandom(0x7130c0de)

function randomLeaf() {
  return rng.pick([
    schema.null,
    schema.boolean,
    schema.integer({ minimum: -1000, maximum: 1000 }),
    schema.number({ minimum: -10, maximum: 10 }),
    schema.bigint({ minimum: -1000, maximum: 1000 }),
    schema.string({ minimum: 0, maximum: 64 }),
    schema.string({ minimum: 8, maximum: 24, pattern: /^[A-Za-z0-9_-]+$/ }),
    schema.bytes({ minimum: 0, maximum: 128 }),
    schema.enum(['alpha', 'beta', 'gamma']),
    schema.literal('fixed')
  ])
}

function randomSchema(depth = 0) {
  if (depth >= 4 || rng.integer(0, 3) === 0) return randomLeaf()
  const child = () => randomSchema(depth + 1)
  return rng.pick([
    schema.array(child(), { minimum: 0, maximum: 5 }),
    schema.tuple([child(), child()]),
    schema.record(child(), { maximumProperties: 5 }),
    schema.union([child(), child()]),
    schema.nullable(child()),
    schema.object({ requiredValue: child() }, { optionalValue: child() }),
    schema.discriminatedUnion('kind', {
      first: schema.object({ kind: schema.literal('first'), value: child() }),
      second: schema.object({ kind: schema.literal('second'), value: child() })
    })
  ])
}

let generatedCases = 0
for (let index = 0; index < 2500; index += 1) {
  const definition = randomSchema()
  const value = valueForSchema(definition, rng)
  assert.equal(validateSchema(value, definition), value)
  const invalid = invalidValueForSchema(definition, value)
  assert.throws(() => validateSchema(invalid, definition), /IPC schema violation/)
  generatedCases += 1
}

let endpointCases = 0
for (const endpoint of ipcEndpoints) {
  for (let sample = 0; sample < 3; sample += 1) {
    const request = valueForSchema(endpoint.request, rng)
    const response = valueForSchema(endpoint.response, rng)
    assert.equal(validateSchema(request, endpoint.request, `${endpoint.channel}.request`), request)
    assert.equal(validateSchema(response, endpoint.response, `${endpoint.channel}.response`), response)
    for (const mutation of mutateStructuredValue(endpoint.request, request, rng)) assert.throws(() => validateSchema(mutation, endpoint.request), /IPC schema violation/)
    endpointCases += 1
  }
}

let eventCases = 0
for (const event of ipcEvents) {
  for (let sample = 0; sample < 3; sample += 1) {
    const payload = valueForSchema(event.payload, rng)
    assert.equal(validateSchema(payload, event.payload, `${event.name}.event`), payload)
    for (const mutation of mutateStructuredValue(event.payload, payload, rng)) assert.throws(() => validateSchema(mutation, event.payload), /IPC schema violation/)
    eventCases += 1
  }
}

const hostileObjects = [
  Object.assign(Object.create({ inherited: true }), { value: 1 }),
  new Date(),
  new Map([['value', 1]])
]
for (const hostile of hostileObjects) assert.throws(() => validateSchema(hostile, schema.object({}, { value: schema.integer({}) })), /object prototype is not permitted/)

process.stdout.write(`property-based schema tests passed (${generatedCases} generated schemas, ${endpointCases} endpoint pairs, ${eventCases} event payloads)\n`)
