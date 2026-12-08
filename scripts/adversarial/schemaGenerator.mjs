import { DeterministicRandom } from './prng.mjs'

const brandValues = Object.freeze({
  Fingerprint: 'a'.repeat(64),
  NativeSessionId: '123e4567-e89b-12d3-a456-426614174000',
  ContactId: 'contact_12345678',
  GroupId: '123e4567-e89b-12d3-a456-426614174001',
  CapabilityId: '123e4567-e89b-12d3-a456-426614174002',
  RouteId: 'route_primary',
  InviteId: 'invite_12345678',
  GovernanceEpoch: '1',
  RelayId: 'relay_1',
  OfflineBundleId: 'offline_12345678',
  VaultHandle: `gpqvault:v1:${'b'.repeat(64)}`,
  FileHandle: `gpqfile:v1:${'c'.repeat(32)}`,
  DirectoryHandle: `gpqdir:v1:${'d'.repeat(32)}`,
  TransferId: 'transfer_12345678',
  MessageId: 'message_1'
})

function candidateStrings(definition, rng) {
  const minimum = Math.max(0, Number(definition.minimum ?? 0))
  const maximum = Math.max(minimum, Math.min(Number(definition.maximum ?? 4096), 4096))
  const desired = Math.max(minimum, Math.min(maximum, rng.integer(minimum, Math.min(maximum, Math.max(minimum, 24)))))
  const exact64 = 'a'.repeat(64)
  const uuid = '123e4567-e89b-12d3-a456-426614174000'
  const candidates = [
    '',
    'a'.repeat(Math.max(1, desired)),
    '1'.repeat(Math.max(1, desired)),
    exact64,
    uuid,
    '1234567890',
    'https://relay.example',
    'wss://relay.example',
    'magnet:?xt=urn:btih:' + 'a'.repeat(40),
    'a'.repeat(56) + '.onion',
    'A'.repeat(43),
    'ABCDEFGHJKLMNPQRST23',
    'GPQO2:fixture',
    'GPQG4:fixture',
    'QUJD',
    'data:image/png;base64,QUJD',
    'data:image/jpeg;base64,QUJD',
    'data:audio/webm;base64,QUJD',
    'audio/webm;codecs=opus',
    'audio/ogg;codecs=opus',
    'video/webm;codecs=vp9',
    '2026-07-26T00:00:00.000Z',
    'file-' + uuid,
    `gpqfile:v1:${'a'.repeat(32)}`,
    `gpqdir:v1:${'a'.repeat(32)}`,
    `gpqvault:v1:${'a'.repeat(64)}`,
    rng.ascii(Math.max(1, desired))
  ]
  return candidates.filter(value => value.length >= minimum && value.length <= maximum)
}

function stringFor(definition, rng) {
  if (definition.kind === 'brand' && brandValues[definition.name]) return brandValues[definition.name]
  if (!definition.pattern) {
    const minimum = Math.max(0, Number(definition.minimum ?? 0))
    const maximum = Math.max(minimum, Math.min(Number(definition.maximum ?? 4096), 64))
    const length = rng.integer(minimum, Math.max(minimum, maximum))
    return rng.ascii(length)
  }
  for (const candidate of candidateStrings(definition, rng)) {
    definition.pattern.lastIndex = 0
    if (definition.pattern.test(candidate)) return candidate
  }
  for (let length = Math.max(1, Number(definition.minimum ?? 0)); length <= Math.min(256, Number(definition.maximum ?? 256)); length += 1) {
    const candidate = 'a'.repeat(length)
    definition.pattern.lastIndex = 0
    if (definition.pattern.test(candidate)) return candidate
  }
  throw new Error(`Unable to generate a valid string for ${definition.pattern}`)
}

function numberFor(definition, rng) {
  const minimum = Number.isFinite(Number(definition.minimum)) ? Number(definition.minimum) : 0
  const maximum = Number.isFinite(Number(definition.maximum)) ? Number(definition.maximum) : minimum + 1000
  if (definition.integer) return rng.integer(Math.max(Number.MIN_SAFE_INTEGER, Math.ceil(minimum)), Math.min(Number.MAX_SAFE_INTEGER, Math.floor(Math.max(minimum, maximum))))
  return minimum + rng.float() * Math.max(0, maximum - minimum)
}

export function valueForSchema(definition, rng = new DeterministicRandom(), depth = 0) {
  if (!definition || typeof definition !== 'object') throw new Error('Schema definition is missing')
  if (depth > 64) throw new Error('Schema generation depth exceeded')
  if (definition.kind === 'lazy') return valueForSchema(definition.resolver(), rng, depth + 1)
  if (definition.kind === 'optional') return depth > 20 || rng.boolean() ? undefined : valueForSchema(definition.value, rng, depth + 1)
  if (definition.kind === 'nullable') return depth > 20 || rng.boolean() ? null : valueForSchema(definition.value, rng, depth + 1)
  if (definition.kind === 'null') return null
  if (definition.kind === 'boolean') return rng.boolean()
  if (definition.kind === 'string' || definition.kind === 'brand') return stringFor(definition, rng)
  if (definition.kind === 'number') return numberFor(definition, rng)
  if (definition.kind === 'bigint') {
    const minimum = BigInt(definition.minimum ?? 0)
    const maximum = BigInt(definition.maximum ?? Number.MAX_SAFE_INTEGER)
    const span = maximum >= minimum ? maximum - minimum : 0n
    return minimum + BigInt(rng.nextUint32()) % (span + 1n)
  }
  if (definition.kind === 'bytes') {
    const minimum = Math.max(0, Number(definition.minimum ?? 0))
    const maximum = Math.max(minimum, Math.min(Number(definition.maximum ?? 1024), 4096))
    return rng.bytes(rng.integer(minimum, Math.min(maximum, Math.max(minimum, 96))))
  }
  if (definition.kind === 'literal') return definition.value
  if (definition.kind === 'enum') return rng.pick(definition.values)
  if (definition.kind === 'array') {
    const minimum = Math.max(0, Number(definition.minimum ?? 0))
    const maximum = Math.max(minimum, Math.min(Number(definition.maximum ?? 4), 4))
    const count = depth > 20 ? minimum : rng.integer(minimum, maximum)
    return Array.from({ length: count }, () => valueForSchema(definition.items, rng, depth + 1))
  }
  if (definition.kind === 'tuple') return definition.items.map(item => valueForSchema(item, rng, depth + 1))
  if (definition.kind === 'record') {
    const maximum = Math.min(Number(definition.maximumProperties ?? 3), 3)
    const count = depth > 20 ? 0 : rng.integer(0, Math.max(0, maximum))
    const output = {}
    for (let index = 0; index < count; index += 1) {
      let key = `key_${index}`
      if (definition.keyPattern) {
        const candidates = [`key_${index}`, `key${index}`, `route:${index}`, `field.${index}`]
        key = candidates.find(candidate => {
          definition.keyPattern.lastIndex = 0
          return definition.keyPattern.test(candidate)
        }) || ''
        if (!key) continue
      }
      output[key] = valueForSchema(definition.values, rng, depth + 1)
    }
    return output
  }
  if (definition.kind === 'union') {
    const variants = depth > 20 ? definition.variants.filter(item => !['lazy', 'array', 'record', 'object', 'union', 'discriminatedUnion'].includes(item.kind)) : definition.variants
    return valueForSchema(rng.pick(variants.length ? variants : definition.variants), rng, depth + 1)
  }
  if (definition.kind === 'discriminatedUnion') {
    const [name, variant] = rng.pick(Object.entries(definition.variants))
    const value = valueForSchema(variant, rng, depth + 1)
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Discriminated union variant did not produce an object')
    if (!Object.hasOwn(value, definition.discriminator)) value[definition.discriminator] = name
    return value
  }
  if (definition.kind === 'object') {
    const output = {}
    for (const [key, field] of Object.entries(definition.required || {})) output[key] = valueForSchema(field, rng, depth + 1)
    for (const [key, field] of Object.entries(definition.optional || {})) {
      if (depth > 20 || !rng.boolean()) continue
      const value = valueForSchema(field, rng, depth + 1)
      if (value !== undefined) output[key] = value
    }
    return output
  }
  throw new Error(`Unsupported schema kind ${String(definition.kind)}`)
}

function deepClone(value) {
  if (typeof value === 'bigint') return BigInt(value)
  if (Buffer.isBuffer(value)) return Buffer.from(value)
  if (Array.isArray(value)) return value.map(deepClone)
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, deepClone(item)]))
  return value
}

function firstMutablePath(definition, value, path = []) {
  if (!definition || value === undefined) return null
  if (definition.kind === 'lazy') return firstMutablePath(definition.resolver(), value, path)
  if (definition.kind === 'optional' || definition.kind === 'nullable') return firstMutablePath(definition.value, value, path)
  if (definition.kind === 'object') {
    for (const [key, field] of Object.entries(definition.required || {})) {
      const nested = firstMutablePath(field, value?.[key], [...path, key])
      if (nested) return nested
    }
    return { path, definition }
  }
  if (definition.kind === 'array' && Array.isArray(value) && value.length) return firstMutablePath(definition.items, value[0], [...path, 0])
  if (definition.kind === 'tuple' && Array.isArray(value) && value.length) return firstMutablePath(definition.items[0], value[0], [...path, 0])
  if (definition.kind === 'union') return firstMutablePath(definition.variants[0], value, path)
  if (definition.kind === 'discriminatedUnion') {
    const variant = definition.variants[value?.[definition.discriminator]]
    return variant ? firstMutablePath(variant, value, path) : { path, definition }
  }
  return { path, definition }
}

function assignAt(root, path, value) {
  if (!path.length) return value
  const output = deepClone(root)
  let cursor = output
  for (let index = 0; index < path.length - 1; index += 1) cursor = cursor[path[index]]
  cursor[path.at(-1)] = value
  return output
}

export function invalidValueForSchema(definition, validValue) {
  if (definition.kind === 'object') {
    const required = Object.keys(definition.required || {})
    if (required.length) {
      const output = deepClone(validValue)
      delete output[required[0]]
      return output
    }
    return { ...deepClone(validValue), __unexpected_field__: true }
  }
  if (definition.kind === 'array') return 'not-an-array'
  if (definition.kind === 'tuple') return []
  if (definition.kind === 'string' || definition.kind === 'brand') return 42
  if (definition.kind === 'number' || definition.kind === 'bigint') return 'not-a-number'
  if (definition.kind === 'boolean') return 'not-a-boolean'
  if (definition.kind === 'bytes') return 'not-bytes'
  if (definition.kind === 'enum') return '__invalid_enum__'
  if (definition.kind === 'literal') return definition.value === null ? false : null
  if (definition.kind === 'discriminatedUnion') return { ...deepClone(validValue), [definition.discriminator]: '__invalid_variant__' }
  if (definition.kind === 'union') return Symbol('invalid')
  if (definition.kind === 'nullable') return Symbol('invalid-nullable')
  if (definition.kind === 'optional') return Symbol('invalid-optional')
  if (definition.kind === 'lazy') return invalidValueForSchema(definition.resolver(), validValue)
  const mutable = firstMutablePath(definition, validValue)
  return mutable ? assignAt(validValue, mutable.path, '__invalid__') : Symbol('invalid')
}

export function mutateStructuredValue(definition, validValue, rng = new DeterministicRandom()) {
  const mutations = []
  if (definition.kind === 'object') {
    const required = Object.keys(definition.required || {})
    if (required.length) {
      const missing = deepClone(validValue)
      delete missing[rng.pick(required)]
      mutations.push(missing)
    }
    mutations.push({ ...deepClone(validValue), __unexpected_field__: true })
  }
  const mutable = firstMutablePath(definition, validValue)
  if (mutable) mutations.push(assignAt(validValue, mutable.path, invalidValueForSchema(mutable.definition, mutable.path.length ? mutable.path.reduce((value, key) => value?.[key], validValue) : validValue)))
  return mutations
}

export function stableComparable(value) {
  if (typeof value === 'bigint') return `${value}n`
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return { $bytes: Buffer.from(value).toString('hex') }
  if (Array.isArray(value)) return value.map(stableComparable)
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, stableComparable(value[key])]))
  return value
}
