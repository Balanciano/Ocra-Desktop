const forbiddenKeys = new Set(['__proto__', 'constructor', 'prototype'])
const identifierPatterns = Object.freeze({
  Fingerprint: /^(?:[0-9a-fA-F]{64}|[0-9A-F]{2}(?::[0-9A-F]{2}){31})$/,
  NativeSessionId: /^[0-9a-fA-F-]{36}$/,
  ContactId: /^(?!gpq(?:file|dir|vault):v1:)[A-Za-z0-9:_-]{8,192}$/,
  GroupId: /^[0-9a-fA-F-]{36}$/,
  CapabilityId: /^(?:[0-9a-fA-F-]{36}|[A-Za-z0-9_-]{22})$/,
  RouteId: /^[A-Za-z0-9:_-]{1,128}$/,
  InviteId: /^[A-Za-z0-9:_-]{8,192}$/,
  GovernanceEpoch: /^(?:0|[1-9][0-9]{0,9})$/,
  RelayId: /^[A-Za-z0-9:_./-]{1,512}$/,
  OfflineBundleId: /^[A-Za-z0-9:_-]{8,192}$/,
  VaultHandle: /^gpqvault:v1:[0-9a-f]{64}$/,
  FileHandle: /^gpqfile:v1:[0-9a-f]{32}$/,
  DirectoryHandle: /^gpqdir:v1:[0-9a-f]{32}$/,
  TransferId: /^[A-Za-z0-9:_-]{8,192}$/,
  MessageId: /^[A-Za-z0-9:_-]{1,192}$/
})

function freeze(schema) {
  return Object.freeze(schema)
}

function freezeFields(fields) {
  return freeze({ ...fields })
}

export const schema = Object.freeze({
  null: freeze({ kind: 'null' }),
  boolean: freeze({ kind: 'boolean' }),
  string: options => freeze({ kind: 'string', maximum: 4096, ...options }),
  number: options => freeze({ kind: 'number', ...options }),
  integer: options => freeze({ kind: 'number', integer: true, ...options }),
  bigint: options => freeze({ kind: 'bigint', ...options }),
  bytes: options => freeze({ kind: 'bytes', maximum: 1024 * 1024, ...options }),
  literal: value => freeze({ kind: 'literal', value }),
  enum: values => freeze({ kind: 'enum', values: freeze([...values]) }),
  optional: value => freeze({ kind: 'optional', value }),
  nullable: value => freeze({ kind: 'nullable', value }),
  array: (items, options = {}) => freeze({ kind: 'array', items, maximum: 256, ...options }),
  tuple: items => freeze({ kind: 'tuple', items: freeze([...items]) }),
  record: (values, options = {}) => freeze({ kind: 'record', values, maximumProperties: 256, keyPattern: /^[A-Za-z0-9_.:/-]{1,256}$/, ...options }),
  union: (variants, options = {}) => freeze({ kind: 'union', variants: freeze([...variants]), ...options }),
  lazy: resolver => freeze({ kind: 'lazy', resolver }),
  object: (required = {}, optional = {}, options = {}) => freeze({
    kind: 'object',
    required: freezeFields(required),
    optional: freezeFields(optional),
    unknown: false,
    ...options
  }),
  discriminatedUnion: (discriminator, variants) => freeze({
    kind: 'discriminatedUnion',
    discriminator,
    variants: freezeFields(variants)
  }),
  brand: (name, options = {}) => {
    if (!identifierPatterns[name]) throw new Error(`Unknown IPC brand ${name}`)
    return freeze({ kind: 'brand', name, pattern: identifierPatterns[name], maximum: 512, ...options })
  }
})

export function object(required = {}, optional = {}, options = {}) {
  return schema.object(required, optional, options)
}

export function optionalObject(optional = {}, options = {}) {
  return schema.object({}, optional, options)
}

function fail(path, detail) {
  throw new TypeError(`IPC schema violation at ${path}: ${detail}`)
}

function validateString(value, definition, path) {
  if (typeof value !== 'string') fail(path, 'expected string')
  if (definition.minimum != null && value.length < definition.minimum) fail(path, `minimum length is ${definition.minimum}`)
  if (definition.maximum != null && value.length > definition.maximum) fail(path, `maximum length is ${definition.maximum}`)
  if (definition.pattern && !definition.pattern.test(value)) fail(path, definition.kind === 'brand' ? `expected ${definition.name}` : 'string format is invalid')
  return value
}

function validateObjectPrototype(value, path) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Buffer.isBuffer(value) || value instanceof Uint8Array) fail(path, 'expected object')
  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) fail(path, 'object prototype is not permitted')
}

export function validateSchema(value, definition, path = '$') {
  if (!definition || typeof definition !== 'object') fail(path, 'schema is missing')
  if (definition.kind === 'lazy') return validateSchema(value, definition.resolver(), path)
  if (definition.kind === 'optional') {
    if (value === undefined) return value
    return validateSchema(value, definition.value, path)
  }
  if (definition.kind === 'nullable') {
    if (value === null) return value
    return validateSchema(value, definition.value, path)
  }
  if (definition.kind === 'null') {
    if (value !== null) fail(path, 'expected null')
    return value
  }
  if (definition.kind === 'boolean') {
    if (typeof value !== 'boolean') fail(path, 'expected boolean')
    return value
  }
  if (definition.kind === 'string' || definition.kind === 'brand') return validateString(value, definition, path)
  if (definition.kind === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) fail(path, 'expected finite number')
    if (definition.integer && !Number.isInteger(value)) fail(path, 'expected integer')
    if (definition.minimum != null && value < definition.minimum) fail(path, `minimum value is ${definition.minimum}`)
    if (definition.maximum != null && value > definition.maximum) fail(path, `maximum value is ${definition.maximum}`)
    return value
  }
  if (definition.kind === 'bigint') {
    if (typeof value !== 'bigint') fail(path, 'expected bigint')
    if (definition.minimum != null && value < BigInt(definition.minimum)) fail(path, `minimum value is ${definition.minimum}`)
    if (definition.maximum != null && value > BigInt(definition.maximum)) fail(path, `maximum value is ${definition.maximum}`)
    return value
  }
  if (definition.kind === 'bytes') {
    if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) fail(path, 'expected byte array')
    if (definition.minimum != null && value.byteLength < definition.minimum) fail(path, `minimum byte length is ${definition.minimum}`)
    if (definition.maximum != null && value.byteLength > definition.maximum) fail(path, `maximum byte length is ${definition.maximum}`)
    return value
  }
  if (definition.kind === 'literal') {
    if (value !== definition.value) fail(path, `expected ${JSON.stringify(definition.value)}`)
    return value
  }
  if (definition.kind === 'enum') {
    if (!definition.values.includes(value)) fail(path, 'value is not in the allowed set')
    return value
  }
  if (definition.kind === 'array') {
    if (!Array.isArray(value)) fail(path, 'expected array')
    if (definition.minimum != null && value.length < definition.minimum) fail(path, `minimum item count is ${definition.minimum}`)
    if (definition.maximum != null && value.length > definition.maximum) fail(path, `maximum item count is ${definition.maximum}`)
    value.forEach((item, index) => validateSchema(item, definition.items, `${path}[${index}]`))
    return value
  }
  if (definition.kind === 'tuple') {
    if (!Array.isArray(value) || value.length !== definition.items.length) fail(path, `expected tuple with ${definition.items.length} items`)
    definition.items.forEach((item, index) => validateSchema(value[index], item, `${path}[${index}]`))
    return value
  }
  if (definition.kind === 'record') {
    validateObjectPrototype(value, path)
    const keys = Object.keys(value)
    if (definition.maximumProperties != null && keys.length > definition.maximumProperties) fail(path, 'record has too many fields')
    for (const key of keys) {
      if (forbiddenKeys.has(key)) fail(path, `field ${key} is forbidden`)
      if (definition.keyPattern && !definition.keyPattern.test(key)) fail(path, `record key ${key} is invalid`)
      validateSchema(value[key], definition.values, `${path}.${key}`)
    }
    return value
  }
  if (definition.kind === 'union') {
    const errors = []
    for (const variant of definition.variants) {
      try {
        validateSchema(value, variant, path)
        return value
      } catch (error) {
        errors.push(error.message)
      }
    }
    fail(path, `value did not match any union variant${errors.length ? `: ${errors[0]}` : ''}`)
  }
  if (definition.kind === 'discriminatedUnion') {
    validateObjectPrototype(value, path)
    const discriminator = value[definition.discriminator]
    if (typeof discriminator !== 'string') fail(`${path}.${definition.discriminator}`, 'union discriminator is missing')
    const variant = definition.variants[discriminator]
    if (!variant) fail(`${path}.${definition.discriminator}`, `invalid union variant ${discriminator}`)
    return validateSchema(value, variant, path)
  }
  if (definition.kind === 'object') {
    validateObjectPrototype(value, path)
    const keys = Object.keys(value)
    if (definition.maximumProperties != null && keys.length > definition.maximumProperties) fail(path, 'object has too many fields')
    for (const key of keys) {
      if (forbiddenKeys.has(key)) fail(path, `field ${key} is forbidden`)
      if (!Object.hasOwn(definition.required, key) && !Object.hasOwn(definition.optional, key) && definition.unknown === false) fail(path, `unknown field ${key}`)
    }
    for (const [key, fieldSchema] of Object.entries(definition.required)) {
      if (!Object.hasOwn(value, key)) fail(`${path}.${key}`, 'required field is missing')
      validateSchema(value[key], fieldSchema, `${path}.${key}`)
    }
    for (const [key, fieldSchema] of Object.entries(definition.optional)) {
      if (Object.hasOwn(value, key) && value[key] !== undefined) validateSchema(value[key], fieldSchema, `${path}.${key}`)
    }
    return value
  }
  fail(path, `unsupported schema kind ${String(definition.kind)}`)
}

export const brands = Object.freeze(Object.fromEntries(Object.keys(identifierPatterns).map(name => [name, schema.brand(name)])))
export const brandNames = Object.freeze(Object.keys(identifierPatterns))
