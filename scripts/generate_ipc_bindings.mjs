import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ipcEndpoints, ipcEvents } from '../electron/ipc/registry.mjs'
import { brandNames } from '../electron/ipc/schemas.mjs'
import { nativeBackendCommandDefinitions, nativeCommandDefinitions } from '../electron/ipc/nativeCommands.mjs'
import { protocolSchemaManifest } from '../electron/protocolSerialization.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const generatedDirectory = path.join(root, 'electron', 'ipc', 'generated')
const typeDirectory = path.join(root, 'ui', 'src', 'ipc')
const nativeDirectory = path.join(root, 'backend', 'src', 'generated')
const protocolManifest = protocolSchemaManifest()

function identifier(value) {
  return String(value).replace(/[^A-Za-z0-9_$]/g, '_').replace(/^[^A-Za-z_$]/, '_$&')
}

function pascal(value) {
  return String(value).split(/[^A-Za-z0-9]+/).filter(Boolean).map(part => part[0].toUpperCase() + part.slice(1)).join('') || 'Value'
}

function argumentsFor(definition) {
  return definition.binding.args.map(identifier)
}

function hasRequiredFields(definition) {
  return definition?.kind === 'object' && Object.keys(definition.required || {}).length > 0
}

function preloadFunction(definition) {
  const channel = JSON.stringify(definition.channel)
  const args = argumentsFor(definition)
  const parameters = args.map(name => name === 'payload' || (definition.binding.style === 'spread' && !hasRequiredFields(definition.request)) ? `${name} = {}` : name).join(', ')
  if (definition.binding.style === 'empty') return `  ${identifier(definition.binding.method)}: () => invoke(${channel}, {}),`
  if (definition.binding.style === 'spread') return `  ${identifier(definition.binding.method)}: (${parameters}) => invoke(${channel}, ${args[0]} || {}),`
  if (definition.binding.style === 'wrapped') return `  ${identifier(definition.binding.method)}: (${parameters}) => invoke(${channel}, { ${args[0]} }),`
  if (definition.binding.style === 'boolean') return `  ${identifier(definition.binding.method)}: (${parameters}) => invoke(${channel}, { ${args[0]}: Boolean(${args[0]}) }),`
  return `  ${identifier(definition.binding.method)}: (${parameters}) => invoke(${channel}, { ${args.join(', ')} }),`
}

function schemaType(definition, seen = new Set()) {
  if (!definition) return 'never'
  if (definition.kind === 'lazy') return 'DataValue'
  if (definition.kind === 'optional') return schemaType(definition.value, seen)
  if (definition.kind === 'nullable') return `${schemaType(definition.value, seen)} | null`
  if (definition.kind === 'null') return 'null'
  if (definition.kind === 'boolean') return 'boolean'
  if (definition.kind === 'string') return 'string'
  if (definition.kind === 'brand') return definition.name
  if (definition.kind === 'number') return 'number'
  if (definition.kind === 'bigint') return 'bigint'
  if (definition.kind === 'bytes') return 'Uint8Array'
  if (definition.kind === 'literal') return JSON.stringify(definition.value)
  if (definition.kind === 'enum') return definition.values.map(value => JSON.stringify(value)).join(' | ') || 'never'
  if (definition.kind === 'array') return `Array<${schemaType(definition.items, seen)}>`
  if (definition.kind === 'tuple') return `[${definition.items.map(item => schemaType(item, seen)).join(', ')}]`
  if (definition.kind === 'record') return `{ [key: string]: ${schemaType(definition.values, seen)} }`
  if (definition.kind === 'union') return definition.variants.map(item => schemaType(item, seen)).join(' | ')
  if (definition.kind === 'discriminatedUnion') return Object.values(definition.variants).map(item => schemaType(item, seen)).join(' | ')
  if (definition.kind === 'object') {
    if (seen.has(definition)) return 'DataValue'
    const nextSeen = new Set(seen)
    nextSeen.add(definition)
    const required = Object.entries(definition.required || {}).map(([name, field]) => `${JSON.stringify(name)}: ${schemaType(field, nextSeen)}`)
    const optional = Object.entries(definition.optional || {}).map(([name, field]) => `${JSON.stringify(name)}?: ${schemaType(field, nextSeen)}`)
    const index = definition.unknown === true ? '[key: string]: DataValue | undefined' : ''
    return `{ ${[...required, ...optional, index].filter(Boolean).join('; ')} }`
  }
  throw new Error(`Unsupported TypeScript schema kind ${definition.kind}`)
}

function methodType(definition) {
  const args = argumentsFor(definition)
  const request = definition.request
  let parameters = ''
  if (definition.binding.style === 'spread') {
    const optional = hasRequiredFields(request) ? '' : '?'
    parameters = `${args[0]}${optional}: ${schemaType(request)}`
  } else if (definition.binding.style !== 'empty') {
    parameters = args.map(name => {
      const required = request.required?.[name]
      const optional = request.optional?.[name]
      return `${name}${required ? '' : '?'}: ${schemaType(required || optional)}`
    }).join(', ')
  }
  return `  ${identifier(definition.binding.method)}(${parameters}): Promise<${schemaType(definition.response)}>`
}

function protocolRuleType(rule) {
  if (rule.type === 'string') return 'string'
  if (rule.type === 'integer') return 'number'
  if (rule.type === 'boolean') return 'boolean'
  if (rule.type === 'bytes') return 'Uint8Array'
  if (rule.type === 'array') return 'Array<DataValue>'
  if (rule.type === 'object') return '{ [key: string]: DataValue }'
  throw new Error(`Unsupported protocol rule ${rule.type}`)
}

function protocolType(name, definition) {
  const fields = [
    ...Object.entries(definition.requiredFields).map(([field, rule]) => `${JSON.stringify(field)}: ${protocolRuleType(rule)}`),
    ...Object.entries(definition.optionalFields).map(([field, rule]) => `${JSON.stringify(field)}?: ${protocolRuleType(rule)}`)
  ]
  return `{ schema: ${JSON.stringify(name)}; protocolId: ${definition.protocolId}; messageType: ${definition.messageType}; value: { ${fields.join('; ')} } }`
}

const exposed = ipcEndpoints.filter(item => item.expose)
const eventNameByChannel = Object.fromEntries(ipcEvents.map(item => [item.channel, item.name]))
const authorizationPolicies = Object.fromEntries(ipcEndpoints.map(item => [item.channel, item.authorizationPolicy]))
const preloadBindingBody = `const EVENT_NAME_BY_CHANNEL = Object.freeze(${JSON.stringify(eventNameByChannel, null, 2)})
const AUTHORIZATION_POLICIES = Object.freeze(${JSON.stringify(authorizationPolicies, null, 2)})

const PRELOAD_BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
function preloadBytesToBase64(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value)
  let output = ''
  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index]
    const second = index + 1 < bytes.length ? bytes[index + 1] : 0
    const third = index + 2 < bytes.length ? bytes[index + 2] : 0
    const packed = (first << 16) | (second << 8) | third
    output += PRELOAD_BASE64_ALPHABET[(packed >>> 18) & 63]
    output += PRELOAD_BASE64_ALPHABET[(packed >>> 12) & 63]
    output += index + 1 < bytes.length ? PRELOAD_BASE64_ALPHABET[(packed >>> 6) & 63] : '='
    output += index + 2 < bytes.length ? PRELOAD_BASE64_ALPHABET[packed & 63] : '='
  }
  return output
}
function preloadBase64url(value) {
  return preloadBytesToBase64(value).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '')
}

function createPreloadBindings({ ipcRenderer, webUtils, trustedEventTarget = globalThis }) {
  const currentCryptoProvider = () => trustedEventTarget?.crypto || globalThis.crypto
  const randomValue = (cryptoProvider, length) => {
    const value = new Uint8Array(length)
    cryptoProvider.getRandomValues(value)
    return value
  }
  const hex = value => Array.from(value, byte => byte.toString(16).padStart(2, '0')).join('')
  const base64url = preloadBase64url
  let presenceSessionPromise = null
  let latestGestureProof = Promise.resolve()
  const ensurePresenceSession = async () => {
    if (presenceSessionPromise) return await presenceSessionPromise
    presenceSessionPromise = (async () => {
      const cryptoProvider = currentCryptoProvider()
      if (!cryptoProvider?.getRandomValues || !cryptoProvider?.subtle) throw new Error('Web Crypto is required for trusted user-presence proofs')
      const presenceSessionId = hex(randomValue(cryptoProvider, 16))
      const presenceSecretBytes = randomValue(cryptoProvider, 32)
      const presenceSecret = base64url(presenceSecretBytes)
      const presenceKey = await cryptoProvider.subtle.importKey('raw', presenceSecretBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      presenceSecretBytes.fill(0)
      const state = { cryptoProvider, presenceSessionId, presenceKey, gestureSequence: 0 }
      ipcRenderer.send('gpq:presence:register:v1', { sessionId: presenceSessionId, secret: presenceSecret })
      return state
    })().catch(error => {
      presenceSessionPromise = null
      throw error
    })
    return await presenceSessionPromise
  }
  const recordTrustedGesture = event => {
    if (!event || event.isTrusted !== true) return
    latestGestureProof = latestGestureProof.then(async () => {
      const state = await ensurePresenceSession()
      const sequence = ++state.gestureSequence
      const timestamp = Date.now()
      const nonce = hex(randomValue(state.cryptoProvider, 16))
      const message = new TextEncoder().encode([state.presenceSessionId, sequence, timestamp, nonce].join('\\0'))
      const mac = base64url(new Uint8Array(await state.cryptoProvider.subtle.sign('HMAC', state.presenceKey, message)))
      message.fill(0)
      ipcRenderer.send('gpq:presence:gesture:v1', { sessionId: state.presenceSessionId, sequence, timestamp, nonce, mac })
    }).catch(() => {})
  }
  if (trustedEventTarget && typeof trustedEventTarget.addEventListener === 'function') {
    for (const name of ['pointerdown', 'keydown', 'touchstart']) trustedEventTarget.addEventListener(name, recordTrustedGesture, { capture: true, passive: true })
  }
  // Presence crypto is best-effort at preload startup. The bridge must still be
  // exposed when Web Crypto is unavailable, while presence-protected operations
  // continue to fail closed until a trusted proof can be created.
  void ensurePresenceSession().catch(() => {})
  let contactWriteTail = Promise.resolve()
  let pendingContactWrites = 0
  const invoke = async (channel, request) => {
    const serializedRequest = codec.encodePayload(request)
    if (channel === 'contacts:save') {
      if (pendingContactWrites >= 32) throw new Error('Too many pending contact updates')
      pendingContactWrites++
      const operation = contactWriteTail.then(() => dispatch(channel, serializedRequest))
      contactWriteTail = operation.catch(() => {})
      try { return await operation } finally { pendingContactWrites-- }
    }
    return dispatch(channel, serializedRequest)
  }
  const dispatch = async (channel, serializedRequest) => {
    const policy = AUTHORIZATION_POLICIES[channel]
    const authorizationContext = {}
    if (policy?.requiredRecentUserGesture || policy?.destructiveConfirmationCapability) {
      await ensurePresenceSession()
      await latestGestureProof
      authorizationContext.presenceCapability = await ipcRenderer.invoke('gpq:presence:mint:v1', channel)
    }
    const serializedResponse = await ipcRenderer.invoke('gpq:invoke:v1', channel, serializedRequest, authorizationContext)
    return codec.decodePayload(serializedResponse)
  }
  const bindings = {
${exposed.map(preloadFunction).join('\n')}
  }
  const onEvent = callback => {
    if (typeof callback !== 'function') throw new TypeError('An event callback is required')
    const handler = (_event, serialized) => {
      const envelope = codec.decodePayload(serialized)
      const eventName = EVENT_NAME_BY_CHANNEL[envelope?.channel]
      if (eventName) callback({ event: eventName, payload: envelope.payload })
    }
    ipcRenderer.on('gpq:event:v1', handler)
    return () => ipcRenderer.removeListener('gpq:event:v1', handler)
  }
  return Object.freeze({
    ...bindings,
    onEvent,
    onNetworkPrivacyUpdate: callback => onEvent(message => {
      if (message?.event === 'networkPrivacyUpdate') callback(message.payload || {})
    }),
    onMediaRelayPacket: callback => onEvent(message => {
      if (message?.event === 'mediaRelayPacket') callback(message.payload?.packet)
    }),
    onMediaRelayStatus: callback => onEvent(message => {
      if (message?.event === 'mediaRelayStatus') callback(message.payload || {})
    }),
    getPathForFile: async file => {
      const resolved = webUtils.getPathForFile(file)
      if (!resolved) return null
      return await invoke('file:registerDropped', { path: resolved })
    }
  })
}`

const preloadSource = `'use strict'

const codec = require('../codec.cjs')

${preloadBindingBody}

module.exports = Object.freeze({ createPreloadBindings })
`

const sandboxCodecSource = `const PRELOAD_BINARY_TAG = 'gpq.binary.v1'
const PRELOAD_BIGINT_TAG = 'gpq.bigint.v1'

function preloadDecodeBase64(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\\s+/g, '')
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) throw new TypeError('Invalid base64 payload')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  const output = []
  for (let index = 0; index < padded.length; index += 4) {
    const a = PRELOAD_BASE64_ALPHABET.indexOf(padded[index])
    const b = PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 1])
    const c = padded[index + 2] === '=' ? -1 : PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 2])
    const d = padded[index + 3] === '=' ? -1 : PRELOAD_BASE64_ALPHABET.indexOf(padded[index + 3])
    if (a < 0 || b < 0 || (padded[index + 2] !== '=' && c < 0) || (padded[index + 3] !== '=' && d < 0)) throw new TypeError('Invalid base64 payload')
    output.push((a << 2) | (b >>> 4))
    if (c >= 0) output.push(((b & 15) << 4) | (c >>> 2))
    if (d >= 0) output.push(((c & 3) << 6) | d)
  }
  return Uint8Array.from(output)
}

function preloadEncodePayload(value) {
  return JSON.stringify(value, (_key, item) => {
    if (typeof item === 'bigint') return { $type: PRELOAD_BIGINT_TAG, value: item.toString() }
    if (item?.type === 'Buffer' && Array.isArray(item.data)) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(Uint8Array.from(item.data)) }
    }
    if (item instanceof ArrayBuffer) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(new Uint8Array(item)) }
    }
    if (ArrayBuffer.isView(item)) {
      return { $type: PRELOAD_BINARY_TAG, value: preloadBytesToBase64(new Uint8Array(item.buffer, item.byteOffset, item.byteLength)) }
    }
    return item
  })
}

function preloadDecodePayload(serialized) {
  return JSON.parse(serialized, (_key, item) => {
    if (!item || typeof item !== 'object') return item
    if (item.$type === PRELOAD_BIGINT_TAG && typeof item.value === 'string' && /^-?\\d+$/.test(item.value)) return BigInt(item.value)
    if (item.$type === PRELOAD_BINARY_TAG && typeof item.value === 'string') return preloadDecodeBase64(item.value)
    return item
  })
}

const codec = Object.freeze({ encodePayload: preloadEncodePayload, decodePayload: preloadDecodePayload })`

const sandboxPreloadSource = `'use strict'

// This file is generated as a single sandbox-compatible preload. Electron's
// sandboxed preload loader intentionally permits require('electron') but does
// not permit arbitrary local CommonJS require() calls.
const { contextBridge, ipcRenderer, webUtils } = require('electron')

${sandboxCodecSource}

${preloadBindingBody}

contextBridge.exposeInMainWorld('gpq', createPreloadBindings({ ipcRenderer, webUtils }))
`


const channelEntries = ipcEndpoints.map(item => {
  const key = item.channel.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_|_$/g, '').toUpperCase()
  return `  ${key}: ${JSON.stringify(item.channel)}`
})
const eventEntries = ipcEvents.map(item => `  ${identifier(item.name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase())}: ${JSON.stringify(item.channel)}`)
const mainSource = `export const IPC_CHANNELS = Object.freeze({
${channelEntries.join(',\n')}
})

export const IPC_EVENT_CHANNELS = Object.freeze({
${eventEntries.join(',\n')}
})

export const GENERATED_IPC_AUTHORIZATION_POLICIES = Object.freeze(${JSON.stringify(Object.fromEntries(ipcEndpoints.map(item => [item.channel, item.authorizationPolicy])), null, 2)})
export const GENERATED_IPC_CONTROLLERS = Object.freeze(${JSON.stringify(Object.fromEntries(ipcEndpoints.map(item => [item.channel, item.controller])), null, 2)})
export const GENERATED_FILE_ACCESS = Object.freeze(${JSON.stringify(Object.fromEntries(ipcEndpoints.map(item => [item.channel, item.fileAccess])), null, 2)})
export const GENERATED_EVENT_LIMITS = Object.freeze(${JSON.stringify(Object.fromEntries(ipcEvents.map(item => [item.channel, item.maximumBytes])), null, 2)})

export function assertGeneratedRegistry(endpoints, events) {
  const generated = Object.values(IPC_CHANNELS)
  const runtime = endpoints.map(item => item.channel)
  if (generated.length !== runtime.length || generated.some((channel, index) => channel !== runtime[index])) throw new Error('Generated main-process IPC bindings are stale')
  const generatedEvents = Object.values(IPC_EVENT_CHANNELS)
  const runtimeEvents = events.map(item => item.channel)
  if (generatedEvents.length !== runtimeEvents.length || generatedEvents.some((channel, index) => channel !== runtimeEvents[index])) throw new Error('Generated renderer-event bindings are stale')
  for (const endpoint of endpoints) {
    if (JSON.stringify(GENERATED_IPC_AUTHORIZATION_POLICIES[endpoint.channel]) !== JSON.stringify(endpoint.authorizationPolicy)) throw new Error(\`Generated authorization policy is stale for \${endpoint.channel}\`)
    if (GENERATED_IPC_CONTROLLERS[endpoint.channel] !== endpoint.controller) throw new Error(\`Generated controller ownership is stale for \${endpoint.channel}\`)
    if (JSON.stringify(GENERATED_FILE_ACCESS[endpoint.channel]) !== JSON.stringify(endpoint.fileAccess)) throw new Error(\`Generated filesystem access policy is stale for \${endpoint.channel}\`)
  }
  for (const event of events) if (GENERATED_EVENT_LIMITS[event.channel] !== event.maximumBytes) throw new Error(\`Generated event limit is stale for \${event.channel}\`)
  return true
}
`

const controllerContracts = Object.fromEntries([...new Set(ipcEndpoints.map(item => item.controller))].sort().map(name => [name, ipcEndpoints.filter(item => item.controller === name).map(item => item.channel)]))
const controllerSource = `export const GENERATED_CONTROLLER_CONTRACTS = Object.freeze(${JSON.stringify(controllerContracts, null, 2)})

export function assertControllerContract(name, handlers) {
  const expected = GENERATED_CONTROLLER_CONTRACTS[name]
  if (!expected) throw new Error(\`Unknown generated IPC controller \${name}\`)
  const actual = Object.keys(handlers).sort()
  const wanted = [...expected].sort()
  if (actual.length !== wanted.length || actual.some((channel, index) => channel !== wanted[index])) {
    const missing = wanted.filter(channel => !actual.includes(channel))
    const extra = actual.filter(channel => !wanted.includes(channel))
    throw new Error(\`IPC controller \${name} is not exhaustive; missing=[\${missing.join(', ')}] extra=[\${extra.join(', ')}]\`)
  }
  return true
}
`

const eventUnion = ipcEvents.map(item => `{ event: ${JSON.stringify(item.name)}; payload: ${schemaType(item.payload)} }`).join(' |\n  ')
const protocolUnion = Object.entries(protocolManifest).map(([name, definition]) => protocolType(name, definition)).join(' |\n  ')
const nativeRequestUnion = nativeCommandDefinitions.map(definition => `{ command: ${JSON.stringify(definition.command)}; request: ${schemaType(definition.request)}; response: ${schemaType(definition.response)} }`).join(' |\n  ')
const nativeInvokerCases = nativeCommandDefinitions.map(definition => `    case ${JSON.stringify(definition.command)}: return await api.${definition.method}({ ...payload, ...(nativeSessionId ? { nativeSessionId } : {}) })`).join('\n')
const eventAdapterSource = `export const GPQ_EVENT_NAMES = Object.freeze(${JSON.stringify(ipcEvents.map(item => item.name), null, 2)})

const EVENT_NAME_SET = new Set(GPQ_EVENT_NAMES)

export function createGpqEventAdapter(handlers, options = {}) {
  if (!handlers || typeof handlers !== 'object') throw new TypeError('Event handlers must be an object')
  const unknown = Object.keys(handlers).filter(name => !EVENT_NAME_SET.has(name))
  if (unknown.length) throw new Error(\`Unknown generated GPQ event handlers: \${unknown.join(', ')}\`)
  const onUnhandled = typeof options.onUnhandled === 'function' ? options.onUnhandled : null
  const onError = typeof options.onError === 'function' ? options.onError : null
  return message => {
    const event = String(message?.event || '')
    if (!EVENT_NAME_SET.has(event)) {
      if (onUnhandled) onUnhandled(event, message?.payload)
      return false
    }
    const handler = handlers[event]
    if (typeof handler !== 'function') {
      if (onUnhandled) onUnhandled(event, message?.payload)
      return false
    }
    try {
      handler(message?.payload || {})
      return true
    } catch (error) {
      if (onError) {
        onError(error, event, message?.payload)
        return false
      }
      throw error
    }
  }
}

export function createGpqEventSwitchAdapter(handler, options = {}) {
  if (typeof handler !== 'function') throw new TypeError('An event switch handler is required')
  return createGpqEventAdapter(Object.fromEntries(GPQ_EVENT_NAMES.map(event => [event, payload => handler({ event, payload })])), options)
}

export function subscribeToGpqEvents(api, handlers, options = {}) {
  if (!api || typeof api.onEvent !== 'function') throw new TypeError('The generated GPQ event API is unavailable')
  return api.onEvent(createGpqEventAdapter(handlers, options))
}
`

const nativeInvokerSource = `export async function invokeNativeCommand(api, command, payload = {}, nativeSessionId = '') {
  if (!api || typeof api !== 'object') throw new TypeError('The generated native IPC API is unavailable')
  switch (command) {
${nativeInvokerCases}
    default: throw new Error(\`Unknown generated native command: \${String(command)}\`)
  }
}
`

const typeSource = `export type Brand<Value, Name extends string> = Value & { readonly __brand: Name }
${brandNames.map(name => `export type ${name} = Brand<string, '${name}'>`).join('\n')}
export type DataScalar = string | number | boolean | bigint | Uint8Array | null
export type DataValue = DataScalar | Array<DataValue> | { [key: string]: DataValue | undefined }
export type GpqEvent =
  ${eventUnion}
export type GpqEventName = GpqEvent['event']
export type GpqEventHandlers = { [Name in GpqEventName]?: (payload: Extract<GpqEvent, { event: Name }>['payload']) => void }
export type NativeCommandContract =
  ${nativeRequestUnion}
export type ProtocolMessage =
  ${protocolUnion}
export interface GpqApi {
${exposed.map(methodType).join('\n')}
  onEvent(callback: (message: GpqEvent) => void): () => void
  onNetworkPrivacyUpdate(callback: (value: Extract<GpqEvent, { event: 'networkPrivacyUpdate' }>['payload']) => void): () => void
  onMediaRelayPacket(callback: (value: Extract<GpqEvent, { event: 'mediaRelayPacket' }>['payload']['packet']) => void): () => void
  onMediaRelayStatus(callback: (value: Extract<GpqEvent, { event: 'mediaRelayStatus' }>['payload']) => void): () => void
  getPathForFile(file: File): Promise<FileHandle | null>
}
declare global {
  interface Window {
    gpq: GpqApi
  }
}
export {}
`

const cppReserved = new Set(['alignas', 'alignof', 'and', 'and_eq', 'asm', 'auto', 'bitand', 'bitor', 'bool', 'break', 'case', 'catch', 'char', 'class', 'compl', 'concept', 'const', 'consteval', 'constexpr', 'constinit', 'const_cast', 'continue', 'co_await', 'co_return', 'co_yield', 'decltype', 'default', 'delete', 'do', 'double', 'dynamic_cast', 'else', 'enum', 'explicit', 'export', 'extern', 'false', 'float', 'for', 'friend', 'goto', 'if', 'inline', 'int', 'long', 'mutable', 'namespace', 'new', 'noexcept', 'not', 'not_eq', 'nullptr', 'operator', 'or', 'or_eq', 'private', 'protected', 'public', 'register', 'reinterpret_cast', 'requires', 'return', 'short', 'signed', 'sizeof', 'static', 'static_assert', 'static_cast', 'struct', 'switch', 'template', 'this', 'thread_local', 'throw', 'true', 'try', 'typedef', 'typeid', 'typename', 'union', 'unsigned', 'using', 'virtual', 'void', 'volatile', 'wchar_t', 'while', 'xor', 'xor_eq'])

function cppIdentifier(value) {
  let result = identifier(value).replace(/\$/g, '_')
  if (cppReserved.has(result)) result += '_'
  return result
}

function cppType(definition) {
  if (!definition) return 'QCborValue'
  if (definition.kind === 'optional' || definition.kind === 'nullable') return `std::optional<${cppType(definition.value)}>`
  if (definition.kind === 'null') return 'std::nullptr_t'
  if (definition.kind === 'boolean') return 'bool'
  if (definition.kind === 'string' || definition.kind === 'brand' || definition.kind === 'enum' || definition.kind === 'literal') return 'QString'
  if (definition.kind === 'number') return definition.integer ? 'qint64' : 'double'
  if (definition.kind === 'bigint') return 'qint64'
  if (definition.kind === 'bytes') return 'QByteArray'
  if (definition.kind === 'array') return `QVector<${cppType(definition.items)}>`
  if (definition.kind === 'tuple' || definition.kind === 'record' || definition.kind === 'union' || definition.kind === 'lazy' || definition.kind === 'discriminatedUnion') return 'QCborValue'
  if (definition.kind === 'object') return 'QCborMap'
  throw new Error(`Unsupported C++ schema kind ${definition.kind}`)
}

function cppStruct(name, definition) {
  if (definition.kind !== 'object') return `struct ${name} {\n    ${cppType(definition)} value{};\n};`
  const required = Object.entries(definition.required || {}).map(([field, value]) => `    ${cppType(value)} ${cppIdentifier(field)}{};`)
  const optional = Object.entries(definition.optional || {}).map(([field, value]) => `    std::optional<${cppType(value)}> ${cppIdentifier(field)};`)
  return `struct ${name} {\n${[...required, ...optional].join('\n')}\n};`
}

function protocolCppType(rule) {
  if (rule.type === 'string') return 'QString'
  if (rule.type === 'integer') return 'qint64'
  if (rule.type === 'boolean') return 'bool'
  if (rule.type === 'bytes') return 'QByteArray'
  if (rule.type === 'array') return 'QCborArray'
  if (rule.type === 'object') return 'QCborMap'
  throw new Error(`Unsupported C++ protocol rule ${rule.type}`)
}

function protocolCppStruct(name, definition) {
  const required = Object.entries(definition.requiredFields).map(([field, rule]) => `    ${protocolCppType(rule)} ${cppIdentifier(field)}{};`)
  const optional = Object.entries(definition.optionalFields).map(([field, rule]) => `    std::optional<${protocolCppType(rule)}> ${cppIdentifier(field)};`)
  return `struct Protocol${pascal(name)} {\n    static constexpr quint16 protocolId = ${definition.protocolId};\n    static constexpr quint16 protocolMessageType = ${definition.messageType};\n${[...required, ...optional].join('\n')}\n};`
}

const endpointEnums = ipcEndpoints.map(item => `    ${pascal(item.channel)}`).join(',\n')
const nativeEnums = nativeBackendCommandDefinitions.map(item => `    ${pascal(item.command)}`).join(',\n')
const nativeCases = nativeBackendCommandDefinitions.map(item => `        case NativeCommand::${pascal(item.command)}: return QStringLiteral(${JSON.stringify(item.command)});`).join('\n')
const nativeParsers = nativeBackendCommandDefinitions.map(item => `    if (value == QStringView{u${JSON.stringify(item.command)}}) return NativeCommand::${pascal(item.command)};`).join('\n')
const nativeDispatchCases = nativeBackendCommandDefinitions.map(item => `        case NativeCommand::${pascal(item.command)}: return std::forward<Handler>(handler)(std::integral_constant<NativeCommand, NativeCommand::${pascal(item.command)}>{});`).join('\n')
const endpointStructs = ipcEndpoints.flatMap(item => {
  const base = pascal(item.channel)
  return [cppStruct(`${base}Request`, item.request), cppStruct(`${base}Response`, item.response)]
}).join('\n\n')
const nativeCommandStructs = nativeBackendCommandDefinitions.filter(item => item.internal).flatMap(item => {
  const base = `Native${pascal(item.command)}`
  return [cppStruct(`${base}Request`, item.request), cppStruct(`${base}Response`, item.response)]
}).join('\n\n')
const protocolStructs = Object.entries(protocolManifest).map(([name, definition]) => protocolCppStruct(name, definition)).join('\n\n')
const protocolCppUnion = Object.keys(protocolManifest).map(name => `Protocol${pascal(name)}`).join(', ')
const cppSource = `#pragma once

#include <QByteArray>
#include <QCborArray>
#include <QCborMap>
#include <QCborValue>
#include <QString>
#include <QStringView>
#include <QVector>
#include <cstddef>
#include <exception>
#include <optional>
#include <type_traits>
#include <utility>
#include <variant>

namespace gpq::ipc {

enum class Endpoint {
${endpointEnums}
};

enum class NativeCommand {
${nativeEnums}
};

inline QString nativeCommandName(NativeCommand command) {
    switch (command) {
${nativeCases}
    }
    return {};
}

inline std::optional<NativeCommand> parseNativeCommand(QStringView value) {
${nativeParsers}
    return std::nullopt;
}

template <typename Handler>
decltype(auto) dispatchNativeCommand(NativeCommand command, Handler&& handler) {
    switch (command) {
${nativeDispatchCases}
    }
    std::terminate();
}

${endpointStructs}

${nativeCommandStructs}

${protocolStructs}

using ProtocolMessage = std::variant<${protocolCppUnion}>;

inline constexpr std::size_t endpointCount = ${ipcEndpoints.length};
inline constexpr std::size_t nativeCommandCount = ${nativeBackendCommandDefinitions.length};
inline constexpr std::size_t protocolMessageCount = ${Object.keys(protocolManifest).length};

}
`

const outputs = [
  [path.join(root, 'electron', 'preload.cjs'), sandboxPreloadSource],
  [path.join(generatedDirectory, 'preloadBindings.cjs'), preloadSource],
  [path.join(generatedDirectory, 'mainBindings.mjs'), mainSource],
  [path.join(generatedDirectory, 'controllerBindings.mjs'), controllerSource],
  [path.join(typeDirectory, 'ipcTypes.d.ts'), typeSource],
  [path.join(typeDirectory, 'nativeCommandBindings.js'), nativeInvokerSource],
  [path.join(typeDirectory, 'eventAdapters.js'), eventAdapterSource],
  [path.join(nativeDirectory, 'IpcContracts.hpp'), cppSource]
]

if (process.argv.includes('--check')) {
  const stale = outputs.filter(([file, content]) => !fs.existsSync(file) || fs.readFileSync(file, 'utf8') !== content).map(([file]) => path.relative(root, file))
  if (stale.length) throw new Error(`Generated IPC bindings are stale: ${stale.join(', ')}`)
  process.stdout.write(`Verified ${exposed.length} renderer bindings, ${ipcEndpoints.length} main-process bindings, ${ipcEvents.length} renderer events, ${nativeCommandDefinitions.length} native commands, and ${Object.keys(protocolManifest).length} protocol messages.\n`)
} else {
  fs.mkdirSync(generatedDirectory, { recursive: true })
  fs.mkdirSync(typeDirectory, { recursive: true })
  fs.mkdirSync(nativeDirectory, { recursive: true })
  for (const [file, content] of outputs) fs.writeFileSync(file, content)
  process.stdout.write(`Generated ${exposed.length} renderer bindings, ${ipcEndpoints.length} main-process bindings, ${ipcEvents.length} renderer events, ${nativeCommandDefinitions.length} native commands, and ${Object.keys(protocolManifest).length} protocol messages.\n`)
}
