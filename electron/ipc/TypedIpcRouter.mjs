import codec from './codec.cjs'
import { ipcEndpointByChannel, ipcEndpoints, ipcEventByChannel, ipcEvents } from './registry.mjs'
import { validateSchema } from './schemas.mjs'
import { assertGeneratedRegistry } from './generated/mainBindings.mjs'

const invokeTransport = 'gpq:invoke:v1'
const eventTransport = 'gpq:event:v1'
const presenceRegisterTransport = 'gpq:presence:register:v1'
const presenceGestureTransport = 'gpq:presence:gesture:v1'
const presenceMintTransport = 'gpq:presence:mint:v1'

function byteLength(value) {
  return Buffer.byteLength(value, 'utf8')
}

function rejectRawFilesystemPaths(value, location = '$', seen = new WeakSet()) {
  if (value == null || typeof value !== 'object' || Buffer.isBuffer(value)) return
  if (seen.has(value)) throw new Error('Circular values cannot cross the IPC boundary')
  seen.add(value)
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectRawFilesystemPaths(item, `${location}[${index}]`, seen))
    seen.delete(value)
    return
  }
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === 'string' && /(?:path|directory|target)$/i.test(key) && /^(?:[A-Za-z]:[\\/]|\\\\|\/)/.test(item)) {
      throw new Error(`The IPC request contains a renderer-controlled filesystem path at ${location}.${key}`)
    }
    rejectRawFilesystemPaths(item, `${location}.${key}`, seen)
  }
  seen.delete(value)
}

function normalizeAuthorizationContext(value) {
  if (value == null) return Object.freeze({})
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('The IPC authorization context is invalid')
  const keys = Object.keys(value)
  if (keys.some(key => key !== 'presenceCapability')) throw new Error('The IPC authorization context contains an unknown field')
  const presenceCapability = String(value.presenceCapability || '')
  if (presenceCapability && !/^gpquser:v1:[0-9a-f]{32}$/.test(presenceCapability)) throw new Error('The IPC user-presence capability is invalid')
  return Object.freeze(presenceCapability ? { presenceCapability } : {})
}

export class TypedIpcRouter {
  constructor({ ipcMain, authorize, presenceCapabilities = null, authorizePresenceIssue = null, maximumInflightPerRenderer = 64 }) {
    if (!ipcMain || typeof ipcMain.handle !== 'function') throw new Error('ipcMain is required')
    if (typeof authorize !== 'function') throw new Error('An IPC authorization callback is required')
    this.ipcMain = ipcMain
    this.authorize = authorize
    this.presenceCapabilities = presenceCapabilities
    this.authorizePresenceIssue = typeof authorizePresenceIssue === 'function' ? authorizePresenceIssue : null
    this.maximumInflightPerRenderer = Math.max(4, Math.min(256, Number(maximumInflightPerRenderer) || 64))
    this.handlers = new Map()
    this.handlerOwners = new Map()
    this.inflight = new Map()
    this.installed = false
    assertGeneratedRegistry(ipcEndpoints, ipcEvents)
  }

  registerController(nameValue, handlers) {
    const name = String(nameValue || '').trim()
    if (!name) throw new Error('Every IPC controller needs a name')
    if (!handlers || typeof handlers !== 'object') throw new Error(`IPC controller ${name} has no handlers`)
    for (const [channel, handler] of Object.entries(handlers)) {
      if (!ipcEndpointByChannel.has(channel)) throw new Error(`IPC controller ${name} registered unknown channel ${channel}`)
      if (this.handlers.has(channel)) throw new Error(`IPC channel ${channel} is already owned by ${this.handlerOwners.get(channel)}`)
      if (typeof handler !== 'function') throw new Error(`IPC channel ${channel} does not have a function handler`)
      this.handlers.set(channel, handler)
      this.handlerOwners.set(channel, name)
    }
    return this
  }

  assertComplete() {
    const missing = ipcEndpoints.filter(item => !this.handlers.has(item.channel)).map(item => item.channel)
    if (missing.length) throw new Error(`IPC endpoints without controllers: ${missing.join(', ')}`)
    return true
  }

  installPresenceTransports() {
    if (!this.presenceCapabilities) return
    if (typeof this.ipcMain.on !== 'function') throw new Error('ipcMain.on is required for trusted user-gesture registration')
    this.ipcMain.on(presenceRegisterTransport, (event, registration) => {
      try {
        this.presenceCapabilities.registerPreload({ senderId: Number(event.sender?.id || 0), ...(registration || {}) })
      } catch {}
    })
    this.ipcMain.on(presenceGestureTransport, (event, proof) => {
      try {
        this.presenceCapabilities.recordTrustedGesture({ senderId: Number(event.sender?.id || 0), ...(proof || {}) })
      } catch {}
    })
    this.ipcMain.handle(presenceMintTransport, async (event, channelValue) => {
      const channel = String(channelValue || '')
      const definition = ipcEndpointByChannel.get(channel)
      if (!definition) throw new Error('The user-presence operation is not registered')
      const policy = definition.authorizationPolicy
      if (!policy.requiredRecentUserGesture && !policy.destructiveConfirmationCapability) throw new Error('The operation does not accept a user-presence capability')
      const authorization = this.authorizePresenceIssue ? await this.authorizePresenceIssue({ event, channel, policy, definition }) : { focused: true }
      return await this.presenceCapabilities.issue({
        senderId: Number(event.sender?.id || 0),
        channel,
        policy,
        focused: Boolean(authorization?.focused)
      })
    })
  }

  install() {
    if (this.installed) throw new Error('The typed IPC router is already installed')
    this.assertComplete()
    this.installPresenceTransports()
    this.ipcMain.handle(invokeTransport, async (event, channelValue, serializedRequest, rawAuthorizationContext) => {
      const channel = String(channelValue || '')
      if (!/^[A-Za-z][A-Za-z0-9:-]{2,127}$/.test(channel)) throw new Error('The IPC channel name is invalid')
      const definition = ipcEndpointByChannel.get(channel)
      if (!definition) throw new Error('The IPC channel is not registered')
      if (typeof serializedRequest !== 'string') throw new Error('The IPC request must be a serialized string')
      if (byteLength(serializedRequest) > definition.requestBytes) throw new Error(`The IPC request exceeded the ${definition.requestBytes}-byte channel limit`)
      const authorizationContext = normalizeAuthorizationContext(rawAuthorizationContext)
      const senderId = Number(event.sender?.id || 0)
      const active = this.inflight.get(senderId) || 0
      if (active >= this.maximumInflightPerRenderer) throw new Error('The renderer IPC concurrency quota was exceeded')
      this.inflight.set(senderId, active + 1)
      let releaseAuthorization = null
      try {
        let request
        try {
          request = codec.decodePayload(serializedRequest)
        } catch {
          throw new Error('The IPC request could not be decoded')
        }
        validateSchema(request, definition.request, `${channel}.request`)
        if (definition.filesystem === 'brokered') rejectRawFilesystemPaths(request)
        releaseAuthorization = await this.authorize({ event, channel, policy: definition.authorizationPolicy, request, authorizationContext, definition })
        const handler = this.handlers.get(channel)
        const rawResponse = await handler(request, { event, channel, definition, authorizationPolicy: definition.authorizationPolicy })
        const response = rawResponse === undefined ? null : rawResponse
        validateSchema(response, definition.response, `${channel}.response`)
        let serializedResponse
        try {
          serializedResponse = codec.encodePayload(response)
        } catch {
          throw new Error('The IPC response could not be encoded')
        }
        if (typeof serializedResponse !== 'string' || byteLength(serializedResponse) > definition.responseBytes) throw new Error(`The IPC response exceeded the ${definition.responseBytes}-byte channel limit`)
        return serializedResponse
      } finally {
        try { releaseAuthorization?.() } catch {}
        const next = (this.inflight.get(senderId) || 1) - 1
        if (next <= 0) this.inflight.delete(senderId)
        else this.inflight.set(senderId, next)
      }
    })
    this.installed = true
    return this
  }

  emit(webContents, channelValue, payload) {
    const channel = String(channelValue || '')
    const definition = ipcEventByChannel.get(channel)
    if (!definition) throw new Error(`The IPC event ${channel} is not registered`)
    validateSchema(payload, definition.payload, `${channel}.event`)
    const serialized = codec.encodePayload({ channel, payload })
    if (byteLength(serialized) > definition.maximumBytes) throw new Error(`The IPC event exceeded the ${definition.maximumBytes}-byte channel limit`)
    if (webContents && !webContents.isDestroyed()) webContents.send(eventTransport, serialized)
    return true
  }

  inventory() {
    return ipcEndpoints.map(item => Object.freeze({
      channel: item.channel,
      controller: this.handlerOwners.get(item.channel) || '',
      authorizationPolicy: item.authorizationPolicy,
      requestBytes: item.requestBytes,
      responseBytes: item.responseBytes,
      filesystem: item.filesystem,
      fileAccess: item.fileAccess
    }))
  }
}

export const typedIpcTransportNames = Object.freeze({ invokeTransport, eventTransport, presenceRegisterTransport, presenceGestureTransport, presenceMintTransport })
