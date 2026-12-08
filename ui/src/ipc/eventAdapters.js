export const GPQ_EVENT_NAMES = Object.freeze([
  "backendCrash",
  "backendLog",
  "backendRecovered",
  "backendRecovering",
  "backendRecoveryFailed",
  "chatEvent",
  "groupInviteLink",
  "compromiseModeActivated",
  "compromiseModeUnlocked",
  "connectionCode",
  "diagnostics",
  "disconnected",
  "fullDataProgress",
  "gatewayError",
  "gatewayListening",
  "gatewayRouted",
  "identityRestored",
  "incomingFile",
  "keyRotationProposal",
  "keyRotationState",
  "localLinkAudit",
  "localLinkOffered",
  "localLinkPresenceRequired",
  "localLinkRemoved",
  "localLinkState",
  "log",
  "managedOnionStatus",
  "mediaKeyEpoch",
  "mediaRelayPacket",
  "mediaRelayStatus",
  "mediaSignal",
  "nativeSessionClosed",
  "networkModeChanged",
  "networkModeChanging",
  "networkPrivacyUpdate",
  "onionMediaChunk",
  "panicWiped",
  "peerDeviceIdentity",
  "peerIdentity",
  "peerSafetyVerification",
  "protocolError",
  "ready",
  "recoveryRestored",
  "safetyVerification",
  "secureEstablished",
  "secureVaultDestroyed",
  "secureVaultLocked",
  "secureVaultUnavailable",
  "settingsChanged",
  "status",
  "torRuntimeStatus",
  "transferFinished",
  "transferProgress",
  "transferState",
  "windowState"
])

const EVENT_NAME_SET = new Set(GPQ_EVENT_NAMES)

export function createGpqEventAdapter(handlers, options = {}) {
  if (!handlers || typeof handlers !== 'object') throw new TypeError('Event handlers must be an object')
  const unknown = Object.keys(handlers).filter(name => !EVENT_NAME_SET.has(name))
  if (unknown.length) throw new Error(`Unknown generated GPQ event handlers: ${unknown.join(', ')}`)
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
