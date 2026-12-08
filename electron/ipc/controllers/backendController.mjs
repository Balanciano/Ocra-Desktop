import { nativeCommandDefinitions } from '../nativeCommands.mjs'
import { controller } from './registerControllers.mjs'
import { safeTransferError } from '../../transferDiagnostics.mjs'

function nativeHandlers(services) {
  return Object.fromEntries(nativeCommandDefinitions.map(definition => [
    definition.channel,
    async (request, context) => {
      const { nativeSessionId, ...requestPayload } = request
      const traceCommand = ['sendFile', 'acceptIncoming', 'rejectIncoming', 'setTransferPaused'].includes(definition.command)
      const sending = definition.command === 'sendFile' ? true : definition.command === 'acceptIncoming' || definition.command === 'rejectIncoming' ? false : undefined
      const trace = (kind, details = {}) => {
        if (!traceCommand) return
        services.transferObserver.mark(kind, {
          transferId: requestPayload.transferId,
          sending,
          nativeSessionId,
          stage: definition.command,
          ...details
        })
      }
      trace('command_started', { result: 'requested', transport: requestPayload.securityContext?.transport })
      let pinnedLease = null
      try {
      let payload = requestPayload
      let pinnedHandle = ''
      if (definition.command === 'sendFile') {
        pinnedHandle = String(requestPayload.path || '')
        pinnedLease = services.fileCapabilities.pin(
          pinnedHandle,
          services.fileCapabilities.context(context, { kind: 'file', right: 'read', field: 'path' })
        )
        payload = { ...requestPayload, path: process.platform === 'linux' ? pinnedLease.path : pinnedLease.nativePath }
      } else if (definition.command === 'acceptIncoming') {
        payload = { ...requestPayload }
        for (const field of ['path', 'outputHandle']) {
          if (!payload[field]) continue
          payload[field] = services.fileCapabilities.resolve(
            payload[field],
            services.fileCapabilities.context(context, { kind: 'file', right: 'write', field })
          )
        }
      } else if (definition.command === 'saveSettings') {
        payload = services.fileCapabilities.resolveCapabilities(
          requestPayload,
          services.fileCapabilities.context(context, { right: 'read' })
        )
      }
      let requester
      let route
      if (nativeSessionId) {
        const pool = services.nativeSessionPool()
        if (!pool) throw new Error('The native secure-session pool is not ready')
        requester = (name, value) => pool.request(nativeSessionId, name, value)
        route = nativeSessionId
      } else {
        requester = (name, value) => services.backendRequest(name, value)
        route = 'primary'
      }
        const response = await services.dispatchNativeRequest(requester, definition.command, payload, route)
        trace('command_completed', { transferId: response?.transferId || requestPayload.transferId, result: 'accepted', transport: requestPayload.securityContext?.transport, size: response?.size })
        if (definition.command === 'sendFile' && response?.transferId) {
          services.fileCapabilities.tag(pinnedHandle, `transfer:${response.transferId}`)
          pinnedLease = null
        }
        if (definition.command === 'acceptIncoming' && requestPayload.transferId) {
          for (const field of ['path', 'outputHandle']) if (requestPayload[field]) services.fileCapabilities.tag(requestPayload[field], `transfer:${requestPayload.transferId}`)
        }
        return services.fileCapabilities.expose(response, { context })
      } catch (error) {
        trace('command_failed', { result: 'failed', detail: safeTransferError(error) })
        throw error
      } finally {
        if (pinnedLease) pinnedLease.release()
      }
    }
  ]))
}

export function createBackendController(services) {
  return controller('backend', {
    'backend:restart': () => services.restartBackend(),
    'backend:sessionCreate': async request => {
      if (services.activeNetworkMode() === 'paused') throw new Error('Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.')
      const pool = services.nativeSessionPool()
      if (!pool) throw new Error('The native secure-session pool is not ready')
      return await pool.create({
        label: String(request.label || '').slice(0, 80),
        expectedFingerprint: services.normalizeDeviceFingerprint(request.expectedFingerprint)
      })
    },
    'backend:sessionClose': async request => {
      const route = services.gatewayRoutesByNativeSession.get(request.nativeSessionId)
      if (route) services.onionGateway.unregister(route)
      services.gatewayRoutesByNativeSession.delete(request.nativeSessionId)
      const pool = services.nativeSessionPool()
      return pool ? await pool.close(request.nativeSessionId) : false
    },
    'backend:sessionList': () => services.nativeSessionPool()?.list() || [],
    ...nativeHandlers(services)
  })
}
