import { controller } from './registerControllers.mjs'

function resolveTorRequest(services, request, context) {
  if (!request?.cookiePath) return request
  return {
    ...request,
    cookiePath: services.fileCapabilities.resolve(
      request.cookiePath,
      services.fileCapabilities.context(context, { kind: 'file', right: 'read', field: 'cookiePath' })
    )
  }
}

async function resolveTorStatusRequest(services, request, context) {
  const resolved = resolveTorRequest(services, request, context)
  if (resolved?.cookiePath) return resolved
  const preferences = await services.loadUiPreferences()
  const runtime = services.managedTorRuntime?.()?.current
  const host = resolved?.host || preferences?.torControlHost
  const port = resolved?.port || preferences?.torControlPort
  return {
    ...resolved,
    host,
    port,
    cookiePath: preferences?.torControlCookiePath || (runtime?.controlHost === host && runtime?.controlPort === port ? runtime.cookiePath : '') || ''
  }
}

function expose(services, value, context) {
  return services.fileCapabilities.expose(value, { context, allowMissingPaths: true })
}

export function createTorController(services) {
  return controller('tor-runtime', {
    'tor:test': request => services.testTorSocks(request.host, request.port),
    'tor:controlTest': async (request, context) => services.testTorControl(services.torControlOptions(await resolveTorStatusRequest(services, request, context))),
    'tor:onionStatus': async (request, context) => expose(services, await services.managedOnionStatus(await resolveTorStatusRequest(services, request, context)), context),
    'tor:createOnion': async (request, context) => {
      if (services.activeNetworkMode() === 'paused') throw new Error('Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking before publishing an onion service.')
      return expose(services, await services.createManagedOnion(await resolveTorStatusRequest(services, request, context)), context)
    },
    'tor:stopOnion': async (request, context) => expose(services, await services.stopManagedOnion(await resolveTorStatusRequest(services, request, context), false), context),
    'tor:destroyOnion': async (request, context) => expose(services, await services.stopManagedOnion(await resolveTorStatusRequest(services, request, context), true), context),
    'tor:runtimeStatus': async (request, context) => {
      const runtime = services.managedTorRuntime()
      if (!runtime) throw new Error('The managed Tor runtime is not initialized')
      return expose(services, await runtime.status({ refresh: Boolean(request.refresh) }), context)
    },
    'tor:discover': async (_request, context) => {
      const runtime = services.managedTorRuntime()
      if (!runtime) throw new Error('The managed Tor runtime is not initialized')
      return expose(services, await runtime.discover(), context)
    },
    'tor:install': async (request, context) => {
      const runtime = services.managedTorRuntime()
      if (!runtime) throw new Error('The managed Tor runtime is not initialized')
      const current = await services.loadUiPreferences()
      const status = await runtime.installOrRepair({
        ...services.torRuntimeLaunchOptions(current),
        forceDownload: Boolean(request.forceDownload)
      })
      const preferences = await services.saveTorRuntimePreferences(status, current)
      const window = services.mainWindow()
      if (window && !window.isDestroyed()) await services.configureChromiumNetworkPolicy(window.webContents.session, preferences)
      return expose(services, { ...status, preferences }, context)
    },
    'tor:repair': async (_request, context) => {
      const runtime = services.managedTorRuntime()
      if (!runtime) throw new Error('The managed Tor runtime is not initialized')
      const current = await services.loadUiPreferences()
      const status = await runtime.repair(services.torRuntimeLaunchOptions(current))
      const preferences = await services.saveTorRuntimePreferences(status, current)
      const window = services.mainWindow()
      if (window && !window.isDestroyed()) await services.configureChromiumNetworkPolicy(window.webContents.session, preferences)
      return expose(services, { ...status, preferences }, context)
    },
    'tor:startRuntime': async (_request, context) => {
      const current = await services.loadUiPreferences()
      const preferences = await services.ensureManagedTorRuntime(current, { installIfMissing: true })
      return expose(services, { ...(await services.managedTorRuntime().status()), preferences }, context)
    },
    'tor:stopRuntime': async (_request, context) => {
      if (services.activeNetworkMode() === 'tor') await services.setApplicationNetworkMode('paused')
      const current = await services.loadUiPreferences()
      try {
        await services.stopManagedOnion({
          host: current.torControlHost,
          port: current.torControlPort,
          cookiePath: current.torControlCookiePath
        }, false)
      } catch {}
      return expose(services, await services.managedTorRuntime()?.stop({ shutdown: true }), context)
    }
  })
}
