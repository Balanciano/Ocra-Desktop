import { controller } from './registerControllers.mjs'

export function createNetworkSecurityController(services) {
  return controller('network-security', {
    'network:setMode': async (request, context) => services.fileCapabilities.expose(
      await services.setApplicationNetworkMode(request.mode),
      { context, allowMissingPaths: true }
    ),
    'network:quiesced': request => {
      const resolve = services.networkQuiescenceRequests.get(request.token)
      if (!resolve) return false
      resolve()
      return true
    },
    'network:getMode': async () => {
      const preferences = await services.loadUiPreferences()
      return {
        networkMode: services.networkMode(preferences),
        torOnly: preferences.torOnly,
        directNetworkConsent: preferences.directNetworkConsent
      }
    },
    'networkPrivacy:state': async () => services.networkPrivacyMonitor() ? await services.networkPrivacyMonitor().refresh({ runLeakTest: false }) : null,
    'networkPrivacy:refresh': async () => {
      const monitor = services.networkPrivacyMonitor()
      if (!monitor) throw new Error('The network privacy monitor is not ready')
      return await monitor.refresh({ runLeakTest: false })
    },
    'networkPrivacy:runLeakTest': async () => {
      const monitor = services.networkPrivacyMonitor()
      if (!monitor) throw new Error('The network privacy monitor is not ready')
      await monitor.runLeakTest()
      return monitor.state()
    },
    'networkPrivacy:configure': async request => {
      const monitor = services.networkPrivacyMonitor()
      if (!monitor) throw new Error('The network privacy monitor is not ready')
      const current = await services.loadUiPreferences()
      const intervalSeconds = Math.round(services.clampNumber(Number(request.intervalSeconds), 60, 3600, 300))
      const saved = await services.saveUiPreferences({
        ...current,
        networkPrivacyContinuousTest: request.enabled !== false,
        networkPrivacyTestIntervalSeconds: intervalSeconds
      })
      await monitor.configure({
        enabled: saved.networkPrivacyContinuousTest,
        intervalMs: saved.networkPrivacyTestIntervalSeconds * 1000
      })
      return monitor.state()
    },
    'networkPrivacy:reportRoute': request => services.reportNetworkPrivacyRoute(request),
    'compromise:status': () => services.compromiseModeStatus(),
    'compromise:configure': request => services.configureCompromiseMode(request),
    'compromise:activate': () => services.activateCompromiseMode(),
    'compromise:unlock': request => services.unlockCompromiseMode(request),
    'securityPolicy:normalize': request => services.sanitizeConversationPolicy(request),
    'securityPolicy:effectiveGroup': request => services.groupEffectiveConversationPolicy(request),
    'securityPolicy:evaluate': request => services.evaluateStoredConversationPolicy(request)
  })
}
