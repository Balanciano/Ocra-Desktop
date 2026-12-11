import { controller } from './registerControllers.mjs'

export function createLifecycleController(services) {
  return controller('lifecycle', {
    'system:rendererReady': () => {
      services.setRendererReady(true)
      services.flushRendererEvents()
      return true
    },
    'system:updateInfo': () => services.githubUpdater.info(),
    'system:updateStartupCheck': () => services.githubUpdater.startupCheck(),
    'system:updateCheck': () => services.githubUpdater.check(),
    'system:updateInstall': () => services.githubUpdater.install(),
    'file:registerDropped': (request, context) => services.fileCapabilities.register(request.path, {
      context,
      kind: 'file',
      rights: ['read', 'delete', 'scan', 'open', 'reveal', 'export']
    }),
    'privacy:setContentProtection': request => {
      services.setContentProtectionEnabled(Boolean(request.enabled))
      services.applyContentProtection('renderer-request')
      return services.contentProtectionEnabled()
    },
    'privacy:getContentProtectionStatus': () => services.contentProtectionStatus(),
    'privacy:clear': async () => {
      await services.clearEphemeralData()
      services.fileCapabilities.clear()
      return true
    },
    'clipboard:write': request => {
      services.clipboard.writeText(String(request.text ?? ''))
      return null
    },
    'clipboard:read': () => services.clipboard.readText(),
    'shell:openPath': async (request, context) => {
      const target = services.fileCapabilities.resolve(request.target, services.fileCapabilities.context(context, { kind: 'file', right: 'open', field: 'target' }))
      const error = await services.shell.openPath(target)
      if (error) throw new Error(error)
      return true
    },
    'shell:showItem': (request, context) => {
      const target = services.fileCapabilities.resolve(request.target, services.fileCapabilities.context(context, { kind: 'file', right: 'reveal', field: 'target' }))
      services.shell.showItemInFolder(target)
      return true
    },
    'shell:openLocalUrl': async request => {
      const parsed = new URL(String(request.value || ''))
      if (parsed.protocol !== 'http:' || !['127.0.0.1', '127.1.0.1', 'localhost', '[::1]'].includes(parsed.hostname) || parsed.username || parsed.password) throw new Error('Only loopback HTTP URLs may be opened')
      await services.shell.openExternal(parsed.toString())
      return true
    },
    'window:minimize': () => {
      services.mainWindow()?.minimize()
      return true
    },
    'window:maximize': () => {
      const window = services.mainWindow()
      if (window?.isMaximized()) window.unmaximize()
      else window?.maximize()
      return true
    },
    'window:close': () => {
      services.mainWindow()?.close()
      return true
    }
  })
}
