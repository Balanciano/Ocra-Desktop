import path from 'node:path'
import { controller } from './registerControllers.mjs'

function registerReturnedPath(services, value, context, rights = ['read', 'open', 'reveal', 'export']) {
  if (!value) return value
  const options = { context, rights }
  if (typeof value === 'string' && path.isAbsolute(value)) return services.fileCapabilities.register(value, options)
  return services.fileCapabilities.expose(value, { ...options, rightsByKey: { path: rights } })
}

function expose(services, value, context, options = {}) {
  return services.fileCapabilities.expose(value, { context, ...options })
}

function readFileOptions(services, context, field = 'path') {
  return services.fileCapabilities.context(context, { kind: 'file', right: 'read', field })
}

export function createLocalDataController(services) {
  return controller('local-data', {
    'diagnostics:summary': () => ({
      backendReady: services.backendReady(),
      restartAttempts: services.backendRestartAttempts(),
      networkMode: services.activeNetworkMode(),
      nativeSessions: services.nativeSessionPool()?.list() || [],
      onionGateway: services.onionGateway.status(),
      mediaRelay: services.mediaRelayPool.status(),
      networkPrivacy: services.networkPrivacyMonitor()?.diagnosticState() || null,
      filesystemCapabilities: services.fileCapabilities.auditRecords(200),
      events: services.diagnosticBuffer.slice(-200)
    }),
    'diagnostics:export': async (_request, context) => registerReturnedPath(services, await services.exportDiagnostics(), context, ['read', 'open', 'reveal', 'delete', 'export']),
    'recovery:select': async (_request, context) => registerReturnedPath(services, await services.selectRecoveryKit(), context, ['read', 'open', 'reveal']),
    'recovery:export': async (request, context) => registerReturnedPath(
      services,
      await services.runRecoveryOperation(() => services.exportRecoveryKit(request)),
      context,
      ['read', 'open', 'reveal', 'delete', 'export']
    ),
    'recovery:verify': (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      readFileOptions(services, context),
      lease => services.runRecoveryOperation(() => services.verifyRecoveryKit({ ...request, path: lease.path }))
    ),
    'recovery:import': (request, context) => {
      if (!request.path) return services.runRecoveryOperation(() => services.importRecoveryKit(request))
      return services.fileCapabilities.withOpenFile(
        request.path,
        readFileOptions(services, context),
        lease => services.runRecoveryOperation(() => services.importRecoveryKit({ ...request, path: lease.path }))
      )
    },
    'recovery:saveCodes': async (request, context) => registerReturnedPath(services, await services.saveRecoveryCodes(request), context, ['read', 'open', 'reveal', 'delete', 'export']),
    'dialog:selectFile': async (_request, context) => {
      const result = await services.dialog.showOpenDialog(services.mainWindow(), { properties: ['openFile'] })
      if (result.canceled || !result.filePaths[0]) return null
      return services.fileCapabilities.register(result.filePaths[0], {
        context,
        kind: 'file',
        rights: ['read', 'delete', 'scan', 'open', 'reveal', 'export']
      })
    },
    'dialog:selectImage': async (_request, context) => {
      const result = await services.dialog.showOpenDialog(services.mainWindow(), {
        properties: ['openFile'],
        filters: [{ name: 'Safe images', extensions: ['png', 'jpg', 'jpeg', 'webp'] }]
      })
      if (result.canceled || !result.filePaths[0]) return null
      return services.fileCapabilities.register(result.filePaths[0], {
        context,
        kind: 'file',
        rights: ['read', 'delete', 'scan', 'open', 'reveal', 'export']
      })
    },
    'dialog:selectFolder': async (request, context) => {
      const defaultPath = request.initialPath
        ? services.fileCapabilities.resolve(request.initialPath, services.fileCapabilities.context(context, { kind: 'directory', right: 'read', field: 'initialPath' }))
        : services.app.getPath('downloads')
      const result = await services.dialog.showOpenDialog(services.mainWindow(), {
        defaultPath,
        properties: ['openDirectory', 'createDirectory']
      })
      if (result.canceled || !result.filePaths[0]) return null
      return services.fileCapabilities.register(result.filePaths[0], {
        context,
        kind: 'directory',
        rights: ['read', 'write'],
        childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 4096 }
      })
    },
    'file:inspect': async (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      readFileOptions(services, context),
      async lease => expose(services, await services.inspectFile(lease.path), context)
    ),
    'file:createChild': (request, context) => services.fileCapabilities.createChild(
      request.directory,
      request.name,
      services.fileCapabilities.context(context, { field: 'directory' })
    ),
    'file:exportCopy': (request, context) => services.fileCapabilities.exportCopy(
      request.source,
      request.destination,
      request.name,
      services.fileCapabilities.context(context)
    ),
    'transfer-queue:load': async (_request, context) => {
      const values = expose(services, await services.loadTransferQueue(), context, { allowMissingPaths: true })
      return values.map(item => /^gpqfile:v1:[a-f0-9]{32}$/.test(item.path || '') ? item : {
        ...item,
        path: '',
        status: 'failed',
        error: 'The queued source file was moved or deleted. Choose it again to retry.'
      })
    },
    'transfer-queue:save': async (request, context) => expose(
      services,
      await services.saveTransferQueue(services.fileCapabilities.resolveCapabilities(request.value, services.fileCapabilities.context(context, { right: 'read', field: '**' }))),
      context
    ),
    'defender:status': () => services.defenderStatus(),
    'defender:scan': (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      services.fileCapabilities.context(context, { kind: 'file', right: 'scan', field: 'path' }),
      lease => services.defenderScan(process.platform === 'linux' ? lease.path : lease.nativePath)
    ),
    'image:sanitize': async (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      readFileOptions(services, context),
      async lease => expose(services, await services.sanitizeImageFile(lease.path), context)
    ),
    'image:loadSafe': (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      readFileOptions(services, context),
      lease => services.loadSafeImage(lease.path)
    ),
    'voice:saveClip': async (request, context) => expose(services, await services.saveVoiceClip(request.data, request.mime, request.durationMs), context),
    'voice:loadClip': (request, context) => services.fileCapabilities.withOpenFile(
      request.path,
      readFileOptions(services, context),
      lease => services.loadVoiceClip(lease.path)
    ),
    'media:getAccelerationInfo': () => services.mediaAccelerationInfo(),
    'media:getDesktopSources': async () => {
      const sources = await services.desktopCapturer.getSources({
        types: ['screen', 'window'],
        thumbnailSize: { width: 320, height: 180 },
        fetchWindowIcons: true
      })
      return sources.slice(0, 40).map(source => ({
        id: source.id,
        name: source.name,
        thumbnail: source.thumbnail.toDataURL(),
        icon: source.appIcon?.toDataURL() || ''
      }))
    },
    'ui-preferences:load': async (_request, context) => expose(services, await services.loadUiPreferences(), context, { allowMissingPaths: true }),
    'ui-preferences:save': async (request, context) => {
      const current = await services.loadUiPreferences()
      const resolved = services.fileCapabilities.resolveCapabilities(request, services.fileCapabilities.context(context, { right: 'read', field: '**' }))
      const requested = services.sanitizeUiPreferences(resolved)
      const currentMode = services.networkMode(current)
      const routePreserved = services.sanitizeUiPreferences({
        ...requested,
        networkMode: currentMode,
        torOnly: currentMode === 'tor',
        directNetworkConsent: currentMode === 'direct'
      })
      const saved = await services.saveUiPreferences(routePreserved)
      services.setContentProtectionEnabled(saved.screenCaptureProtection !== false)
      services.applyContentProtection('preferences-saved')
      const window = services.mainWindow()
      const networkPolicyChanged = services.networkMode(saved) !== currentMode
        || String(saved.torSocksHost || '') !== String(current.torSocksHost || '')
        || Number(saved.torSocksPort || 0) !== Number(current.torSocksPort || 0)
      if (networkPolicyChanged && window && !window.isDestroyed()) await services.configureChromiumNetworkPolicy(window.webContents.session, saved)
      await services.networkPrivacyMonitor()?.configure({
        enabled: saved.networkPrivacyContinuousTest,
        intervalMs: saved.networkPrivacyTestIntervalSeconds * 1000
      }).catch(() => {})
      await services.networkPrivacyMonitor()?.refresh({ runLeakTest: false }).catch(() => {})
      return expose(services, saved, context, { allowMissingPaths: true })
    }
  })
}
