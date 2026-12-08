import { controller } from './registerControllers.mjs'

export function createHistoryController(services) {
  return controller('history-and-deletion', {
    'history:load': async (request, context) => services.fileCapabilities.expose(await services.volatileHistoryVault.load(request.fingerprint), { context }),
    'history:replace': async (request, context) => services.fileCapabilities.expose(
      await services.volatileHistoryVault.replace(
        request.fingerprint,
        services.fileCapabilities.resolveCapabilities(request.items, services.fileCapabilities.context(context, { right: 'read', field: '**' }))
      ),
      { context }
    ),
    'history:delete': async (request, context) => services.fileCapabilities.expose(
      await services.volatileHistoryVault.deleteItem(request.fingerprint, request.itemId),
      { context }
    ),
    'history:clear': async (request, context) => services.fileCapabilities.expose(
      await services.volatileHistoryVault.clear(request.fingerprint, request.category),
      { context }
    ),
    'history:stats': () => services.volatileHistoryVault.stats(),
    'deletions:queue': async (request, context) => services.deletionLedger().queue(
      services.fileCapabilities.resolveCapabilities(request, services.fileCapabilities.context(context, { right: 'delete', field: '**' }))
    ),
    'deletions:pending': async (request, context) => services.fileCapabilities.expose(
      await services.deletionLedger().pending(request.fingerprint),
      { context }
    ),
    'deletions:markSent': request => services.deletionLedger().markSent(request.fingerprint, request.ids),
    'deletions:acknowledge': request => services.deletionLedger().acknowledge(request.fingerprint, request.ids),
    'deletions:stats': () => services.deletionLedger().stats()
  })
}
