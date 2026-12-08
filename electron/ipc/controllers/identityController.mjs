import { controller } from './registerControllers.mjs'

function witnessTransport(value) {
  return Array.isArray(value?.transports) && value.transports.includes('dht') && !value.transports.includes('nostr') ? 'dht' : 'nostr'
}

export function createIdentityController(services) {
  return controller('identity', {
    'contacts:load': () => services.loadContacts(),
    'contacts:save': request => services.saveContact(request),
    'contacts:delete': request => services.deleteContact(request.id),
    'contacts:clearSaved': () => services.clearSavedConnections(),
    'contacts:deleteAll': () => services.deleteAllContactsAndVault(),
    'identityTransparency:prepare': request => services.prepareIdentityTransparency(request),
    'identityTransparency:ingest': request => services.ingestIdentityTransparencyBundle(request),
    'identityTransparency:state': async () => services.transparencySummaries(await services.loadIdentityTransparencyStore()),
    'identityTransparency:witness': request => services.witnessIdentityTransparencyCheckpoint(request),
    'identityTransparency:attachWitnesses': request => services.attachIdentityTransparencyWitnesses(request),
    'identityTransparency:publishWitness': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: witnessTransport(request),
      relay: request.relays?.[0] || ''
    }, () => services.publishIdentityTransparencyWitness(request)),
    'identityTransparency:lookupWitness': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: witnessTransport(request),
      relay: request.relays?.[0] || ''
    }, () => services.lookupIdentityTransparencyWitness(request)),
    'identityTransparency:forget': request => services.forgetIdentityTransparency(request.fingerprint),
    'groups:load': () => services.loadGroups(),
    'groups:save': request => services.saveGroup(request),
    'groups:delete': request => services.deleteGroup(request.id),
    'groups:routeAcknowledge': request => services.recordRouteAcknowledgement(request)
  })
}
