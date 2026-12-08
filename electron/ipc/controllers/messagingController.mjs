import { controller } from './registerControllers.mjs'

function requestedTransport(value) {
  return Array.isArray(value?.transports) && value.transports.includes('dht') && !value.transports.includes('nostr') ? 'dht' : 'nostr'
}

async function mailboxOperation(services, request, context, operation, resolveFiles) {
  const startedAt = Date.now()
  const resolved = resolveFiles
    ? services.fileCapabilities.resolveCapabilities(request, services.fileCapabilities.context(context, { right: 'read' }))
    : request
  const result = await operation(resolved)
  services.reportNetworkPrivacyRoute({
    channel: 'chat',
    transport: services.mailboxResultTransport(result),
    relay: request.relays?.[0] || '',
    latencyMs: Date.now() - startedAt,
    success: true,
    failoverReason: Array.isArray(result?.errors) && result.errors.length ? result.errors.join('; ').slice(0, 240) : ''
  })
  return services.fileCapabilities.expose(result, { context })
}

export function createMessagingController(services) {
  return controller('messaging-and-groups', {
    'mailbox:createGroupIdentity': request => services.createGroupMailboxIdentity(request),
    'groups:deriveMediaMaterial': request => services.deriveGroupMediaMaterial(request),
    'mailbox:publishDirect': (request, context) => mailboxOperation(services, request, context, services.publishDirectMailbox, true),
    'mailbox:syncDirect': (request, context) => mailboxOperation(services, request, context, services.syncDirectMailbox, false),
    'mailbox:publishGroup': (request, context) => mailboxOperation(services, request, context, services.publishGroupMailbox, true),
    'mailbox:syncGroup': (request, context) => mailboxOperation(services, request, context, services.syncGroupMailbox, false),
    'dataTransport:publishDirectFrame': (request, context) => services.observedNetworkOperation({
      channel: 'chat',
      transport: requestedTransport(request),
      relay: request.relays?.[0] || ''
    }, async () => services.fileCapabilities.expose(
      await services.publishDirectDataFrame(services.fileCapabilities.resolveCapabilities(request, services.fileCapabilities.context(context, { right: 'read', field: '**' }))),
      { context }
    )),
    'dataTransport:syncDirectFrames': (request, context) => services.observedNetworkOperation({
      channel: 'chat',
      transport: requestedTransport(request),
      relay: request.relays?.[0] || ''
    }, async () => services.fileCapabilities.expose(await services.syncDirectDataFrames(request), { context })),
    'dataTransport:publishGroupFrame': (request, context) => services.observedNetworkOperation({
      channel: 'chat',
      transport: requestedTransport(request),
      relay: request.relays?.[0] || ''
    }, async () => services.fileCapabilities.expose(
      await services.publishGroupDataFrame(services.fileCapabilities.resolveCapabilities(request, services.fileCapabilities.context(context, { right: 'read', field: '**' }))),
      { context }
    )),
    'dataTransport:syncGroupFrames': (request, context) => services.observedNetworkOperation({
      channel: 'chat',
      transport: requestedTransport(request),
      relay: request.relays?.[0] || ''
    }, async () => services.fileCapabilities.expose(await services.syncGroupDataFrames(request), { context })),
    'groups:governanceCreateProposal': request => services.createGroupGovernanceProposal(request),
    'groups:governanceCreateVote': request => services.createGroupGovernanceVote(request),
    'groups:governanceFinalize': request => services.finalizeGroupGovernance(request),
    'groups:governanceApply': request => services.applyGroupGovernance(request),
    'groups:governanceVerify': request => services.verifyGroupGovernance(request),
    'groups:multicastTopology': request => services.calculateGroupMulticastTopology(request),
    'mediaRelay:connect': request => services.observedNetworkOperation({
      channel: 'media',
      transport: 'media-relay',
      relay: request.relays?.[0] || ''
    }, () => services.mediaRelayPool.connect(request)),
    'mediaRelay:send': request => services.mediaRelayPool.send(request.packet),
    'mediaRelay:setMaximumLayer': request => services.mediaRelayPool.setMaximumLayer(request.value),
    'mediaRelay:stats': () => services.mediaRelayPool.status(),
    'mediaRelay:disconnect': async () => {
      const result = await services.mediaRelayPool.disconnect()
      services.reportNetworkPrivacyRoute({
        channel: 'media',
        transport: services.activeNetworkMode() === 'paused' ? 'paused' : 'unknown',
        success: false,
        failoverReason: 'The encrypted media-relay session ended.'
      })
      return result
    },
    'groups:bootstrapCreateInvite': request => services.createGroupBootstrapLink(request),
    'groups:bootstrapPublishJoin': request => services.publishGroupBootstrapJoin(request),
    'groups:bootstrapSyncRequests': request => services.syncGroupBootstrapRequestsMain(request),
    'groups:bootstrapPublishAdmission': request => services.publishGroupBootstrapAdmissionMain(request),
    'groups:bootstrapSyncAdmissions': request => services.syncGroupBootstrapAdmissionsMain(request),
    'groups:bootstrapAbuseStats': request => services.bootstrapAbuseGuard.stats(String(request.groupId || '')),
    'privacy:deleteManagedFiles': async (request, context) => {
      const paths = request.paths.map(handle => services.fileCapabilities.resolve(
        handle,
        services.fileCapabilities.context(context, { kind: 'file', right: 'delete', field: 'paths[]' })
      ))
      const result = await services.deleteManagedFiles(paths)
      for (const handle of request.paths) services.fileCapabilities.revoke(handle)
      return result
    }
  })
}
