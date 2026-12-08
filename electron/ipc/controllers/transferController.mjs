import { controller } from './registerControllers.mjs'

function rendererRendezvousIdentity(value) {
  const secretValue = value?.rendezvousSecret
  const rendezvousSecret = typeof secretValue === 'string'
    ? secretValue
    : secretValue instanceof Uint8Array
      ? Buffer.from(secretValue).toString('base64url')
      : ''
  const result = {
    nostrPubkey: String(value?.nostrPubkey || ''),
    magnetDht: String(value?.magnetDht || ''),
    nostrTopic: String(value?.nostrTopic || value?.topic || ''),
    rendezvousSecret
  }
  if (value?.createdAt != null) result.createdAt = value.createdAt
  if (value?.targeted != null) result.targeted = Boolean(value.targeted)
  return result
}

export function createTransferController(services) {
  return controller('rendezvous-and-transfer', {
    'rendezvous:testNostr': async request => {
      const startedAt = Date.now()
      try {
        const result = await services.testNostrRelay(request.url)
        services.networkPrivacyMonitor()?.noteRelay({
          relay: result.relay || request.url,
          kind: 'nostr',
          reachable: true,
          latencyMs: result.latencyMs,
          throughTor: services.activeNetworkMode() === 'tor',
          detail: result.detail
        })
        return result
      } catch (error) {
        services.networkPrivacyMonitor()?.noteRelay({
          relay: request.url,
          kind: 'nostr',
          reachable: false,
          latencyMs: Date.now() - startedAt,
          throughTor: services.activeNetworkMode() === 'tor',
          detail: error.message
        })
        throw error
      }
    },
    'rendezvous:testDht': async request => {
      const startedAt = Date.now()
      try {
        const result = await services.testDht(request.magnet)
        services.networkPrivacyMonitor()?.noteDht({
          available: Boolean(result?.ok),
          latencyMs: Number(result?.latencyMs || Date.now() - startedAt),
          detail: result?.detail
        })
        return result
      } catch (error) {
        services.networkPrivacyMonitor()?.noteDht({
          available: false,
          latencyMs: Date.now() - startedAt,
          error: error.message
        })
        throw error
      }
    },
    'rendezvous:generateMagnet': request => services.generateMagnet(request),
    'rendezvous:getIdentity': async request => rendererRendezvousIdentity(await services.rendezvousPublicIdentity(
      await services.loadOrCreateNostrRendezvousIdentity(),
      String(request.targetFingerprint || '')
    )),
    'rendezvous:publishNostr': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: 'nostr',
      relay: request.relays?.[0] || ''
    }, () => services.publishNostrRendezvous(request)),
    'rendezvous:lookupNostr': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: 'nostr',
      relay: request.relays?.[0] || ''
    }, () => services.lookupNostrRendezvous(request)),
    'rendezvous:publishDht': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: 'dht'
    }, () => services.publishDhtRendezvous(request)),
    'rendezvous:lookupDht': request => services.observedNetworkOperation({
      channel: 'chat',
      transport: 'dht'
    }, () => services.lookupDhtRendezvous(request)),
    'offlineDelivery:createKey': async () => {
      const generated = await services.backendRequest('secureVaultGenerate', {
        purpose: 'offline-delivery',
        bytes: 32,
        persistent: true,
        label: 'sealed-offline-delivery'
      })
      if (!services.secureVaultHandlePattern.test(String(generated?.handle || ''))) throw new Error('The native vault did not return an offline-delivery key handle')
      return generated.handle
    },
    'offlineDelivery:seal': async request => {
      const bundle = await services.sealOfflineBundle(request, services.nativeVaultCrypto)
      services.sealedOfflineOutbox.add(bundle, Array.isArray(request.routes) ? request.routes : [])
      return bundle
    },
    'offlineDelivery:open': request => services.openOfflineBundle(request.bundle || {}, {
      encryptionKey: request.encryptionKey,
      recipientFingerprint: request.recipientFingerprint,
      recipientAllowsOffline: request.recipientAllowsOffline,
      replayCache: services.sealedOfflineReplayCache
    }, services.nativeVaultCrypto),
    'offlineDelivery:ack': request => services.createOfflineAcknowledgement(request, services.nativeVaultCrypto),
    'offlineDelivery:acceptAck': async request => {
      if (!await services.verifyOfflineControl(request.ack || {}, request.encryptionKey, services.nativeVaultCrypto)) throw new Error('The offline-delivery acknowledgement is invalid')
      services.sealedOfflineOutbox.acknowledge(request.ack.bundleId)
      return { ok: true }
    },
    'offlineDelivery:revoke': async request => {
      const tombstone = await services.createOfflineTombstone(request, services.nativeVaultCrypto)
      services.sealedOfflineOutbox.revoke(tombstone.bundleId)
      return tombstone
    },
    'offlineDelivery:pending': () => ({
      items: services.sealedOfflineOutbox.pending(),
      stats: services.sealedOfflineOutbox.stats()
    }),
    'bondedTransfer:createKey': () => services.createBondedTransferKey(),
    'bondedTransfer:create': async (request, context) => {
      let lease = services.fileCapabilities.pin(
        request.sourceHandle,
        services.fileCapabilities.context(context, { kind: 'file', right: 'read', field: 'sourceHandle' })
      )
      try {
        const resolved = { ...request, sourceHandle: process.platform === 'linux' ? lease.path : lease.nativePath }
        const manifest = await services.createBondedTransferManifest(resolved.sourceHandle, resolved)
        const scheduler = new services.BondedTransferScheduler(resolved.routes || [], {
          maximumInflight: resolved.maximumInflight
        })
        services.bondedTransferSessions.set(manifest.transferId, {
          manifest,
          scheduler,
          key: String(resolved.encryptionKey || ''),
          capabilityTag: `bonded-transfer:${manifest.transferId}`
        })
        services.fileCapabilities.tag(request.sourceHandle, `bonded-transfer:${manifest.transferId}`)
        lease = null
        const result = { ...manifest, sourcePath: undefined, progress: scheduler.progress(manifest.pieceCount) }
        return services.fileCapabilities.expose(result, { context })
      } finally {
        if (lease) lease.release()
      }
    },
    'bondedTransfer:nextPiece': async request => {
      const session = services.bondedTransferSessions.get(String(request.transferId || ''))
      if (!session) throw new Error('The bonded transfer session does not exist')
      const assignment = session.scheduler.next(session.manifest.pieceCount)
      if (!assignment) return {
        assignment: null,
        progress: session.scheduler.progress(session.manifest.pieceCount)
      }
      const packet = await services.readEncryptedPiece(session.manifest, assignment.index, session.key)
      return {
        assignment,
        packet,
        progress: session.scheduler.progress(session.manifest.pieceCount)
      }
    },
    'bondedTransfer:pieceResult': request => {
      const session = services.bondedTransferSessions.get(String(request.transferId || ''))
      if (!session) throw new Error('The bonded transfer session does not exist')
      if (request.ok) session.scheduler.succeed(Number(request.index), String(request.routeId || ''), request.metrics || {})
      else session.scheduler.fail(Number(request.index), String(request.routeId || ''), request.error)
      const progress = session.scheduler.progress(session.manifest.pieceCount)
      if (progress.completedPieces === progress.totalPieces) {
        services.bondedTransferSessions.delete(session.manifest.transferId)
        services.fileCapabilities.revokeTag(session.capabilityTag || `bonded-transfer:${session.manifest.transferId}`)
      }
      return progress
    },
    'bondedTransfer:beginReceive': async (request, context) => {
      const outputPath = services.fileCapabilities.resolve(
        request.outputHandle,
        services.fileCapabilities.context(context, { kind: 'file', right: 'write', field: 'outputHandle' })
      )
      const manifest = { ...(request.manifest || {}) }
      delete manifest.sourcePath
      const assembler = new services.BondedPieceAssembler(manifest, outputPath, request.encryptionKey)
      await assembler.initialize()
      services.bondedReceiveSessions.set(manifest.transferId, assembler)
      services.fileCapabilities.tag(request.outputHandle, `bonded-receive:${manifest.transferId}`)
      return { ok: true, transferId: manifest.transferId }
    },
    'bondedTransfer:acceptPiece': async request => {
      const assembler = services.bondedReceiveSessions.get(String(request.transferId || ''))
      if (!assembler) throw new Error('The bonded receive session does not exist')
      return await assembler.accept(request.packet || {})
    },
    'bondedTransfer:finalize': async (request, context) => {
      const id = String(request.transferId || '')
      const assembler = services.bondedReceiveSessions.get(id)
      if (!assembler) throw new Error('The bonded receive session does not exist')
      const result = await assembler.finalize()
      services.bondedReceiveSessions.delete(id)
      const handle = services.fileCapabilities.register(result, {
        context,
        rights: ['read', 'delete', 'scan', 'open', 'reveal', 'export']
      })
      services.fileCapabilities.revokeTag(`bonded-receive:${id}`)
      return { ok: true, path: handle }
    }
  })
}
