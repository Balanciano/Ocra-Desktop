import { ServiceBoundary } from './ServiceBoundary.mjs';

export const identityTransparencyOperations = Object.freeze([
  'prepareIdentityTransparency', 'ingestIdentityTransparencyBundle', 'transparencySummaries', 'loadIdentityTransparencyStore', 'witnessIdentityTransparencyCheckpoint', 'attachIdentityTransparencyWitnesses', 'publishIdentityTransparencyWitness', 'lookupIdentityTransparencyWitness', 'forgetIdentityTransparency'
]);

export class IdentityTransparencyService extends ServiceBoundary {
  constructor(operations) {
    super('IdentityTransparency', operations, identityTransparencyOperations);
  }
}

export function createIdentityTransparencyOperations(context) {
  async function prepareIdentityTransparency(value = {}) {
      return await context.identityTransparencyTransaction(async () => {
          const store = await loadIdentityTransparencyStore();
          let updated = await context.appendLocalIdentityRecord(store, value, context.signIdentityTransparencyMessage);
          let checkpoint = updated.store.local.checkpoints.at(-1) || null;
          let checkpointAppended = false;
          if (context.checkpointDue(updated.store.local.checkpoints, Date.now(), value.checkpointIntervalMs)) {
              const identityFingerprint = updated.store.local.records.at(-1)?.identityFingerprint;
              const lookup = await context.transparencyBlindedLookup(identityFingerprint, value.lookupEpoch);
              const checkpointResult = await context.appendLocalTransparencyCheckpoint(updated.store, { lookup, expiresMs: value.checkpointExpiresMs }, context.signIdentityTransparencyMessage);
              updated = { ...updated, store: checkpointResult.store };
              checkpoint = checkpointResult.checkpoint;
              checkpointAppended = true;
          }
          let sandboxWitnessCount = 0;
          if (checkpoint && typeof context.collectSandboxWitnessAttestations === 'function') {
              const preliminaryBundle = context.createIdentityTransparencyBundle(updated.store, value.presentedRoutes || {});
              const attestations = await context.collectSandboxWitnessAttestations(preliminaryBundle);
              if (Array.isArray(attestations) && attestations.length) {
                  const witnessed = await context.attachLocalTransparencyWitnesses(updated.store, attestations, context.verifyIdentityTransparencyMessage);
                  updated = { ...updated, store: witnessed.store };
                  checkpoint = witnessed.checkpoint;
                  sandboxWitnessCount = checkpoint?.witnesses?.length || 0;
              }
          }
          if (updated.appended || checkpointAppended || sandboxWitnessCount > 0)
              await context.saveIdentityTransparencyStore(updated.store);
          return { bundle: context.createIdentityTransparencyBundle(updated.store, value.presentedRoutes || {}), summaries: context.transparencySummaries(updated.store), appended: updated.appended, checkpointAppended, checkpoint, witnessAssessment: checkpoint ? context.witnessAssessment(checkpoint) : null };
      });
  }

  async function ingestIdentityTransparencyBundle(value = {}) {
      return await context.identityTransparencyTransaction(async () => {
          const store = await loadIdentityTransparencyStore();
          const result = await context.ingestIdentityTransparency(store, value, context.verifyIdentityTransparencyMessage);
          await context.saveIdentityTransparencyStore(result.store);
          return { peer: result.peer, changedFingerprints: result.changedFingerprints, rejected: result.rejected, summaries: context.transparencySummaries(result.store) };
      });
  }

  async function loadIdentityTransparencyStore() {
      await context.ensureTransactionalStateMigrated();
      const values = await context.getTransactionalStateStore().readCollection('transparencyHistory', []);
      return context.sanitizeTransparencyStore(Array.isArray(values) && values.length ? values[0] : {});
  }

  async function witnessIdentityTransparencyCheckpoint(value = {}) {
      return await context.identityTransparencyTransaction(async () => {
          const store = await loadIdentityTransparencyStore();
          const checkpoint = value?.checkpoint;
          const fingerprint = String(checkpoint?.identityFingerprint || '').toLowerCase();
          const peer = store.peers[fingerprint];
          if (!peer?.records?.length)
              throw new Error('The checkpoint identity has no locally verified contact history');
          await context.requireSavedWitnessContact(fingerprint);
          await context.verifyTransparencyCheckpoint(checkpoint, context.verifyIdentityTransparencyMessage, peer.records);
          return await context.createWitnessAttestation(checkpoint, context.signIdentityTransparencyMessage);
      });
  }

  async function attachIdentityTransparencyWitnesses(value = {}) {
      return await context.identityTransparencyTransaction(async () => {
          const store = await loadIdentityTransparencyStore();
          const result = await context.attachLocalTransparencyWitnesses(store, value?.attestations, context.verifyIdentityTransparencyMessage);
          await context.saveIdentityTransparencyStore(result.store);
          return { checkpoint: result.checkpoint, assessment: result.assessment, summaries: context.transparencySummaries(result.store) };
      });
  }

  async function publishIdentityTransparencyWitness(value = {}) {
      const store = await loadIdentityTransparencyStore();
      const checkpoint = store.local.checkpoints.at(-1);
      if (!checkpoint)
          throw new Error('No local transparency checkpoint is available for publication');
      const targetFingerprint = context.normalizeDeviceFingerprint(value.targetFingerprint).toLowerCase();
      const targetContact = await context.requireSavedWitnessContact(targetFingerprint);
      const identity = await context.loadOrCreateNostrRendezvousIdentity();
      const publicIdentity = await context.rendezvousPublicIdentity(identity, targetFingerprint);
      const payload = context.createIdentityTransparencyBundle(store, value.presentedRoutes || {});
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      const result = { lookup: checkpoint.lookup, nostr: null, dht: null, errors: [] };
      if (transports.has('nostr')) {
          try {
              result.nostr = await context.publishWitnessNostr({
                  relays: targetContact.endpoints.nostrRelays.length ? targetContact.endpoints.nostrRelays : value.relays,
                  signerHandle: publicIdentity.nostrHandle,
                  signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign },
                  capability: publicIdentity.rendezvousSecret,
                  lookup: checkpoint.lookup,
                  payload,
                  expiresMs: value.expiresMs,
                  networkPolicy: await context.networkPolicy('nostr')
              });
          }
          catch (error) {
              result.errors.push(`Nostr: ${error.message}`);
          }
      }
      if (transports.has('dht')) {
          const policy = await context.networkPolicy('dht');
          if (policy.mode === 'tor')
              result.errors.push('DHT: unavailable in Tor-only mode because BEP44 uses UDP');
          else {
              try {
                  result.dht = await context.publishWitnessDht({ magnet: publicIdentity.magnetDht, signerHandle: publicIdentity.dhtHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, capability: publicIdentity.rendezvousSecret, lookup: checkpoint.lookup, payload, options: value.dhtOptions || {} });
              }
              catch (error) {
                  result.errors.push(`DHT: ${error.message}`);
              }
          }
      }
      if (!result.nostr && !result.dht)
          throw new Error(result.errors.join('; ') || 'No witnessed transparency transport was selected');
      return result;
  }

  async function lookupIdentityTransparencyWitness(value = {}) {
      const expectedFingerprint = context.normalizeDeviceFingerprint(value.expectedFingerprint).toLowerCase();
      const expectedContact = await context.requireSavedWitnessContact(expectedFingerprint);
      const endpoints = expectedContact.endpoints;
      if (!endpoints.rendezvousSecret)
          throw new Error('The saved contact has no witnessed-transparency decryption capability');
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      const candidates = [];
      const errors = [];
      if (transports.has('nostr')) {
          try {
              candidates.push(await context.lookupWitnessNostr({ relays: endpoints.nostrRelays, expectedAuthor: endpoints.nostrPubkey, capability: endpoints.rendezvousSecret, lookup: value.lookup, networkPolicy: await context.networkPolicy('nostr') }));
          }
          catch (error) {
              errors.push(`Nostr: ${error.message}`);
          }
      }
      const witnessMagnet = String(value.magnetDht || endpoints.magnetDht || '');
      if (transports.has('dht') && witnessMagnet) {
          const policy = await context.networkPolicy('dht');
          if (policy.mode === 'tor')
              errors.push('DHT: unavailable in Tor-only mode because BEP44 uses UDP');
          else {
              try {
                  candidates.push(await context.lookupWitnessDht({ magnet: witnessMagnet, capability: endpoints.rendezvousSecret, lookup: value.lookup, options: value.dhtOptions || {} }));
              }
              catch (error) {
                  errors.push(`DHT: ${error.message}`);
              }
          }
      }
      if (!candidates.length)
          throw new Error(errors.join('; ') || 'No witnessed transparency checkpoint was found');
      let lastError = null;
      for (const candidate of candidates) {
          try {
              const ingested = await ingestIdentityTransparencyBundle({ ...candidate.payload, reporterFingerprint: expectedFingerprint, expectedFingerprint, witnessesReachable: true });
              return { transport: candidate.transport, ingested, errors };
          }
          catch (error) {
              lastError = error;
          }
      }
      throw lastError || new Error('The witnessed transparency checkpoint could not be verified');
  }

  async function forgetIdentityTransparency(fingerprint) {
      return await context.identityTransparencyTransaction(async () => {
          const store = context.forgetIdentityTransparencyPeer(await loadIdentityTransparencyStore(), fingerprint);
          await context.saveIdentityTransparencyStore(store);
          return context.transparencySummaries(store);
      });
  }

  return Object.freeze({
    prepareIdentityTransparency,
    ingestIdentityTransparencyBundle,
    transparencySummaries: context.transparencySummaries,
    loadIdentityTransparencyStore,
    witnessIdentityTransparencyCheckpoint,
    attachIdentityTransparencyWitnesses,
    publishIdentityTransparencyWitness,
    lookupIdentityTransparencyWitness,
    forgetIdentityTransparency,
  });
}
