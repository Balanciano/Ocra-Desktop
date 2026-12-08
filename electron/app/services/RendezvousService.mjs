import { ServiceBoundary } from './ServiceBoundary.mjs';

export const rendezvousOperations = Object.freeze([
  'testNostrRelay', 'testDht', 'generateMagnet', 'rendezvousPublicIdentity', 'loadOrCreateNostrRendezvousIdentity', 'observedNetworkOperation', 'publishNostrRendezvous', 'lookupNostrRendezvous', 'publishDhtRendezvous', 'lookupDhtRendezvous', 'mailboxResultTransport', 'createGroupMailboxIdentity', 'publishDirectMailbox', 'syncDirectMailbox', 'publishGroupMailbox', 'syncGroupMailbox', 'publishDirectDataFrame', 'syncDirectDataFrames', 'publishGroupDataFrame', 'syncGroupDataFrames', 'createGroupGovernanceProposal', 'createGroupGovernanceVote', 'finalizeGroupGovernance', 'applyGroupGovernance', 'verifyGroupGovernance', 'calculateGroupMulticastTopology', 'createGroupBootstrapLink', 'publishGroupBootstrapJoin', 'syncGroupBootstrapRequestsMain', 'publishGroupBootstrapAdmissionMain', 'syncGroupBootstrapAdmissionsMain'
]);

export class RendezvousService extends ServiceBoundary {
  constructor(operations) {
    super('Rendezvous', operations, rendezvousOperations);
  }
}

export function createRendezvousOperations(context) {
  const publicIdentities = new Map();
  let rootIdentityLoad = null;
  async function testNostrRelay(urlValue) {
      const policy = await context.networkPolicy('nostr');
      const parsed = new URL(context.validateNostrRelay(urlValue, policy));
      const startedAt = Date.now();
      return await new Promise((resolve, reject) => {
          const socket = context.createPolicyWebSocket(parsed.toString(), policy, { maxPayload: 512 * 1024 });
          const subscription = context.randomBytes(8).toString('hex');
          const timer = setTimeout(() => { try {
              socket.close();
          }
          catch { } ; reject(new Error('Timed out while testing the Nostr relay')); }, 8000);
          socket.onopen = () => socket.send(JSON.stringify(['REQ', subscription, { kinds: [1], limit: 1 }]));
          socket.onerror = () => { clearTimeout(timer); reject(new Error('The Nostr relay connection failed')); };
          socket.onmessage = event => {
              try {
                  const message = JSON.parse(context.boundedWebSocketText(event.data));
                  if (Array.isArray(message) && ['EVENT', 'EOSE', 'NOTICE', 'CLOSED'].includes(message[0])) {
                      clearTimeout(timer);
                      try {
                          socket.send(JSON.stringify(['CLOSE', subscription]));
                          socket.close();
                      }
                      catch { }
                      resolve({ ok: true, latencyMs: Date.now() - startedAt, relay: parsed.toString(), transport: policy.mode === 'tor' ? 'tor-socks5h' : 'direct', detail: policy.mode === 'tor' ? 'Relay WebSocket and NIP-01 responded through Tor with proxy-side hostname resolution.' : 'Relay WebSocket and NIP-01 responded through the explicitly enabled direct or own-VPN route.' });
                  }
              }
              catch { }
          };
      });
  }

  async function testDht(magnet) {
      await context.networkPolicy('udp');
      return await context.testDhtBootstrap(magnet);
  }

  async function generateMagnet(value = {}) {
      const identity = await loadOrCreateNostrRendezvousIdentity();
      return (await rendezvousPublicIdentity(identity, context.normalizeDeviceFingerprint(value.targetFingerprint))).magnetDht;
  }

  async function rendezvousPublicIdentity(identity, targetFingerprint = '') {
      const target = context.normalizeDeviceFingerprint(targetFingerprint);
      const key = JSON.stringify([identity?.nostrHandle, identity?.rendezvousSecret, target]);
      if (publicIdentities.has(key)) {
          const existing = publicIdentities.get(key);
          publicIdentities.delete(key); publicIdentities.set(key, existing);
          return existing;
      }
      const operation = deriveRendezvousPublicIdentity(identity, target);
      publicIdentities.set(key, operation);
      while (publicIdentities.size > 128) publicIdentities.delete(publicIdentities.keys().next().value);
      try { return await operation; }
      catch (error) { if (publicIdentities.get(key) === operation) publicIdentities.delete(key); throw error; }
  }

  async function deriveRendezvousPublicIdentity(identity, targetFingerprint = '') {
      if (!context.secureVaultHandlePattern.test(String(identity?.nostrHandle || '')))
          throw new Error('The protected rendezvous signer handle is invalid');
      const normalizedTarget = context.normalizeDeviceFingerprint(targetFingerprint);
      const capability = context.deriveRendezvousCapability(identity.rendezvousSecret, normalizedTarget);
      const secret = context.base64UrlBuffer(capability);
      if (!secret)
          throw new Error('The derived rendezvous capability is invalid');
      const topic = context.createHash('sha256').update('GooglePQShare/Nostr/topic/v1').update(secret).digest('hex');
      secret.fill(0);
      const nostrContext = Buffer.from(`GooglePQShare/Nostr/author/v2\0${normalizedTarget}`, 'utf8');
      const dhtContext = Buffer.from(`GooglePQShare/DHT/Ed25519/v2\0${normalizedTarget}`, 'utf8');
      let nostrHandle = '';
      let dhtHandle = '';
      try {
          nostrHandle = await context.nativeVaultCrypto.derive(identity.nostrHandle, 'nostr-private', nostrContext, 32, { persistent: true, label: `nostr-author:${normalizedTarget || 'public'}` });
          dhtHandle = await context.nativeVaultCrypto.derive(identity.nostrHandle, 'dht-private', dhtContext, 32, { persistent: true, label: `dht-author:${normalizedTarget || 'public'}` });
      }
      finally {
          nostrContext.fill(0);
          dhtContext.fill(0);
      }
      const nostrPubkey = await context.nativeVaultCrypto.nostrPublicKey(nostrHandle);
      const dhtPublic = await context.nativeVaultCrypto.dhtPublicKey(dhtHandle);
      const dhtIdentity = context.createDhtIdentityFromPublicKey(dhtPublic.publicKey, capability, normalizedTarget);
      dhtIdentity.publicKey.fill(0);
      dhtIdentity.baseSalt.fill(0);
      dhtIdentity.target.fill(0);
      return { nostrPubkey, nostrHandle, dhtHandle, rendezvousSecret: capability, nostrTopic: topic, magnetDht: dhtIdentity.magnet, createdAt: identity.createdAt, targeted: Boolean(normalizedTarget) };
  }

  async function loadOrCreateNostrRendezvousIdentity() {
      if (!rootIdentityLoad) rootIdentityLoad = loadOrCreateRendezvousRoot().finally(() => { rootIdentityLoad = null; });
      return rootIdentityLoad;
  }

  async function loadOrCreateRendezvousRoot() {
      await context.ensureTransactionalStateMigrated();
      const metadata = await context.getTransactionalStateStore().readCollection('recoveryMetadata', {});
      const stored = metadata?.rendezvousIdentity;
      if (stored)
          return context.normalizeRecoveryRendezvousIdentity(stored);
      const nostrHandle = await context.nativeVaultCrypto.generate('nostr-private', 32, { persistent: true, label: 'nostr-rendezvous-root' });
      if (!context.secureVaultHandlePattern.test(nostrHandle))
          throw new Error('The native vault did not create a Nostr identity handle');
      const identity = { version: 2, nostrHandle, rendezvousSecret: context.randomBytes(32).toString('base64url'), createdAt: new Date().toISOString() };
      await context.getTransactionalStateStore().transaction(state => {
          state.recoveryMetadata = { ...(state.recoveryMetadata || {}), rendezvousIdentity: identity };
      }, 'rendezvous-identity-create');
      return identity;
  }

  async function observedNetworkOperation(value, operation) {
      const startedAt = Date.now();
      try {
          const result = await operation();
          context.reportNetworkPrivacyRoute({ ...value, latencyMs: Number(value.latencyMs || Date.now() - startedAt), success: true });
          return result;
      }
      catch (error) {
          context.reportNetworkPrivacyRoute({ ...value, latencyMs: Date.now() - startedAt, success: false, failoverReason: String(error?.message || error || 'Network operation failed').slice(0, 240) });
          throw error;
      }
  }

  async function publishNostrRendezvous(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const relays = context.sanitizeNostrRelays(value.relays, policy);
      if (!relays.length)
          throw new Error('Configure at least one valid Nostr relay');
      const inviteCode = String(value.inviteCode || '');
      if (!/^GPQO[12]:/.test(inviteCode) || inviteCode.length > 65536)
          throw new Error('Only a bounded authenticated GPQO1 or GPQO2 onion invitation may be published');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const publicIdentity = await rendezvousPublicIdentity(identity, value.targetFingerprint);
      const { key, topic } = context.rendezvousKey(publicIdentity.rendezvousSecret);
      const now = Date.now();
      const expiresAtMs = now + Math.max(60, Math.min(3600, Number(value.expiresSeconds || 900))) * 1000;
      const clear = context.encodeProtocolMessage('onion_rendezvous', { version: 2, transport: 'tor-onion-tcp', inviteCode, createdAt: now, expiresAt: expiresAtMs, authorFingerprint: context.normalizeDeviceFingerprint(value.authorFingerprint), targetFingerprint: context.normalizeDeviceFingerprint(value.targetFingerprint) });
      const sealed = context.aesSeal(key, clear, `GooglePQShare/Nostr/rendezvous/${topic}`);
      const envelope = context.encodeRendezvousCiphertext(sealed, 'none');
      key.fill(0);
      clear.fill(0);
      const unsigned = { created_at: Math.floor(now / 1000), kind: 30078, tags: [['d', topic], ['t', 'googlepqshare-rendezvous-v2'], ['expiration', String(Math.floor(expiresAtMs / 1000))]], content: `GPQCBOR1:${envelope.toString('base64url')}` };
      envelope.fill(0);
      const event = await context.signNostrEventWithSigner(unsigned, publicIdentity.nostrHandle, { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign });
      const results = await Promise.allSettled(relays.map(relay => context.publishNostrEvent(relay, event, policy)));
      const accepted = results.filter(result => result.status === 'fulfilled').map(result => result.value);
      if (!accepted.length)
          throw new Error(results.map(result => result.status === 'rejected' ? result.reason?.message : '').filter(Boolean).join('; ') || 'No Nostr relay accepted the encrypted rendezvous event');
      return { ok: true, eventId: event.id, topic, pubkey: publicIdentity.nostrPubkey, expiresAt: new Date(expiresAtMs).toISOString(), accepted, failed: results.length - accepted.length };
  }

  async function lookupNostrRendezvous(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const relays = context.sanitizeNostrRelays(value.relays, policy);
      if (!relays.length)
          throw new Error('The saved contact has no usable Nostr relays');
      const expectedPubkey = String(value.nostrPubkey || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expectedPubkey))
          throw new Error('The saved contact has no valid Nostr author key');
      const { key, topic } = context.rendezvousKey(value.rendezvousSecret);
      const responses = await Promise.allSettled(relays.map(relay => context.queryNostrRelay(relay, topic, expectedPubkey, policy)));
      const candidates = [];
      for (const response of responses) {
          if (response.status !== 'fulfilled')
              continue;
          for (const event of response.value.events) {
              try {
                  if (!context.verifyNostrEvent(event) || event.pubkey !== expectedPubkey || event.kind !== 30078)
                      continue;
                  if (!Array.isArray(event.tags) || !event.tags.some(tag => Array.isArray(tag) && tag[0] === 'd' && tag[1] === topic))
                      continue;
                  const content = String(event.content || '');
                  if (!content.startsWith('GPQCBOR1:'))
                      continue;
                  const packet = Buffer.from(content.slice(9), 'base64url');
                  if (!packet.length || packet.toString('base64url') !== content.slice(9))
                      continue;
                  const wrapper = context.decodeRendezvousCiphertext(packet, 'none');
                  packet.fill(0);
                  const clear = context.aesOpen(key, wrapper, `GooglePQShare/Nostr/rendezvous/${topic}`);
                  const payload = context.decodeProtocolMessage('onion_rendezvous', clear).body;
                  clear.fill(0);
                  const expires = payload.expiresAt;
                  if (payload.version !== 2 || payload.transport !== 'tor-onion-tcp' || !/^GPQO[12]:/.test(String(payload.inviteCode || '')) || expires <= Date.now())
                      continue;
                  const expectedFingerprint = context.normalizeDeviceFingerprint(value.expectedFingerprint);
                  const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
                  const authorFingerprint = context.normalizeDeviceFingerprint(payload.authorFingerprint);
                  const targetFingerprint = context.normalizeDeviceFingerprint(payload.targetFingerprint);
                  const createdAt = payload.createdAt;
                  const eventCreatedAt = Number(event.created_at || 0) * 1000;
                  if (!Number.isFinite(createdAt) || createdAt > Date.now() + 5 * 60 * 1000 || createdAt < Date.now() - 24 * 60 * 60 * 1000)
                      continue;
                  if (!Number.isFinite(eventCreatedAt) || eventCreatedAt > Date.now() + 5 * 60 * 1000 || eventCreatedAt < Date.now() - 24 * 60 * 60 * 1000)
                      continue;
                  if (expectedFingerprint && authorFingerprint !== expectedFingerprint)
                      continue;
                  if (targetFingerprint && targetFingerprint !== localFingerprint)
                      continue;
                  candidates.push({ ...payload, eventId: event.id, relay: response.value.relay, createdAtUnix: Number(event.created_at || 0) });
              }
              catch { }
          }
      }
      key.fill(0);
      candidates.sort((left, right) => right.createdAtUnix - left.createdAtUnix);
      if (!candidates.length)
          throw new Error('No valid unexpired post-quantum-protected onion invitation was found on the configured Nostr relays');
      return candidates[0];
  }

  async function publishDhtRendezvous(value = {}) {
      await context.networkPolicy('udp');
      const inviteCode = String(value.inviteCode || '');
      if (!/^GPQO[12]:/.test(inviteCode) || inviteCode.length > 65536)
          throw new Error('Only a bounded authenticated GPQO1 or GPQO2 onion invitation may be published');
      const targetFingerprint = context.normalizeDeviceFingerprint(value.targetFingerprint);
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const publicIdentity = await rendezvousPublicIdentity(identity, targetFingerprint);
      const requestedMagnet = String(value.magnet || '').trim();
      if (requestedMagnet && requestedMagnet !== publicIdentity.magnetDht)
          throw new Error('The requested DHT capability does not match the protected per-contact publisher identity');
      const { key, target } = context.dhtEnvelopeKey(publicIdentity.magnetDht);
      const now = Date.now();
      const expiresAtMs = now + Math.max(60, Math.min(3600, Number(value.expiresSeconds || 900))) * 1000;
      let clear = context.encodeProtocolMessage('onion_rendezvous', { version: 2, transport: 'tor-onion-tcp', inviteCode, createdAt: now, expiresAt: expiresAtMs, authorFingerprint: context.normalizeDeviceFingerprint(value.authorFingerprint), targetFingerprint });
      let compressed = Buffer.alloc(0);
      let wrapper = Buffer.alloc(0);
      try {
          compressed = context.deflateRawSync(clear, { level: 9 });
          if (compressed.length > 96 * 1024)
              throw new Error('The compressed onion invitation is too large for bounded DHT publication');
          const sealed = context.aesSeal(key, compressed, `GooglePQShare/DHT/rendezvous/${target}`);
          wrapper = context.encodeRendezvousCiphertext(sealed, 'deflate-raw');
          const published = await context.publishDhtValue(publicIdentity.magnetDht, publicIdentity.dhtHandle, wrapper, { signMutableRecord: context.nativeVaultCrypto.dhtSign });
          return { ...published, magnet: publicIdentity.magnetDht, expiresAt: new Date(expiresAtMs).toISOString() };
      }
      finally {
          key.fill(0);
          clear.fill(0);
          compressed.fill(0);
          wrapper.fill(0);
      }
  }

  async function lookupDhtRendezvous(value = {}) {
      await context.networkPolicy('udp');
      const magnet = String(value.magnet || '').trim();
      const { key, target } = context.dhtEnvelopeKey(magnet);
      let found = null;
      let compressed = Buffer.alloc(0);
      let clear = Buffer.alloc(0);
      try {
          found = await context.lookupDhtValue(magnet);
          if (!found?.payload || found.payload.length > 128 * 1024)
              throw new Error('The DHT rendezvous wrapper exceeds the allowed size');
          const wrapper = context.decodeRendezvousCiphertext(found.payload, 'deflate-raw');
          compressed = context.aesOpen(key, wrapper, `GooglePQShare/DHT/rendezvous/${target}`);
          clear = context.inflateRawSync(compressed, { maxOutputLength: 128 * 1024 });
          const payload = context.decodeProtocolMessage('onion_rendezvous', clear).body;
          const expires = payload.expiresAt;
          const createdAt = payload.createdAt;
          if (payload.version !== 2 || payload.transport !== 'tor-onion-tcp' || !/^GPQO[12]:/.test(String(payload.inviteCode || '')) || expires <= Date.now())
              throw new Error('The DHT onion invitation is invalid or expired');
          if (!Number.isFinite(createdAt) || createdAt > Date.now() + 5 * 60 * 1000 || createdAt < Date.now() - 24 * 60 * 60 * 1000)
              throw new Error('The DHT onion invitation timestamp is outside the accepted window');
          const expectedFingerprint = context.normalizeDeviceFingerprint(value.expectedFingerprint);
          const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
          const authorFingerprint = context.normalizeDeviceFingerprint(payload.authorFingerprint);
          const targetFingerprint = context.normalizeDeviceFingerprint(payload.targetFingerprint);
          if (expectedFingerprint && authorFingerprint !== expectedFingerprint)
              throw new Error('The DHT invitation author does not match the saved verified device');
          if (targetFingerprint && targetFingerprint !== localFingerprint)
              throw new Error('The DHT invitation was encrypted for a different device');
          return { ...payload, dhtTarget: target, sequence: found.sequence, chunks: found.chunks };
      }
      finally {
          key.fill(0);
          if (found?.payload)
              found.payload.fill(0);
          compressed.fill(0);
          clear.fill(0);
      }
  }

  function mailboxResultTransport(result, fallback = 'nostr') {
      if (result?.nostr || result?.nostrEvents || result?.sources?.nostr)
          return 'nostr';
      if (result?.dht || result?.dhtEvents || result?.sources?.dht)
          return 'dht';
      if (Array.isArray(result?.errors) && result.errors.some(value => /^Nostr:/i.test(String(value))))
          return 'dht';
      return fallback;
  }

  async function createGroupMailboxIdentity(value = {}) {
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const groupId = String(value.groupId || '').toLowerCase();
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(groupId))
          throw new Error('The group identifier is invalid');
      const groupSecret = await context.migrateOrCreateGroupHandle(value.groupSecret, 'group-content', `group:${groupId}:content`);
      const groupRoutingSecret = await context.migrateOrCreateGroupHandle(value.groupRoutingSecret, 'group-routing', `group:${groupId}:routing`);
      if (!context.secureVaultHandlePattern.test(groupSecret) || !context.secureVaultHandlePattern.test(groupRoutingSecret))
          throw new Error('The native vault did not return group capability handles');
      const local = await context.nativeGroupMailboxIdentity(identity, groupId, groupRoutingSecret, localFingerprint);
      return { groupSecret, groupRoutingSecret, topic: local.topic, nostrPubkey: local.nostrPubkey, magnetDht: local.magnetDht };
  }

  async function publishDirectMailbox(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const targetFingerprint = context.normalizeDeviceFingerprint(value.targetFingerprint);
      if (!localFingerprint || !targetFingerprint || localFingerprint === targetFingerprint)
          throw new Error('A different verified saved contact is required');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const local = await context.nativeDirectMailboxIdentity(identity, targetFingerprint);
      const scope = context.mailboxScopeDirect(localFingerprint, targetFingerprint);
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      const built = await context.buildMailboxEvent({ ...value.event, senderFingerprint: localFingerprint, groupId: '' });
      let fullData = { event: built, nostr: null, dht: null, errors: [] };
      try {
          if (built.kind === 'file') {
              fullData = await context.publishMailboxFullData({
                  event: built,
                  transports: [...transports],
                  relays: value.relays,
                  signerHandle: local.signerHandle,
                  signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign },
                  capability: local.rendezvousSecret,
                  magnet: local.magnetDht,
                  dhtSignerHandle: local.dhtSignerHandle,
                  signMutableRecord: context.nativeVaultCrypto.dhtSign,
                  scope,
                  networkPolicy: policy
              });
          }
          const event = fullData.event;
          const result = { event, nostr: null, dht: null, fullData: { nostr: fullData.nostr, dht: fullData.dht }, publicIdentity: { nostrPubkey: local.nostrPubkey, rendezvousSecret: local.rendezvousSecret, magnetDht: local.magnetDht } };
          const outbox = context.appendMailboxOutbox(scope, event);
          const failures = [...fullData.errors];
          if (transports.has('nostr')) {
              try {
                  result.nostr = await context.publishMailboxNostr({ relays: value.relays, signerHandle: local.signerHandle, signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign }, capability: local.rendezvousSecret, scope, event, networkPolicy: policy });
              }
              catch (error) {
                  failures.push(`Nostr mailbox: ${error.message}`);
              }
          }
          if (transports.has('dht') && policy.mode !== 'tor') {
              try {
                  result.dht = await context.publishMailboxDht({ magnet: local.magnetDht, signerHandle: local.dhtSignerHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, capability: local.rendezvousSecret, scope, events: outbox });
              }
              catch (error) {
                  failures.push(`DHT mailbox: ${error.message}`);
              }
          }
          else if (transports.has('dht')) {
              failures.push('DHT mailbox: disabled because Tor cannot carry Mainline DHT UDP');
          }
          if (!result.nostr && !result.dht)
              throw new Error(failures.join('; ') || 'Choose at least one mailbox transport');
          result.errors = failures;
          return result;
      }
      finally {
      }
  }

  async function syncDirectMailbox(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const remoteFingerprint = context.normalizeDeviceFingerprint(value.remoteFingerprint);
      const endpoints = context.sanitizeContactRecord({ endpoints: value.endpoints || {} }).endpoints;
      if (!localFingerprint || !remoteFingerprint || localFingerprint === remoteFingerprint)
          throw new Error('A different verified saved contact is required');
      const scope = context.mailboxScopeDirect(remoteFingerprint, localFingerprint);
      const found = new Map();
      const errors = [];
      let transportsResponded = 0;
      if (endpoints.nostrRelays.length && endpoints.nostrPubkey && endpoints.rendezvousSecret) {
          try {
              const result = await context.lookupMailboxNostr({ relays: endpoints.nostrRelays, authors: [endpoints.nostrPubkey], capability: endpoints.rendezvousSecret, scope, expectedFingerprint: remoteFingerprint, since: value.since, networkPolicy: policy });
              transportsResponded += 1;
              for (const event of result.events)
                  found.set(event.id, event);
          }
          catch (error) {
              errors.push(`Nostr: ${error.message}`);
          }
      }
      if (endpoints.magnetDht && policy.mode !== 'tor') {
          try {
              const result = await context.lookupMailboxDht({ magnet: endpoints.magnetDht, scope, expectedFingerprint: remoteFingerprint });
              transportsResponded += 1;
              for (const event of result.events)
                  found.set(event.id, event);
          }
          catch (error) {
              errors.push(`DHT: ${error.message}`);
          }
      }
      else if (endpoints.magnetDht)
          errors.push('DHT: disabled because Tor cannot carry Mainline DHT UDP');
      if (!endpoints.nostrRelays.length && !endpoints.magnetDht)
          throw new Error('This contact has no direct mailbox transport');
      const events = await context.materializeMailboxEvents([...found.values()].sort((left, right) => left.sentAt - right.sentAt), {
          scope,
          networkPolicy: policy,
          relays: endpoints.nostrRelays,
          authors: endpoints.nostrPubkey ? [endpoints.nostrPubkey] : [],
          capability: endpoints.rendezvousSecret,
          magnet: endpoints.magnetDht
      });
      return { events, errors, transportsResponded };
  }

  async function publishGroupMailbox(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const groupId = String(value.groupId || '').toLowerCase();
      const groupSecret = context.validGroupSecret(value.groupSecret);
      const groupRoutingSecret = context.validGroupSecret(value.groupRoutingSecret) || groupSecret;
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!groupSecret)
          throw new Error('The group mailbox key has not been received yet');
      const local = await context.nativeGroupMailboxIdentity(identity, groupId, groupRoutingSecret, localFingerprint);
      const shared = await context.sharedGroupTransport(groupId, groupRoutingSecret);
      const scope = context.mailboxScopeGroup(groupId);
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      let outboundEvent = { ...value.event, senderFingerprint: localFingerprint, groupId };
      if (outboundEvent.kind === 'group_bootstrap_announce') {
          const privateKeyHandle = context.normalizeBootstrapKemPrivateKey(outboundEvent.bootstrapKemPrivateKey);
          if (!context.secureVaultHandlePattern.test(privateKeyHandle))
              throw new Error('New group-bootstrap announcements require a native secure-key handle');
          outboundEvent = {
              ...outboundEvent,
              bootstrapKemPrivateKeyWrapped: await context.wrapGroupBootstrapKemPrivateKey(privateKeyHandle, groupSecret, groupId, outboundEvent.bootstrapCapabilityId)
          };
          delete outboundEvent.bootstrapKemPrivateKey;
      }
      const built = await context.buildMailboxEvent(outboundEvent);
      let fullData = { event: built, nostr: null, dht: null, errors: [] };
      try {
          if (built.kind === 'file') {
              fullData = await context.publishMailboxFullData({
                  event: built,
                  transports: [...transports],
                  relays: value.relays,
                  signerHandle: shared.signerHandle,
                  signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign },
                  capability: shared.capability,
                  encryptionCapability: groupSecret,
                  crypto: context.nativeVaultCrypto,
                  groupId,
                  keyVersion: Math.max(1, Number(value.keyVersion || 1)),
                  magnet: shared.magnetDht,
                  dhtSignerHandle: shared.dhtSignerHandle,
                  signMutableRecord: context.nativeVaultCrypto.dhtSign,
                  scope,
                  networkPolicy: policy
              });
          }
          const event = fullData.event;
          const outbox = context.appendMailboxOutbox(`${scope}:${localFingerprint}`, event);
          const result = { event, nostr: null, dht: null, fullData: { nostr: fullData.nostr, dht: fullData.dht }, publicIdentity: { nostrPubkey: local.nostrPubkey, magnetDht: local.magnetDht, multicastNostrPubkey: shared.nostrPubkey, multicastMagnetDht: shared.magnetDht } };
          const failures = [...fullData.errors];
          if (transports.has('nostr')) {
              try {
                  result.nostr = await context.publishMailboxNostr({ relays: value.relays, signerHandle: local.signerHandle, signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign }, topic: local.topic, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, keyVersion: Math.max(1, Number(value.keyVersion || event.keyVersion || 1)), scope, event, networkPolicy: policy });
              }
              catch (error) {
                  failures.push(`Nostr mailbox: ${error.message}`);
              }
          }
          if (transports.has('dht') && policy.mode !== 'tor') {
              try {
                  result.dht = await context.publishMailboxDht({ magnet: local.magnetDht, signerHandle: local.dhtSignerHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || event.keyVersion || 1)), scope, events: outbox });
              }
              catch (error) {
                  failures.push(`DHT mailbox: ${error.message}`);
              }
          }
          else if (transports.has('dht')) {
              failures.push('DHT mailbox: disabled because Tor cannot carry Mainline DHT UDP');
          }
          if (!result.nostr && !result.dht)
              throw new Error(failures.join('; ') || 'Choose at least one group mailbox transport');
          result.errors = failures;
          return result;
      }
      finally {
      }
  }

  async function syncGroupMailbox(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const groupId = String(value.groupId || '').toLowerCase();
      const groupSecret = context.validGroupSecret(value.groupSecret);
      const groupRoutingSecret = context.validGroupSecret(value.groupRoutingSecret) || groupSecret;
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!groupSecret)
          throw new Error('The group mailbox key has not been received yet');
      const scope = context.mailboxScopeGroup(groupId);
      const groupTopicDigest = await context.nativeVaultCrypto.hmac(groupRoutingSecret, Buffer.from(`GooglePQShare/Mailbox/topic/v2\0group:${groupId}`, 'utf8'));
      const groupTopic = Buffer.from(groupTopicDigest, 'base64url').toString('hex');
      const shared = await context.sharedGroupTransport(groupId, groupRoutingSecret);
      const allMembers = Array.isArray(value.members) ? value.members.slice(0, 32).map(context.sanitizeGroupMember).filter(member => member.approved && member.fingerprint) : [];
      const members = allMembers.filter(member => member.fingerprint !== localFingerprint);
      const found = new Map();
      const errors = [];
      const relays = [...new Set(members.flatMap(member => member.endpoints.nostrRelays || []).concat(Array.isArray(value.relays) ? value.relays : []))].slice(0, 8);
      const authors = members.map(member => member.mailboxNostrPubkey).filter(Boolean);
      if (relays.length && authors.length) {
          try {
              const result = await context.lookupMailboxNostr({ relays, authors, topic: groupTopic, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, groupId, since: value.since, networkPolicy: policy });
              for (const event of result.events) {
                  if (members.some(member => member.fingerprint === event.senderFingerprint && member.mailboxNostrPubkey === event.authorPubkey))
                      found.set(event.id, event);
              }
          }
          catch (error) {
              errors.push(`Nostr: ${error.message}`);
          }
      }
      if (policy.mode !== 'tor')
          await Promise.all(members.filter(member => member.mailboxMagnetDht).map(async (member) => {
              try {
                  const result = await context.lookupMailboxDht({ magnet: member.mailboxMagnetDht, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, expectedFingerprint: member.fingerprint, groupId });
                  for (const event of result.events)
                      found.set(event.id, event);
              }
              catch (error) {
                  errors.push(`DHT ${member.fingerprint.slice(0, 12)}: ${error.message}`);
              }
          }));
      else if (members.some(member => member.mailboxMagnetDht))
          errors.push('DHT: disabled because Tor cannot carry Mainline DHT UDP');
      let events = [];
      try {
          events = await context.materializeMailboxEvents([...found.values()].sort((left, right) => left.sentAt - right.sentAt), {
              scope,
              networkPolicy: policy,
              resolveRoute: event => {
                  let reseedDht = false;
                  try {
                      const topology = context.multicastTopology({
                          groupId,
                          senderFingerprint: event.senderFingerprint,
                          memberFingerprints: allMembers.map(member => member.fingerprint),
                          seed: String(event.objectId || event.id),
                          fanout: value.fanout || 3
                      });
                      reseedDht = Boolean(topology.nodes.find(node => node.fingerprint === localFingerprint)?.children.length);
                  }
                  catch { }
                  return {
                      relays,
                      authors: [shared.nostrPubkey],
                      capability: shared.capability,
                      encryptionCapability: groupSecret,
                      crypto: context.nativeVaultCrypto,
                      groupId,
                      keyVersion: Math.max(1, Number(value.keyVersion || 1)),
                      magnet: shared.magnetDht,
                      dhtSignerHandle: shared.dhtSignerHandle,
                      reseedDht
                  };
              }
          });
      }
      finally {
      }
      const importedEvents = [];
      for (const event of events) {
          if (event.kind !== 'group_bootstrap_announce') {
              importedEvents.push(event);
              continue;
          }
          let bootstrapKemPrivateKey = '';
          if (event.bootstrapKemPrivateKeyWrapped) {
              bootstrapKemPrivateKey = await context.importGroupBootstrapKemPrivateKey(event.bootstrapKemPrivateKeyWrapped, groupSecret, groupId, event.bootstrapCapabilityId, event.id, event.senderFingerprint);
          }
          else if (event.bootstrapKemPrivateKey) {
              bootstrapKemPrivateKey = await context.migrateLegacyGroupBootstrapKemPrivateKey(event.bootstrapKemPrivateKey, groupId, event.senderFingerprint);
          }
          if (!bootstrapKemPrivateKey) {
              errors.push(`Vault import ${String(event.senderFingerprint || '').slice(0, 12)}: the group-bootstrap private key was unavailable`);
              continue;
          }
          const imported = { ...event, bootstrapKemPrivateKey };
          delete imported.bootstrapKemPrivateKeyWrapped;
          importedEvents.push(imported);
      }
      return { events: importedEvents, errors, membersChecked: members.length, multicast: { nostrPubkey: shared.nostrPubkey, magnetDht: shared.magnetDht } };
  }

  async function publishDirectDataFrame(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const targetFingerprint = context.normalizeDeviceFingerprint(value.targetFingerprint);
      if (!localFingerprint || !targetFingerprint || localFingerprint === targetFingerprint)
          throw new Error('A different verified saved contact is required for a direct data stream');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const local = await context.nativeDirectMailboxIdentity(identity, targetFingerprint);
      const scope = context.mailboxScopeDirect(localFingerprint, targetFingerprint);
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      const result = { nostr: null, dht: null, errors: [] };
      try {
          if (transports.has('nostr')) {
              try {
                  result.nostr = await context.publishNostrFrame({ relays: value.relays, signerHandle: local.signerHandle, signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign }, capability: local.rendezvousSecret, scope, channelId: value.channelId, sequence: value.sequence, payloadBase64: value.payloadBase64, metadata: value.metadata, final: value.final, expiresSeconds: value.expiresSeconds, networkPolicy: policy });
              }
              catch (error) {
                  result.errors.push(`Nostr stream: ${error.message}`);
              }
          }
          if (transports.has('dht') && policy.mode !== 'tor') {
              try {
                  result.dht = await context.publishDhtFrame({ magnet: local.magnetDht, dhtSignerHandle: local.dhtSignerHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, scope, channelId: value.channelId, sequence: value.sequence, payloadBase64: value.payloadBase64, metadata: value.metadata, final: value.final, options: value.dhtOptions || {} });
              }
              catch (error) {
                  result.errors.push(`DHT stream: ${error.message}`);
              }
          }
          else if (transports.has('dht'))
              result.errors.push('DHT stream: disabled because Tor cannot carry Mainline DHT UDP');
          if (!result.nostr && !result.dht)
              throw new Error(result.errors.join('; ') || 'No direct full-data stream transport accepted the frame');
          return result;
      }
      finally {
      }
  }

  async function syncDirectDataFrames(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const remoteFingerprint = context.normalizeDeviceFingerprint(value.remoteFingerprint);
      const endpoints = context.sanitizeContactRecord({ endpoints: value.endpoints || {} }).endpoints;
      if (!localFingerprint || !remoteFingerprint || localFingerprint === remoteFingerprint)
          throw new Error('A different verified saved contact is required for a direct data stream');
      const scope = context.mailboxScopeDirect(remoteFingerprint, localFingerprint);
      const frames = new Map();
      const errors = [];
      if (endpoints.nostrRelays.length && endpoints.nostrPubkey && endpoints.rendezvousSecret) {
          try {
              const found = await context.fetchNostrFrames({ relays: endpoints.nostrRelays, authors: [endpoints.nostrPubkey], capability: endpoints.rendezvousSecret, scope, channelId: value.channelId, afterSequence: value.afterSequence, since: value.since, networkPolicy: policy });
              for (const frame of found.frames)
                  frames.set(frame.sequence, frame);
          }
          catch (error) {
              errors.push(`Nostr stream: ${error.message}`);
          }
      }
      if (endpoints.magnetDht && policy.mode !== 'tor') {
          try {
              const found = await context.fetchDhtFrames({ magnet: endpoints.magnetDht, scope, channelId: value.channelId, afterSequence: value.afterSequence, options: value.dhtOptions || {} });
              for (const frame of found.frames)
                  if (!frames.has(frame.sequence))
                      frames.set(frame.sequence, frame);
          }
          catch (error) {
              errors.push(`DHT stream: ${error.message}`);
          }
      }
      else if (endpoints.magnetDht)
          errors.push('DHT stream: disabled because Tor cannot carry Mainline DHT UDP');
      return { frames: [...frames.values()].sort((left, right) => left.sequence - right.sequence), errors };
  }

  async function publishGroupDataFrame(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const groupId = String(value.groupId || '').toLowerCase();
      const groupSecret = context.validGroupSecret(value.groupSecret);
      const groupRoutingSecret = context.validGroupSecret(value.groupRoutingSecret) || groupSecret;
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!groupSecret || !localFingerprint)
          throw new Error('The authenticated group data-stream identity is incomplete');
      const local = await context.nativeGroupMailboxIdentity(identity, groupId, groupRoutingSecret, localFingerprint);
      const shared = await context.sharedGroupTransport(groupId, groupRoutingSecret);
      const scope = context.mailboxScopeGroup(groupId);
      const transports = new Set(Array.isArray(value.transports) ? value.transports : ['nostr', 'dht']);
      const proofCore = context.groupFrameProofCore({ ...value, groupId, senderFingerprint: localFingerprint });
      const metadata = { ...(value.metadata && typeof value.metadata === 'object' && !Array.isArray(value.metadata) ? value.metadata : {}), gpqMulticast: await context.signGroupFrameProofWithHandle(proofCore, local.signerHandle, local.nostrPubkey) };
      const members = Array.isArray(value.members) ? value.members.map(item => context.normalizeDeviceFingerprint(item?.fingerprint || item)).filter(Boolean) : [localFingerprint];
      if (!members.includes(localFingerprint))
          members.push(localFingerprint);
      const topology = context.multicastTopology({ groupId, senderFingerprint: localFingerprint, memberFingerprints: members, seed: `${value.channelId || ''}:${value.sequence || 0}`, fanout: value.fanout || 3 });
      const result = { nostr: null, dht: null, errors: [], multicast: { protocol: 'GPQ-Multicast/1', nostrPubkey: shared.nostrPubkey, magnetDht: shared.magnetDht, topology } };
      try {
          if (transports.has('nostr')) {
              try {
                  result.nostr = await context.publishNostrFrame({ relays: value.relays, signerHandle: shared.signerHandle, signer: { publicKey: context.nativeVaultCrypto.nostrPublicKey, signDigest: context.nativeVaultCrypto.nostrSign }, capability: shared.capability, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, channelId: value.channelId, sequence: value.sequence, payloadBase64: value.payloadBase64, metadata, final: value.final, expiresSeconds: value.expiresSeconds, networkPolicy: policy });
              }
              catch (error) {
                  result.errors.push(`Nostr multicast stream: ${error.message}`);
              }
          }
          if (transports.has('dht') && policy.mode !== 'tor') {
              try {
                  result.dht = await context.publishDhtFrame({ magnet: shared.magnetDht, dhtSignerHandle: shared.dhtSignerHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, channelId: value.channelId, sequence: value.sequence, payloadBase64: value.payloadBase64, metadata, final: value.final, options: value.dhtOptions || {} });
              }
              catch (error) {
                  result.errors.push(`DHT multicast stream: ${error.message}`);
              }
          }
          else if (transports.has('dht'))
              result.errors.push('DHT multicast stream: disabled because Tor cannot carry Mainline DHT UDP');
          if (!result.nostr && !result.dht)
              throw new Error(result.errors.join('; ') || 'No shared group multicast transport accepted the frame');
          return result;
      }
      finally {
      }
  }

  async function syncGroupDataFrames(value = {}) {
      const policy = await context.networkPolicy('nostr');
      const groupId = String(value.groupId || '').toLowerCase();
      const groupSecret = context.validGroupSecret(value.groupSecret);
      const groupRoutingSecret = context.validGroupSecret(value.groupRoutingSecret) || groupSecret;
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const senderFingerprint = context.normalizeDeviceFingerprint(value.senderFingerprint);
      if (!groupSecret || !localFingerprint || !senderFingerprint || senderFingerprint === localFingerprint)
          throw new Error('The authenticated group stream sender is invalid');
      const members = Array.isArray(value.members) ? value.members.slice(0, 32).map(context.sanitizeGroupMember) : [];
      const sender = members.find(member => member.approved && member.fingerprint === senderFingerprint);
      if (!sender || !sender.mailboxNostrPubkey)
          throw new Error('The group stream sender is not an approved signed member');
      const shared = await context.sharedGroupTransport(groupId, groupRoutingSecret);
      const relays = [...new Set(members.flatMap(member => member.endpoints.nostrRelays || []).concat(Array.isArray(value.relays) ? value.relays : []))].slice(0, 8);
      const scope = context.mailboxScopeGroup(groupId);
      const frames = new Map();
      const errors = [];
      try {
          if (relays.length) {
              try {
                  const found = await context.fetchNostrFrames({ relays, authors: [shared.nostrPubkey], capability: shared.capability, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, channelId: value.channelId, afterSequence: value.afterSequence, since: value.since, networkPolicy: policy });
                  for (const frame of found.frames)
                      if (context.verifyGroupFrameProof(frame, groupId, senderFingerprint, sender.mailboxNostrPubkey))
                          frames.set(frame.sequence, frame);
              }
              catch (error) {
                  errors.push(`Nostr multicast stream: ${error.message}`);
              }
          }
          if (policy.mode !== 'tor') {
              try {
                  const found = await context.fetchDhtFrames({ magnet: shared.magnetDht, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, channelId: value.channelId, afterSequence: value.afterSequence, options: value.dhtOptions || {} });
                  for (const frame of found.frames)
                      if (!frames.has(frame.sequence) && context.verifyGroupFrameProof(frame, groupId, senderFingerprint, sender.mailboxNostrPubkey))
                          frames.set(frame.sequence, frame);
              }
              catch (error) {
                  errors.push(`DHT multicast stream: ${error.message}`);
              }
          }
          else
              errors.push('DHT multicast stream: disabled because Tor cannot carry Mainline DHT UDP');
          const ordered = [...frames.values()].sort((left, right) => left.sequence - right.sequence);
          let forwardedFrames = 0;
          if (policy.mode !== 'tor' && value.reseed !== false) {
              for (const frame of ordered.slice(-16)) {
                  try {
                      const frameTopology = context.multicastTopology({
                          groupId,
                          senderFingerprint,
                          memberFingerprints: members.filter(member => member.approved).map(member => member.fingerprint),
                          seed: `${frame.channelId}:${frame.sequence}`,
                          fanout: value.fanout || 3
                      });
                      const localNode = frameTopology.nodes.find(node => node.fingerprint === localFingerprint);
                      if (!localNode?.children.length)
                          continue;
                      await context.publishDhtFrame({ magnet: shared.magnetDht, dhtSignerHandle: shared.dhtSignerHandle, signMutableRecord: context.nativeVaultCrypto.dhtSign, encryptionCapability: groupSecret, crypto: context.nativeVaultCrypto, groupId, keyVersion: Math.max(1, Number(value.keyVersion || 1)), scope, channelId: frame.channelId, sequence: frame.sequence, payloadBase64: frame.payloadBase64, metadata: frame.metadata, final: frame.final, options: value.dhtOptions || {} });
                      forwardedFrames += 1;
                  }
                  catch { }
              }
          }
          const latestSequence = ordered.at(-1)?.sequence ?? Math.max(0, Number(value.afterSequence || 0));
          const topology = context.multicastTopology({ groupId, senderFingerprint, memberFingerprints: members.filter(member => member.approved).map(member => member.fingerprint), seed: `${value.channelId || ''}:${latestSequence}`, fanout: value.fanout || 3 });
          return { frames: ordered, errors, forwardedFrames, multicast: { protocol: 'GPQ-Multicast/1', nostrPubkey: shared.nostrPubkey, magnetDht: shared.magnetDht, topology } };
      }
      finally {
      }
  }

  async function createGroupGovernanceProposal(value = {}) {
      const memberIdentity = await context.localGroupGovernanceIdentity(value.group, value.localFingerprint);
      const signer = context.governanceSigner(memberIdentity.local);
      const proposal = await context.createGovernanceProposalWithSigner({
          group: memberIdentity.group,
          action: value.action,
          payload: value.payload || {},
          localFingerprint: memberIdentity.localFingerprint,
          signerHandle: signer.handle,
          signer,
          lifetimeMs: value.lifetimeMs,
          rotateKeys: async (rotation) => await context.nativeGovernanceRotation(memberIdentity.group, rotation.proposalId, rotation.keyVersion, rotation.members)
      });
      const vote = await context.createGovernanceVoteWithSigner({ group: memberIdentity.group, proposal, approve: true, localFingerprint: memberIdentity.localFingerprint, signerHandle: signer.handle, signer });
      return { group: memberIdentity.group, proposal, vote, threshold: context.governanceThreshold(memberIdentity.group, proposal.action, proposal.payload || {}) };
  }

  async function createGroupGovernanceVote(value = {}) {
      const memberIdentity = await context.localGroupGovernanceIdentity(value.group, value.localFingerprint);
      const signer = context.governanceSigner(memberIdentity.local);
      return { vote: await context.createGovernanceVoteWithSigner({ group: memberIdentity.group, proposal: value.proposal, approve: Boolean(value.approve), localFingerprint: memberIdentity.localFingerprint, signerHandle: signer.handle, signer }) };
  }

  async function finalizeGroupGovernance(value = {}) {
      const memberIdentity = await context.localGroupGovernanceIdentity(value.group, value.localFingerprint);
      const signer = context.governanceSigner(memberIdentity.local);
      return { commit: await context.createGovernanceCommitWithSigner({ group: memberIdentity.group, proposal: value.proposal, votes: value.votes, localFingerprint: memberIdentity.localFingerprint, signerHandle: signer.handle, signer }) };
  }

  async function applyGroupGovernance(value = {}) {
      const memberIdentity = await context.localGroupGovernanceIdentity(value.group, value.localFingerprint);
      const oldContentHandle = memberIdentity.group.mailboxSecret;
      const oldRoutingHandle = memberIdentity.group.mailboxRoutingSecret;
      const applied = await context.applyGovernanceCommitWithKeyOpener({
          group: memberIdentity.group,
          commit: value.commit,
          localFingerprint: memberIdentity.localFingerprint,
          openKeyPackage: async (packageContext) => await context.nativeVaultCrypto.openGroupKeyPackage(memberIdentity.local.signerHandle, packageContext.packageValue, Buffer.from(packageContext.aad, 'utf8'), packageContext.keyVersion, { persistent: true, label: `group:${memberIdentity.group.id}:epoch:${packageContext.keyVersion}` })
      });
      if (applied.deleted) {
          if (context.secureVaultHandlePattern.test(oldContentHandle))
              await context.nativeVaultCrypto.destroy(oldContentHandle).catch(() => { });
          if (context.secureVaultHandlePattern.test(oldRoutingHandle))
              await context.nativeVaultCrypto.destroy(oldRoutingHandle).catch(() => { });
          return applied;
      }
      let group = context.completeAutonomousGroupRecord(applied.group);
      if (group.mailboxSecret !== oldContentHandle && context.secureVaultHandlePattern.test(oldContentHandle))
          await context.nativeVaultCrypto.destroy(oldContentHandle).catch(() => { });
      if (group.mailboxRoutingSecret !== oldRoutingHandle && context.secureVaultHandlePattern.test(oldRoutingHandle))
          await context.nativeVaultCrypto.destroy(oldRoutingHandle).catch(() => { });
      const localMember = (group.members || []).find(member => member.fingerprint === memberIdentity.localFingerprint);
      if (localMember && group.mailboxRoutingSecret) {
          const identity = await loadOrCreateNostrRendezvousIdentity();
          const route = await context.nativeGroupMailboxIdentity(identity, group.id, group.mailboxRoutingSecret, memberIdentity.localFingerprint);
          group = context.completeAutonomousGroupRecord({
              ...group,
              members: [
                  ...(group.members || []).filter(member => member.fingerprint !== memberIdentity.localFingerprint),
                  { ...localMember, mailboxNostrPubkey: route.nostrPubkey, mailboxMagnetDht: route.magnetDht }
              ]
          });
      }
      return { deleted: false, removed: false, group, commit: applied.commit };
  }

  async function verifyGroupGovernance(value = {}) {
      const group = context.completeAutonomousGroupRecord(value.group || {});
      return {
          proposal: value.proposal ? context.verifyGovernanceProposal(group, value.proposal) : null,
          vote: value.proposal && value.vote ? context.verifyGovernanceVote(group, value.proposal, value.vote) : null,
          commit: value.commit ? context.verifyGovernanceCommit(group, value.commit) : null
      };
  }

  function calculateGroupMulticastTopology(value = {}) {
      const group = context.completeAutonomousGroupRecord(value.group || {});
      return context.multicastTopology({
          groupId: group.id,
          senderFingerprint: context.normalizeDeviceFingerprint(value.senderFingerprint),
          memberFingerprints: (group.members || []).filter(member => member.approved).map(member => member.fingerprint),
          seed: String(value.seed || context.randomUUID()),
          fanout: value.fanout || group.multicastFanout || 3
      });
  }

  async function createGroupBootstrapLink(value = {}) {
      const group = context.completeAutonomousGroupRecord(value.group || {});
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!group.id || !localFingerprint || !(group.members || []).some(member => member.approved && sameDeviceFingerprint(member.fingerprint, localFingerprint)))
          throw new Error('Only an approved group member can create a public group bootstrap invitation');
      const bootstrapSecret = group.mailboxSecret || group.bootstrapSecret;
      if (!bootstrapSecret)
          throw new Error('The current encrypted group content key is unavailable');
      const relays = [...new Set((Array.isArray(value.relays) ? value.relays : group.bootstrapRelays || []).map(item => String(item || '').trim()).filter(Boolean))].slice(0, 8);
      const kem = await context.generateBootstrapKemKeyPair();
      const signer = await context.groupBootstrapSigner(group);
      const created = context.createGroupBootstrapInviteWithPublicKey({ groupId: group.id, groupName: group.name, bootstrapPubkey: signer.publicKey, bootstrapKemPublicKey: kem.publicKey, relays, expiresSeconds: value.expiresSeconds, abusePolicy: value.abusePolicy || {} });
      context.bootstrapAbuseGuard.beginInvitation(group.id, group.bootstrapAbuseStats);
      const updatedGroup = context.completeAutonomousGroupRecord({
          ...group,
          bootstrapEnabled: true,
          bootstrapSecret,
          bootstrapKemPublicKey: kem.publicKey,
          bootstrapKemPrivateKey: kem.privateKey,
          bootstrapCapability: created.invite.capability,
          bootstrapCapabilityId: created.invite.capabilityId,
          bootstrapAbusePolicy: created.invite.abusePolicy,
          bootstrapAbuseStats: context.bootstrapAbuseGuard.stats(group.id),
          bootstrapConsumedCapabilityId: '',
          bootstrapConsumedRequestId: '',
          bootstrapPendingRequestIds: [],
          bootstrapRelays: created.invite.relays,
          bootstrapInviteCreatedAt: created.invite.createdAt,
          bootstrapInviteExpiresAt: created.invite.expiresAt
      });
      return { ...created, group: updatedGroup };
  }

  async function publishGroupBootstrapJoin(value = {}) {
      const invite = context.parseGroupBootstrapInvite(value.inviteCode);
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      if (!localFingerprint)
          throw new Error('The local verified device identity is unavailable');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const replySigner = await context.groupBootstrapReplySigner(identity, invite.groupId);
      const replyKem = await context.generateBootstrapKemKeyPair();
      const temporaryMailbox = await createGroupMailboxIdentity({ groupId: invite.groupId, localFingerprint });
      const applicant = {
          fingerprint: localFingerprint,
          username: context.normalizeUsername(value.username),
          endpoints: context.sanitizeContactRecord({ endpoints: value.endpoints || {} }).endpoints,
          mailboxNostrPubkey: temporaryMailbox.nostrPubkey,
          mailboxMagnetDht: temporaryMailbox.magnetDht
      };
      const published = await context.publishGroupJoinRequest({ inviteCode: value.inviteCode, senderHandle: replySigner.handle, nostr: context.nativeBootstrapNostrOperations, replyKemPublicKey: replyKem.publicKey, applicant, kem: context.bootstrapKemProvider, networkPolicy: await context.networkPolicy('nostr') });
      return { ...published, replyPubkey: replySigner.publicKey, replyKemPublicKey: replyKem.publicKey, replyKemPrivateKey: replyKem.privateKey, temporaryMailbox: { nostrPubkey: temporaryMailbox.nostrPubkey, magnetDht: temporaryMailbox.magnetDht } };
  }

  async function syncGroupBootstrapRequestsMain(value = {}) {
      const group = context.completeAutonomousGroupRecord(value.group || {});
      const localFingerprint = context.normalizeDeviceFingerprint(value.localFingerprint);
      const bootstrapSecret = group.mailboxSecret || group.bootstrapSecret;
      if (!group.bootstrapEnabled || !bootstrapSecret || !group.bootstrapKemPrivateKey || !localFingerprint || !(group.members || []).some(member => member.approved && sameDeviceFingerprint(member.fingerprint, localFingerprint)))
          throw new Error('This device is not authorized to read post-quantum group bootstrap requests');
      if (group.bootstrapInviteExpiresAt && group.bootstrapInviteExpiresAt <= Date.now())
          throw new Error('The public group invitation has expired');
      const relays = [...new Set([...(group.bootstrapRelays || []), ...(Array.isArray(value.relays) ? value.relays : [])])].slice(0, 8);
      context.bootstrapAbuseGuard.hydrate(group.id, group.bootstrapAbuseStats, group.bootstrapPendingRequestIds, group.bootstrapProcessedRequestIds, group.bootstrapInviteExpiresAt);
      context.bootstrapAbuseGuard.consumePending(group.id, group.bootstrapProcessedRequestIds || []);
      const bootstrapSigner = await context.groupBootstrapSigner(group);
      const result = await context.syncGroupJoinRequests({
          groupId: group.id,
          recipientHandle: bootstrapSigner.handle,
          nostr: context.nativeBootstrapNostrOperations,
          bootstrapKemPrivateKey: group.bootstrapKemPrivateKey,
          relays,
          since: value.since,
          kem: context.bootstrapKemProvider,
          networkPolicy: await context.networkPolicy('nostr'),
          abuseGuard: context.bootstrapAbuseGuard,
          consumedCapabilityId: group.bootstrapConsumedCapabilityId,
          consumedRequestId: group.bootstrapConsumedRequestId,
          invite: {
              version: 4,
              suite: 'GPQ-Bootstrap-PQ/3',
              kem: 'ML-KEM-768',
              groupId: group.id,
              groupName: group.name,
              bootstrapKemPublicKey: group.bootstrapKemPublicKey,
              capability: group.bootstrapCapability,
              capabilityId: group.bootstrapCapabilityId,
              abusePolicy: group.bootstrapAbusePolicy,
              relays,
              createdAt: group.bootstrapInviteCreatedAt,
              expiresAt: group.bootstrapInviteExpiresAt
          }
      });
      const processedIds = new Set(group.bootstrapProcessedRequestIds || []);
      const pendingIds = [...new Set([...(group.bootstrapPendingRequestIds || []), ...(result.requests || []).map(item => item.requestId)])].filter(item => item && !processedIds.has(item)).slice(-128);
      let updatedGroup = context.completeAutonomousGroupRecord({
          ...group,
          bootstrapConsumedCapabilityId: result.consumedCapabilityId || group.bootstrapConsumedCapabilityId,
          bootstrapConsumedRequestId: result.consumedRequestId || group.bootstrapConsumedRequestId,
          bootstrapPendingRequestIds: pendingIds,
          bootstrapAbuseStats: result.abuseStats
      });
      let rotation = null;
      if (result.abuseStats?.rotationRecommended) {
          const kem = await context.generateBootstrapKemKeyPair();
          const created = context.createGroupBootstrapInviteWithPublicKey({
              groupId: group.id,
              groupName: group.name,
              bootstrapPubkey: bootstrapSigner.publicKey,
              bootstrapKemPublicKey: kem.publicKey,
              relays,
              expiresSeconds: 7 * 24 * 60 * 60,
              abusePolicy: group.bootstrapAbusePolicy,
              suspicious: true
          });
          context.bootstrapAbuseGuard.markRotation(group.id);
          updatedGroup = context.completeAutonomousGroupRecord({
              ...updatedGroup,
              bootstrapKemPublicKey: kem.publicKey,
              bootstrapKemPrivateKey: kem.privateKey,
              bootstrapCapability: created.invite.capability,
              bootstrapCapabilityId: created.invite.capabilityId,
              bootstrapAbusePolicy: created.invite.abusePolicy,
              bootstrapAbuseStats: context.bootstrapAbuseGuard.stats(group.id),
              bootstrapConsumedCapabilityId: '',
              bootstrapConsumedRequestId: '',
              bootstrapPendingRequestIds: [],
              bootstrapInviteCreatedAt: created.invite.createdAt,
              bootstrapInviteExpiresAt: created.invite.expiresAt
          });
          rotation = { ...created, group: updatedGroup };
      }
      return { ...result, group: updatedGroup, rotation };
  }

  async function publishGroupBootstrapAdmissionMain(value = {}) {
      const memberIdentity = await context.localGroupGovernanceIdentity(value.group, value.localFingerprint);
      try {
          const commit = value.commit || {};
          const previous = commit.previousState || {};
          const verificationGroup = context.completeAutonomousGroupRecord({
              id: memberIdentity.group.id,
              name: previous.name || memberIdentity.group.name,
              ownerFingerprint: '',
              governanceVersion: 1,
              governanceMode: 'quorum',
              governancePolicy: 'two-thirds',
              governanceEpoch: Number(previous.epoch || 0),
              governanceStateHash: commit.previousStateHash || '',
              governanceProposals: [],
              governanceVotes: [],
              governanceCommits: [],
              permanent: true,
              createdAt: memberIdentity.group.createdAt,
              mailboxKeyVersion: Number(previous.mailboxKeyVersion || 1),
              members: (Array.isArray(previous.members) ? previous.members : []).map(member => ({ ...member, approved: true, endpoints: {}, mailboxMagnetDht: '', addedAt: memberIdentity.group.createdAt }))
          });
          if (!context.verifyGovernanceCommit(verificationGroup, commit) || commit?.proposal?.action !== 'add_member')
              throw new Error('A valid quorum admission commit is required');
          if (memberIdentity.group.governanceStateHash !== commit.resultingStateHash || memberIdentity.group.governanceEpoch !== Number(commit.epoch) + 1)
              throw new Error('The local group has not applied the admission commit');
          const admittedFingerprint = context.normalizeDeviceFingerprint(commit.proposal.payload?.member?.fingerprint);
          if (!admittedFingerprint || !(memberIdentity.group.members || []).some(member => member.approved && member.fingerprint === admittedFingerprint))
              throw new Error('The admitted member is not present in the committed local group state');
          const bootstrap = commit.proposal.payload?.bootstrap || {};
          if (!bootstrap.requestId || !bootstrap.replyPubkey || !context.normalizeBootstrapKemPublicKey(bootstrap.replyKemPublicKey))
              throw new Error('The admission commit is not linked to a post-quantum public bootstrap request');
          return await context.publishGroupAdmissionNotice({
              groupId: memberIdentity.group.id,
              requestId: bootstrap.requestId,
              recipientPubkey: bootstrap.replyPubkey,
              recipientKemPublicKey: bootstrap.replyKemPublicKey,
              responderFingerprint: memberIdentity.localFingerprint,
              commit,
              inviteCode: value.inviteCode,
              relays: memberIdentity.group.bootstrapRelays,
              senderHandle: memberIdentity.local.signerHandle,
              nostr: context.nativeBootstrapNostrOperations,
              expiresSeconds: value.expiresSeconds,
              kem: context.bootstrapKemProvider,
              networkPolicy: await context.networkPolicy('nostr')
          });
      }
      finally { }
  }

  async function syncGroupBootstrapAdmissionsMain(value = {}) {
      const invite = context.parseGroupBootstrapInvite(value.inviteCode);
      const group = context.completeAutonomousGroupRecord(value.group || {});
      if (group.id !== invite.groupId || !group.bootstrapReplyKemPrivateKey)
          throw new Error('The pending post-quantum admission key is unavailable');
      const identity = await loadOrCreateNostrRendezvousIdentity();
      const replySigner = await context.groupBootstrapReplySigner(identity, invite.groupId);
      return await context.syncGroupAdmissionNotices({ inviteCode: value.inviteCode, requestId: value.requestId, recipientHandle: replySigner.handle, nostr: context.nativeBootstrapNostrOperations, recipientKemPrivateKey: group.bootstrapReplyKemPrivateKey, since: value.since, kem: context.bootstrapKemProvider, abuseGuard: context.bootstrapAbuseGuard, networkPolicy: await context.networkPolicy('nostr') });
  }

  return Object.freeze({
    testNostrRelay,
    testDht,
    generateMagnet,
    rendezvousPublicIdentity,
    loadOrCreateNostrRendezvousIdentity,
    observedNetworkOperation,
    publishNostrRendezvous,
    lookupNostrRendezvous,
    publishDhtRendezvous,
    lookupDhtRendezvous,
    mailboxResultTransport,
    createGroupMailboxIdentity,
    publishDirectMailbox,
    syncDirectMailbox,
    publishGroupMailbox,
    syncGroupMailbox,
    publishDirectDataFrame,
    syncDirectDataFrames,
    publishGroupDataFrame,
    syncGroupDataFrames,
    createGroupGovernanceProposal,
    createGroupGovernanceVote,
    finalizeGroupGovernance,
    applyGroupGovernance,
    verifyGroupGovernance,
    calculateGroupMulticastTopology,
    createGroupBootstrapLink,
    publishGroupBootstrapJoin,
    syncGroupBootstrapRequestsMain,
    publishGroupBootstrapAdmissionMain,
    syncGroupBootstrapAdmissionsMain,
  });
}
import { sameDeviceFingerprint } from '../../deviceFingerprint.mjs';

