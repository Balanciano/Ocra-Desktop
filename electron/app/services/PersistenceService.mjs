import { ServiceBoundary } from './ServiceBoundary.mjs';

export const persistenceOperations = Object.freeze([
  'loadUiPreferences', 'saveUiPreferences', 'sanitizeUiPreferences', 'loadContacts', 'saveContact', 'deleteContact', 'clearSavedConnections', 'deleteAllContactsAndVault', 'loadGroups', 'saveGroup', 'deleteGroup', 'loadTransferQueue', 'saveTransferQueue', 'recordRouteAcknowledgement', 'deletionLedger', 'deleteManagedFiles'
]);

export class PersistenceService extends ServiceBoundary {
  constructor(operations) {
    super('Persistence', operations, persistenceOperations);
  }
}

export function createPersistenceOperations(context) {
  const storedBoolean = (value, fallback = false) => {
      if (typeof value === 'boolean') return value;
      if (value === 1 || value === '1' || String(value).trim().toLowerCase() === 'true') return true;
      if (value === 0 || value === '0' || String(value).trim().toLowerCase() === 'false') return false;
      return fallback;
  };
  async function loadUiPreferences() {
      await context.ensureTransactionalStateMigrated();
      const value = await context.getTransactionalStateStore().readCollection('uiPreferences', {});
      return sanitizeUiPreferences(value || {});
  }

  async function saveUiPreferences(value) {
      const safe = sanitizeUiPreferences(value);
      await context.ensureTransactionalStateMigrated();
      await context.getTransactionalStateStore().replaceCollection('uiPreferences', safe, 'ui-preferences-update');
      return safe;
  }

  function sanitizeUiPreferences(value = {}) {
      const themes = new Set(['midnight', 'crimson', 'graphite', 'ocean', 'forest', 'light', 'high-contrast']);
      const densities = new Set(['cozy', 'compact']);
      const qualities = new Set(['auto', 'data-saver', 'balanced', 'high']);
      const cursorModes = new Set(['always', 'motion', 'never']);
      const videoCodecs = new Set(['auto', 'h264', 'vp9', 'av1', 'vp8']);
      const contentModes = new Set(['detail', 'motion']);
      const selectedNetworkMode = ['tor', 'paused', 'direct'].includes(value.networkMode) ? value.networkMode : value.torOnly ? 'tor' : value.directNetworkConsent ? 'direct' : 'paused';
      return {
          audioinput: typeof value.audioinput === 'string' ? value.audioinput.slice(0, 512) : '',
          videoinput: typeof value.videoinput === 'string' ? value.videoinput.slice(0, 512) : '',
          audiooutput: typeof value.audiooutput === 'string' ? value.audiooutput.slice(0, 512) : '',
          outputVolume: context.clampNumber(value.outputVolume, 0, 100, 100),
          microphoneVolume: context.clampNumber(value.microphoneVolume, 0, 200, 100),
          pushToTalk: Boolean(value.pushToTalk),
          pushToTalkKey: typeof value.pushToTalkKey === 'string' && value.pushToTalkKey.length <= 32 ? value.pushToTalkKey : 'Space',
          voiceActivation: Boolean(value.voiceActivation),
          voiceActivationThreshold: context.clampNumber(value.voiceActivationThreshold, 1, 100, 24),
          voiceActivationHangoverMs: context.clampNumber(value.voiceActivationHangoverMs, 100, 3000, 650),
          callQuality: qualities.has(value.callQuality) ? value.callQuality : 'auto',
          groupMediaTransport: ['auto', 'scalable-relay', 'relay', 'onion', 'direct'].includes(value.groupMediaTransport) ? value.groupMediaTransport : 'auto',
          mediaRelayUrls: context.sanitizeMediaRelays(value.mediaRelayUrls),
          screenQuality: qualities.has(value.screenQuality) ? value.screenQuality : 'auto',
          screenFrameRate: context.clampNumber(value.screenFrameRate, 5, 60, 30),
          screenCursor: cursorModes.has(value.screenCursor) ? value.screenCursor : 'motion',
          shareSystemAudio: Boolean(value.shareSystemAudio),
          preferHardwareMedia: value.preferHardwareMedia !== false,
          videoCodec: videoCodecs.has(value.videoCodec) ? value.videoCodec : 'auto',
          screenContentMode: contentModes.has(value.screenContentMode) ? value.screenContentMode : 'detail',
          onboardingComplete: Boolean(value.onboardingComplete),
          username: context.normalizeUsername(value.username),
          screenCaptureProtection: value.screenCaptureProtection !== false,
          onionAddress: /^[a-z2-7]{56}\.onion$/.test(String(value.onionAddress || '').trim().toLowerCase()) ? String(value.onionAddress).trim().toLowerCase() : '',
          nostrRelays: context.sanitizeContactEndpointList(value.nostrRelays).filter(item => /^wss?:\/\//i.test(item)),
          magnetDht: context.validDhtMagnet(value.magnetDht),
          trafficCamouflage: ['off', 'balanced', 'maximum', 'constant', 'high-privacy'].includes(value.trafficCamouflage) ? value.trafficCamouflage : 'maximum',
          highPrivacyRecordBytes: [65536, 262144, 1048576].includes(Number(value.highPrivacyRecordBytes)) ? Number(value.highPrivacyRecordBytes) : 262144,
          highPrivacyIntervalMs: [50, 100, 250, 500].includes(Number(value.highPrivacyIntervalMs)) ? Number(value.highPrivacyIntervalMs) : 100,
          highPrivacyMaxDeliveryDelayMs: Math.round(context.clampNumber(value.highPrivacyMaxDeliveryDelayMs, 0, 2000, 350)),
          highPrivacyFilePaddingRecords: Math.round(context.clampNumber(value.highPrivacyFilePaddingRecords, 2, 64, 8)),
          highPrivacyStartPaddingRecords: Math.round(context.clampNumber(value.highPrivacyStartPaddingRecords, 2, 32, 12)),
          highPrivacyStopPaddingRecords: Math.round(context.clampNumber(value.highPrivacyStopPaddingRecords, 2, 32, 12)),
          highPrivacyGroupCalls: value.highPrivacyGroupCalls === true,
          highPrivacyGroupEpochMs: [1000, 2000, 4000].includes(Number(value.highPrivacyGroupEpochMs)) ? Number(value.highPrivacyGroupEpochMs) : 2000,
          highPrivacyGroupStopPaddingEpochs: Math.round(context.clampNumber(value.highPrivacyGroupStopPaddingEpochs, 1, 4, 2)),
          highPrivacyGroupRelayMode: ['one-relay', 'split-trust', 'onion-mesh'].includes(value.highPrivacyGroupRelayMode) ? value.highPrivacyGroupRelayMode : 'one-relay',
          highPrivacyGroupBatchSlots: Math.round(context.clampNumber(value.highPrivacyGroupBatchSlots, 2, 16, 8)),
          highPrivacyGroupIdentifierEpochs: Math.round(context.clampNumber(value.highPrivacyGroupIdentifierEpochs, 1, 16, 4)),
          networkPrivacyContinuousTest: value.networkPrivacyContinuousTest !== false,
          networkPrivacyTestIntervalSeconds: Math.round(context.clampNumber(value.networkPrivacyTestIntervalSeconds, 60, 3600, 300)),
          networkMode: selectedNetworkMode,
          torOnly: selectedNetworkMode === 'tor',
          directNetworkConsent: selectedNetworkMode === 'direct',
          torSocksHost: ['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(String(value.torSocksHost || '').toLowerCase()) ? String(value.torSocksHost).toLowerCase() : '127.0.0.1',
          torSocksPort: Math.round(context.clampNumber(value.torSocksPort, 1, 65535, 9050)),
          torControlHost: ['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(String(value.torControlHost || '').toLowerCase()) ? String(value.torControlHost).toLowerCase() : '127.0.0.1',
          torControlPort: Math.round(context.clampNumber(value.torControlPort, 1, 65535, 9051)),
          torControlCookiePath: typeof value.torControlCookiePath === 'string' ? value.torControlCookiePath.trim().slice(0, 4096) : '',
          torBinaryPath: typeof value.torBinaryPath === 'string' ? value.torBinaryPath.trim().slice(0, 4096) : '',
          torRuntimeManaged: Boolean(value.torRuntimeManaged),
          torRuntimeAutoStart: value.torRuntimeAutoStart !== false,
          onionVirtualPort: Math.round(context.clampNumber(value.onionVirtualPort, 1, 65535, 443)),
          onionLocalPort: Math.round(context.clampNumber(value.onionLocalPort, 1, 65535, 17654)),
          onionAutoStart: value.onionAutoStart !== false,
          uploadLimitKbps: context.clampNumber(value.uploadLimitKbps, 0, 10000000, 0),
          downloadLimitKbps: context.clampNumber(value.downloadLimitKbps, 0, 10000000, 0),
          concurrentTransfers: Math.round(context.clampNumber(value.concurrentTransfers, 1, 4, 1)),
          defenderMode: ['off', 'ask', 'auto'].includes(value.defenderMode) ? value.defenderMode : 'ask',
          theme: themes.has(value.theme) ? value.theme : 'light',
          density: densities.has(value.density) ? value.density : 'cozy',
          fontScale: context.clampNumber(value.fontScale, 80, 160, 100),
          reducedMotion: Boolean(value.reducedMotion),
          highContrast: Boolean(value.highContrast),
          colorBlindMode: storedBoolean(value.colorBlindMode, false),
          underlineLinks: value.underlineLinks !== false,
          readReceipts: value.readReceipts !== false,
          typingIndicators: value.typingIndicators !== false,
          emojiSkinTone: ['default', 'light', 'medium-light', 'medium', 'medium-dark', 'dark'].includes(value.emojiSkinTone) ? value.emojiSkinTone : 'default',
          recentEmoji: Array.isArray(value.recentEmoji) ? value.recentEmoji.filter(item => typeof item === 'string').slice(0, 32) : [],
          serviceProfiles: Array.isArray(value.serviceProfiles) ? value.serviceProfiles.slice(0, 64).map(profile => ({
              id: typeof profile?.id === 'string' && /^[0-9a-f-]{36}$/i.test(profile.id) ? profile.id : context.randomUUID(),
              name: typeof profile?.name === 'string' ? profile.name.slice(0, 64) : 'Local service',
              protocol: profile?.protocol === 'udp' ? 'udp' : 'tcp',
              targetAddress: typeof profile?.targetAddress === 'string' ? profile.targetAddress.slice(0, 253) : '127.1.0.1',
              targetPort: Math.round(context.clampNumber(profile?.targetPort, 1, 65535, 3000)),
              localPort: Math.round(context.clampNumber(profile?.localPort, 1, 65535, 3000)),
              maxConnections: Math.round(context.clampNumber(profile?.maxConnections, 1, 128, 8)),
              bandwidthKbps: Math.round(context.clampNumber(profile?.bandwidthKbps, 0, 10000000, 0)),
              idleTimeoutSeconds: Math.round(context.clampNumber(profile?.idleTimeoutSeconds, 10, 86400, 300)),
              expiresMinutes: Math.round(context.clampNumber(profile?.expiresMinutes, 1, 10080, 60)),
              oneUse: Boolean(profile?.oneUse),
              sourceKind: profile?.sourceKind === 'group' ? 'group' : 'contact',
              sourceGroupId: /^[0-9a-f-]{36}$/i.test(String(profile?.sourceGroupId || '')) ? String(profile.sourceGroupId).toLowerCase() : '',
              requireUserPresence: profile?.requireUserPresence !== false
          })) : []
      };
  }

  async function loadContacts() {
      await context.ensureTransactionalStateMigrated();
      const values = await context.getTransactionalStateStore().readCollection('contacts', []);
      return (Array.isArray(values) ? values : []).slice(0, 2048).map(context.sanitizeContactRecord);
  }

  async function saveContact(value) {
      let contact = context.sanitizeContactRecord(value);
      if (!contact.username && !contact.fingerprint && !contact.endpoints.onion && !contact.endpoints.nostrRelays.length && !contact.endpoints.magnetDht)
          throw new Error('A contact needs a username, verified fingerprint, or saved rendezvous endpoint');
      await context.ensureTransactionalStateMigrated();
      await context.getTransactionalStateStore().transaction(state => {
          const index = state.contacts.findIndex(item => item.id === contact.id || (contact.fingerprint && item.fingerprint === contact.fingerprint));
          const previous = index >= 0 ? state.contacts[index] : {};
          contact = context.sanitizeContactRecord({ ...previous, ...value, id: previous.id || contact.id });
          if (index >= 0)
              state.contacts[index] = contact;
          else
              state.contacts.push(contact);
          state.contacts = state.contacts.slice(0, 2048);
      }, 'contact-upsert');
      return contact;
  }

  async function deleteContact(contactId) {
      const id = String(contactId || '');
      if (!/^[0-9a-f-]{36}$/i.test(id))
          throw new Error('Invalid contact identifier');
      await context.ensureTransactionalStateMigrated();
      let deleted = 0;
      await context.getTransactionalStateStore().transaction(state => {
          const contact = state.contacts.find(item => item.id === id);
          const before = state.contacts.length;
          state.contacts = state.contacts.filter(item => item.id !== id);
          deleted = before - state.contacts.length;
          if (contact?.fingerprint && Array.isArray(state.transparencyHistory) && state.transparencyHistory.length)
              state.transparencyHistory = [context.forgetIdentityTransparencyPeer(context.sanitizeTransparencyStore(state.transparencyHistory[0]), contact.fingerprint)];
      }, 'contact-delete');
      return { deleted };
  }

  async function clearSavedConnections() {
      await context.ensureTransactionalStateMigrated();
      const backend = await context.backendRequest('getState', {});
      if (!Array.isArray(backend?.trustedPeers))
          throw new Error('The native backend did not return its trusted-device records. No contacts were cleared.');
      const trusted = [...new Set(backend.trustedPeers.map(item => String(item?.fingerprint || '')).filter(Boolean))];
      for (const fingerprint of trusted)
          await context.backendRequest('removeTrustedPeer', { fingerprint });
      let deleted = 0;
      await context.getTransactionalStateStore().transaction(state => {
          deleted = state.contacts.length;
          state.contacts = [];
          if (state.transparencyHistory.length) {
              const history = context.sanitizeTransparencyStore(state.transparencyHistory[0]);
              state.transparencyHistory = [{ ...history, peers: {} }];
          }
      }, 'saved-connections-clear');
      return { deleted, trustedRemoved: trusted.length };
  }

  async function deleteAllContactsAndVault() {
      try {
          await context.backendRequest('secureVaultDestroyAll');
      }
      catch { }
      try {
          const preferences = await loadUiPreferences();
          await context.stopManagedOnion({ host: preferences.torControlHost, port: preferences.torControlPort, cookiePath: preferences.torControlCookiePath }, true);
      }
      catch {
          await context.bestEffortEraseFile(context.managedOnionCredentialFile(), { passes: 10, maximumOverwriteBytes: 1024 * 1024 }).catch(() => { });
      }
      context.volatileHistoryVault.wipeAll();
      if (context.durableDeletionLedger)
          await context.durableDeletionLedger.wipeAll().catch(() => { });
      const directoryTargets = [context.contactKeyDirectory(), context.groupKeyDirectory(), context.userDataFile('deletion-ledger-keys'), context.userDataFile('diagnostics'), context.userDataFile('transfer-state'), context.transferQueueKeyDirectory(), context.userDataFile('transactional-state-store.v1'), context.userDataFile('vault'), context.userDataFile('logs')];
      for (const target of directoryTargets)
          await context.bestEffortEraseTree(target, { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => { });
      const fileTargets = [context.contactVaultFile(), context.groupVaultFile(), context.contactMasterFile(), context.identityTransparencyVaultFile(), context.identityTransparencyMasterFile(), context.userDataFile('deletion-ledger.v1.json'), context.managedOnionCredentialFile(), context.nostrRendezvousIdentityFile(), context.userDataFile('ui-preferences.json'), context.userDataFile('transfer-queue.json'), context.transferQueueVaultFile(), context.userDataFile('config.json'), context.userDataFile('device-identity.json'), context.userDataFile('trusted-peers.json'), context.userDataFile('secure-key-vault.v1.json'), context.userDataFile('secure-key-vault.v1.json.master')];
      for (const target of fileTargets)
          await context.bestEffortEraseFile(target, { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 }).catch(() => { });
      context.transactionalStateStore = null;
      context.transactionalMigration = null;
      context.transactionalStateRecovery = null;
      await context.clearEphemeralData();
      return true;
  }

  async function loadGroups() {
      await context.ensureTransactionalStateMigrated();
      const stored = await context.getTransactionalStateStore().readCollection('permanentGroups', []);
      const values = (Array.isArray(stored) ? stored : []).slice(0, 256);
      const groups = [];
      let changed = false;
      for (const value of values) {
          const before = context.completeAutonomousGroupRecord(value);
          const group = await context.migrateGroupSecretReferences(before, { reuseStoredRoutes: true });
          groups.push(group);
          if (group.mailboxSecret !== before.mailboxSecret || group.mailboxRoutingSecret !== before.mailboxRoutingSecret)
              changed = true;
      }
      if (changed) {
          await context.getTransactionalStateStore().transaction(state => {
              state.permanentGroups = groups;
              state.governanceEpochs = context.governanceEpochRecords(groups);
          }, 'native-group-secret-migration');
      }
      return groups;
  }

  async function saveGroup(value) {
      const group = await context.migrateGroupSecretReferences(value);
      await context.ensureTransactionalStateMigrated();
      await context.getTransactionalStateStore().transaction(state => {
          const index = state.permanentGroups.findIndex(item => item.id === group.id);
          if (index >= 0)
              state.permanentGroups[index] = group;
          else
              state.permanentGroups.push(group);
          state.permanentGroups = state.permanentGroups.slice(0, 256);
          state.governanceEpochs = context.governanceEpochRecords(state.permanentGroups);
      }, 'permanent-group-upsert');
      return group;
  }

  async function deleteGroup(idValue) {
      const id = String(idValue || '');
      if (!/^[0-9a-f-]{36}$/i.test(id))
          throw new Error('Invalid group identifier');
      await context.ensureTransactionalStateMigrated();
      let deleted = 0;
      await context.getTransactionalStateStore().transaction(state => {
          const before = state.permanentGroups.length;
          state.permanentGroups = state.permanentGroups.filter(item => item.id !== id);
          state.governanceEpochs = context.governanceEpochRecords(state.permanentGroups);
          state.routeAcknowledgements = state.routeAcknowledgements.filter(item => item?.groupId !== id);
          deleted = before - state.permanentGroups.length;
      }, 'permanent-group-delete');
      return { deleted };
  }

  async function loadTransferQueue() {
      await context.ensureTransactionalStateMigrated();
      const values = await context.getTransactionalStateStore().readCollection('transferCheckpoints', []);
      return (Array.isArray(values) ? values : []).slice(0, 256).map(context.sanitizeQueueEntry).filter(item => item.sha256);
  }

  async function saveTransferQueue(value) {
      const queue = Array.isArray(value) ? value.slice(0, 256).map(context.sanitizeQueueEntry).filter(item => item.sha256) : [];
      await context.ensureTransactionalStateMigrated();
      await context.getTransactionalStateStore().replaceCollection('transferCheckpoints', queue, 'transfer-checkpoint-update');
      return queue;
  }

  async function recordRouteAcknowledgement(value = {}) {
      const groupId = String(value.groupId || '').toLowerCase();
      const senderFingerprint = context.normalizeDeviceFingerprint(value.senderFingerprint);
      const bundleId = String(value.bundleId || '').toLowerCase();
      const routeVersion = Number(value.routeVersion);
      const keyVersion = Number(value.keyVersion);
      if (!/^[0-9a-f-]{36}$/.test(groupId) || !senderFingerprint || !/^[0-9a-f-]{36}$/.test(bundleId) || !Number.isSafeInteger(routeVersion) || routeVersion < 1 || !Number.isSafeInteger(keyVersion) || keyVersion < 1)
          throw new Error('The route acknowledgement is invalid');
      const record = { groupId, senderFingerprint, bundleId, routeVersion, keyVersion, acknowledgedAt: new Date().toISOString() };
      await context.ensureTransactionalStateMigrated();
      await context.getTransactionalStateStore().transaction(state => {
          state.routeAcknowledgements = state.routeAcknowledgements.filter(item => !(item.groupId === groupId && item.senderFingerprint === senderFingerprint && item.routeVersion === routeVersion));
          state.routeAcknowledgements.push(record);
          state.routeAcknowledgements = state.routeAcknowledgements.slice(-8192);
      }, 'route-acknowledgement');
      return record;
  }

  function deletionLedger() {
      if (!context.encryptedCredentialStorageAvailable())
          throw new Error('Durable deletion synchronization requires an operating-system credential store');
      if (!context.durableDeletionLedger)
          context.durableDeletionLedger = new context.DeletionLedger({
              loadRecords: async () => {
                  await context.ensureTransactionalStateMigrated();
                  return await context.getTransactionalStateStore().readCollection('deletionRecords', []);
              },
              saveRecords: async (records) => {
                  await context.ensureTransactionalStateMigrated();
                  await context.getTransactionalStateStore().replaceCollection('deletionRecords', records, 'deletion-ledger-update');
              }
          });
      return context.durableDeletionLedger;
  }

  async function deleteManagedFiles(paths) {
      const results = [];
      for (const input of Array.isArray(paths) ? paths.slice(0, 512) : []) {
          const target = context.path.resolve(String(input || ''));
          if (!target)
              continue;
          try {
              const result = await context.bestEffortEraseFile(target, { passes: 10, maximumOverwriteBytes: 64 * 1024 * 1024 });
              if (result.deleted)
                  results.push({ path: target, overwritten: result.overwritten, passes: result.passes, bytes: result.bytes });
          }
          catch { }
      }
      return { deleted: results.length, overwritten: results.filter(item => item.overwritten).length, unlinkOnly: results.filter(item => !item.overwritten).length, results };
  }

  return Object.freeze({
    loadUiPreferences,
    saveUiPreferences,
    sanitizeUiPreferences,
    loadContacts,
    saveContact,
    deleteContact,
    clearSavedConnections,
    deleteAllContactsAndVault,
    loadGroups,
    saveGroup,
    deleteGroup,
    loadTransferQueue,
    saveTransferQueue,
    recordRouteAcknowledgement,
    deletionLedger,
    deleteManagedFiles,
  });
}
