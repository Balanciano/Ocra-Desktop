import { ServiceBoundary } from './ServiceBoundary.mjs';

export const recoveryOperations = Object.freeze([
  'selectRecoveryKit', 'runRecoveryOperation', 'exportRecoveryKit', 'verifyRecoveryKit', 'importRecoveryKit', 'saveRecoveryCodes', 'compromiseModeStatus', 'configureCompromiseMode', 'activateCompromiseMode', 'unlockCompromiseMode', 'clearEphemeralData'
]);

export class RecoveryService extends ServiceBoundary {
  constructor(operations) {
    super('Recovery', operations, recoveryOperations);
  }
}

export function createRecoveryOperations(context) {
  async function selectRecoveryKit() {
      const result = await context.dialog.showOpenDialog(context.mainWindow, {
          title: 'Select a Ocra recovery kit',
          properties: ['openFile'],
          filters: [{ name: 'Ocra recovery kit', extensions: ['gpqrecovery'] }]
      });
      if (result.canceled || !result.filePaths[0])
          return null;
      const loaded = await context.readRecoveryFile(result.filePaths[0]);
      return { path: loaded.resolved, metadata: context.inspectRecoveryKit(loaded.serialized) };
  }

  async function runRecoveryOperation(operation) {
      if (context.recoveryOperationActive)
          throw new Error('Another recovery operation is already running');
      context.recoveryOperationActive = true;
      try {
          return await operation();
      }
      finally {
          context.recoveryOperationActive = false;
      }
  }

  async function exportRecoveryKit(value = {}) {
      if (String(value.password || '') !== String(value.confirmPassword || ''))
          throw new Error('The recovery passwords do not match');
      const save = await context.dialog.showSaveDialog(context.mainWindow, {
          title: 'Export encrypted Ocra recovery kit',
          defaultPath: context.path.join(context.app.getPath('documents'), `Ocra-recovery-${new Date().toISOString().replace(/[:.]/g, '-')}.gpqrecovery`),
          filters: [{ name: 'Ocra recovery kit', extensions: ['gpqrecovery'] }]
      });
      if (save.canceled || !save.filePath)
          return null;
      let payload = null;
      const created = await context.createRecoveryKit(async (context) => {
          payload = await context.gatherRecoveryPayload(context.recoveryHandle, context.recoveryId, context.createdAt);
          return payload;
      }, value.password, {
          ...context.recoveryKitNativeOptions(),
          sourceVersion: context.app.getVersion(),
          includeRecoveryCodes: Boolean(value.includeRecoveryCodes)
      });
      const bytes = Buffer.from(created.serialized, 'utf8');
      try {
          await context.atomicBinaryWrite(save.filePath, bytes);
      }
      finally {
          bytes.fill(0);
      }
      try {
          const written = await context.readRecoveryFile(save.filePath);
          const verified = await context.openRecoveryKit(written.serialized, { password: value.password }, context.recoveryKitNativeOptions(context.validateRecoveryPayloadIdentity));
          const normalized = context.normalizeRecoveryPayload(verified.payload, false);
          if (String(normalized.nativeIdentity.fingerprint || '') !== String(payload.nativeIdentity.fingerprint || '') || normalized.contacts.length !== payload.contacts.length || normalized.groups.length !== payload.groups.length)
              throw new Error('The written recovery contents did not match the exported identity state');
      }
      catch (error) {
          await context.bestEffortEraseFile(save.filePath, { passes: 10, maximumOverwriteBytes: context.recoveryKitConstants.maximumEnvelopeBytes }).catch(() => { });
          throw new Error(`The written recovery kit failed verification: ${error.message}`);
      }
      await context.appendDiagnostic('recovery_kit_exported', { recoveryId: created.recoveryId, contacts: payload.contacts.length, groups: payload.groups.length, recoveryCodes: created.recoveryCodes.length });
      return { path: save.filePath, recoveryId: created.recoveryId, createdAt: created.createdAt, metadata: created.metadata, recoveryCodes: created.recoveryCodes, verified: true };
  }

  async function verifyRecoveryKit(value = {}) {
      const loaded = await context.readRecoveryFile(value.path);
      const opened = await context.openRecoveryKit(loaded.serialized, { password: value.password, recoveryCodes: value.recoveryCodes }, context.recoveryKitNativeOptions(context.validateRecoveryPayloadIdentity));
      const normalized = context.normalizeRecoveryPayload(opened.payload, false);
      await context.appendDiagnostic('recovery_kit_verified', { recoveryId: opened.metadata.recoveryId, contacts: normalized.contacts.length, groups: normalized.groups.length });
      return {
          ok: true,
          metadata: opened.metadata,
          fingerprint: String(normalized.nativeIdentity.fingerprint || '').slice(0, 128),
          contacts: normalized.contacts.length,
          groups: normalized.groups.length,
          hasOnionIdentity: Boolean(normalized.managedOnionCredential),
          hasRendezvousIdentity: Boolean(normalized.rendezvousIdentity)
      };
  }

  async function importRecoveryKit(value = {}) {
      const loaded = await context.readRecoveryFile(value.path);
      const previousState = await context.gatherRecoveryState();
      const previousHandles = context.collectRecoveryVaultHandles(previousState);
      let previousIdentity = null;
      let importedHandles = [];
      await context.setApplicationNetworkMode('paused');
      try {
          const opened = await context.openRecoveryKit(loaded.serialized, { password: value.password, recoveryCodes: value.recoveryCodes }, context.recoveryKitNativeOptions(async (payload, context) => {
              const materialized = await context.materializeRecoveryVaultHandles(payload, context, true);
              importedHandles = materialized.importedHandles;
              const metadata = context.recoveryIdentityMetadata(context.metadata.recoveryId, Date.parse(context.metadata.createdAt));
              await context.backendRequest('validateRecoveryIdentityWrapped', { recoveryHandle: context.recoveryHandle, wrapped: materialized.payload.nativeIdentityWrapped, metadata });
              previousIdentity = await context.backendRequest('exportRecoveryIdentityWrapped', { recoveryHandle: context.recoveryHandle, metadata });
              const restored = await context.backendRequest('restoreRecoveryIdentityWrapped', { recoveryHandle: context.recoveryHandle, wrapped: materialized.payload.nativeIdentityWrapped, metadata });
              return { ...materialized.payload, nativeIdentity: restored.identity };
          }));
          const restored = await context.applyRecoveryPayload(opened.payload, true);
          await context.wipeNonRecoverableStateAfterRestore();
          const restoredHandles = context.collectRecoveryVaultHandles(restored);
          await Promise.allSettled([...previousHandles].filter(handle => !restoredHandles.has(handle)).map(handle => context.nativeVaultCrypto.destroy(handle)));
          context.sendRendererEvent('recoveryRestored', { recoveryId: opened.metadata.recoveryId, fingerprint: String(restored.nativeIdentity.fingerprint || ''), contacts: restored.contacts.length, groups: restored.groups.length, networkMode: 'paused' });
          return { ok: true, metadata: opened.metadata, fingerprint: String(restored.nativeIdentity.fingerprint || ''), contacts: restored.contacts.length, groups: restored.groups.length, networkMode: 'paused', reloadRequired: true };
      }
      catch (error) {
          await Promise.allSettled(importedHandles.map(handle => context.nativeVaultCrypto.destroy(handle)));
          if (!previousIdentity?.wrapped || !previousIdentity?.identity)
              throw error;
          try {
              await context.openRecoveryKit(loaded.serialized, { password: value.password, recoveryCodes: value.recoveryCodes }, context.recoveryKitNativeOptions(async (payload, context) => {
                  const metadata = context.recoveryIdentityMetadata(context.metadata.recoveryId, Date.parse(context.metadata.createdAt));
                  const restored = await context.backendRequest('restoreRecoveryIdentityWrapped', { recoveryHandle: context.recoveryHandle, wrapped: previousIdentity.wrapped, metadata });
                  return { ...payload, nativeIdentity: restored.identity };
              }));
              await context.applyRecoveryPayload({ ...previousState, nativeIdentity: previousIdentity.identity, nativeIdentityWrapped: previousIdentity.wrapped }, true, true);
          }
          catch (rollbackError) {
              throw new Error(`${error.message}. Automatic rollback also failed: ${rollbackError.message}`);
          }
          throw error;
      }
  }

  async function saveRecoveryCodes(value = {}) {
      const printable = context.formatPrintableRecoveryCodes({ recoveryId: value.recoveryId, createdAt: value.createdAt, codes: value.codes });
      const result = await context.dialog.showSaveDialog(context.mainWindow, {
          title: 'Save printable recovery codes',
          defaultPath: context.path.join(context.app.getPath('documents'), `Ocra-recovery-codes-${String(value.recoveryId || '').slice(0, 8)}.txt`),
          filters: [{ name: 'Plain text', extensions: ['txt'] }]
      });
      if (result.canceled || !result.filePath)
          return null;
      const bytes = Buffer.from(printable, 'utf8');
      try {
          await context.atomicBinaryWrite(result.filePath, bytes);
      }
      finally {
          bytes.fill(0);
      }
      return result.filePath;
  }

  async function compromiseModeStatus() {
      if (!context.compromiseModeController)
          return { configured: false, locked: context.compromiseModeLocked, activatedAt: 0, unlockedAt: 0, failedAttempts: 0, backoffUntil: 0 };
      const status = await context.compromiseModeController.status();
      context.compromiseModeLocked = Boolean(status.locked);
      return status;
  }

  async function configureCompromiseMode(value = {}) {
      context.assertCompromiseModeUnlocked();
      const status = await context.compromiseModeController.configure(String(value.password || ''), String(value.currentPassword || ''));
      await context.appendDiagnostic('compromise_mode_auth_configured', { configured: status.configured });
      return status;
  }

  async function activateCompromiseMode() {
      if (!context.compromiseModeController)
          throw new Error('Compromise mode is unavailable');
      const armed = await context.compromiseModeController.activate();
      context.compromiseModeLocked = true;
      try {
          await context.setApplicationNetworkMode('paused');
      }
      catch { }
      try {
          await context.disconnectAllNativeSessions();
      }
      catch { }
      try {
          if (context.backend && context.backend.stdin.writable)
              await context.backendRequest('panicWipe');
      }
      catch { }
      if (context.backendRestartTimer) {
          clearTimeout(context.backendRestartTimer);
          context.backendRestartTimer = null;
      }
      if (context.backend && !context.backend.killed) {
          try {
              context.backend.kill();
          }
          catch { }
      }
      context.backendReady = false;
      context.destroyRuntimeSessionSecrets();
      try {
          await context.saveTransferQueue([]);
      }
      catch { }
      try {
          await context.managedTorRuntime?.stop({ shutdown: true });
      }
      catch { }
      try {
          await context.onionGateway.close();
      }
      catch { }
      await clearEphemeralData();
      if (context.mainWindow && !context.mainWindow.isDestroyed()) {
          await context.mainWindow.webContents.session.clearStorageData().catch(() => { });
          await context.mainWindow.webContents.session.clearCache().catch(() => { });
      }
      context.sendRendererEvent('compromiseModeActivated', armed);
      await context.appendDiagnostic('compromise_mode_activated', { activatedAt: armed.activatedAt });
      return armed;
  }

  async function unlockCompromiseMode(value = {}) {
      if (!context.compromiseModeController)
          throw new Error('Compromise mode is unavailable');
      if (!context.backend || context.backend.killed) {
          try {
              context.startBackend();
          }
          catch (error) {
              throw new Error(`The native state vault could not be started for local authentication: ${context.sanitizeDiagnosticText(error.message)}`);
          }
      }
      let status;
      try {
          status = await context.compromiseModeController.unlock(String(value.password || ''));
      }
      catch (error) {
          context.compromiseModeLocked = true;
          if (context.backend && !context.backend.killed)
              context.backend.kill();
          context.backendReady = false;
          throw error;
      }
      context.compromiseModeLocked = false;
      context.startFullDataSeedMaintenance();
      await context.networkPrivacyMonitor?.start().catch(error => context.appendDiagnostic('network_privacy_start_failed', { message: context.sanitizeDiagnosticText(error.message) }));
      context.sendRendererEvent('compromiseModeUnlocked', status);
      await context.appendDiagnostic('compromise_mode_unlocked', { unlockedAt: status.unlockedAt });
      if (context.mainWindow && !context.mainWindow.isDestroyed())
          setTimeout(() => context.mainWindow?.reload(), 50);
      return status;
  }

  async function clearEphemeralData() {
      context.volatileHistoryVault.wipeAll();
      context.clearMailboxOutboxes();
      context.clearFullDataSeedJobs();
      try {
          await context.session.fromPartition('gpq-ephemeral').clearStorageData();
          await context.session.fromPartition('gpq-ephemeral').clearCache();
      }
      catch { }
      try {
          await context.bestEffortEraseTree(context.path.join(context.app.getPath('temp'), 'Ocra'), { passes: 10, maximumOverwriteBytes: 32 * 1024 * 1024 });
      }
      catch { }
  }

  return Object.freeze({
    selectRecoveryKit,
    runRecoveryOperation,
    exportRecoveryKit,
    verifyRecoveryKit,
    importRecoveryKit,
    saveRecoveryCodes,
    compromiseModeStatus,
    configureCompromiseMode,
    activateCompromiseMode,
    unlockCompromiseMode,
    clearEphemeralData,
  });
}
