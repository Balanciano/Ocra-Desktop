import { installIpcComposition } from './IpcCompositionRoot.mjs';
import {
  PersistenceService,
  RecoveryService,
  RendezvousService,
  IdentityTransparencyService,
  NativeProcessService,
  MediaRelayService,
  NetworkPolicyService,
} from './services/index.mjs';
import { composeSubsystemRuntimes } from './runtime/index.mjs';
import { OperationAuthorizationEngine } from '../ipc/operationAuthorization.mjs';

export const auxiliaryRuntimeOperations = Object.freeze([
  'secureVaultHandlePattern', 'nativeVaultCrypto', 'normalizeDeviceFingerprint', 'volatileHistoryVault', 'bootstrapAbuseGuard',
  'sealedOfflineOutbox', 'sealedOfflineReplayCache', 'sealOfflineBundle', 'openOfflineBundle', 'createOfflineAcknowledgement',
  'verifyOfflineControl', 'createOfflineTombstone', 'fileCapabilities', 'dialog', 'inspectFile', 'defenderStatus', 'defenderScan',
  'sanitizeImageFile', 'loadSafeImage', 'saveVoiceClip', 'loadVoiceClip', 'createBondedTransferKey', 'createBondedTransferManifest',
  'BondedTransferScheduler', 'BondedPieceAssembler', 'readEncryptedPiece', 'bondedTransferSessions', 'bondedReceiveSessions',
  'desktopCapturer', 'gatewayRoutesByNativeSession', 'onionGateway', 'networkQuiescenceRequests', 'clampNumber', 'app', 'clipboard',
  'shell', 'exportDiagnostics', 'setContentProtectionEnabled', 'contentProtectionEnabled', 'contentProtectionStatus', 'diagnosticBuffer', 'appendDiagnostic', 'transferObserver', 'githubUpdater',
]);

export function installRuntimeIpc({ ipcMain, implementations, source, authorization, presenceCapabilities }) {
  const serviceBoundaries = Object.freeze({
    persistence: new PersistenceService(implementations.persistence),
    recovery: new RecoveryService(implementations.recovery),
    rendezvous: new RendezvousService(implementations.rendezvous),
    identityTransparency: new IdentityTransparencyService(implementations.identityTransparency),
    nativeProcess: new NativeProcessService(implementations.nativeProcess),
    mediaRelay: new MediaRelayService(implementations.mediaRelay),
    networkPolicy: new NetworkPolicyService(implementations.networkPolicy),
  });
  const boundedServices = Object.assign({}, ...Object.values(serviceBoundaries).map(service => service.expose()));
  const suppliedOperations = Object.keys(source);
  const missingOperations = auxiliaryRuntimeOperations.filter(operation => !suppliedOperations.includes(operation));
  const extraOperations = suppliedOperations.filter(operation => !auxiliaryRuntimeOperations.includes(operation));
  if (missingOperations.length || extraOperations.length) throw new Error(`Auxiliary runtime source mismatch; missing=[${missingOperations.join(', ')}] extra=[${extraOperations.join(', ')}]`);
  const runtimeSource = Object.freeze({ ...boundedServices, ...source, serviceBoundaries });
  const composition = composeSubsystemRuntimes(runtimeSource);
  const authorizationEngine = new OperationAuthorizationEngine({
    presenceCapabilities,
    activeRenderer: authorization.activeRenderer,
    localAuthentication: authorization.localAuthentication,
    networkMode: authorization.networkMode,
    recoveryMode: authorization.recoveryMode,
    compromiseMode: authorization.compromiseMode,
    verifyPeer: authorization.verifyPeer,
    auditSink: authorization.auditSink,
  });
  const router = installIpcComposition({
    ipcMain,
    authorize: value => authorizationEngine.authorize(value),
    services: composition.services,
    presenceCapabilities,
    authorizePresenceIssue: authorization.authorizePresenceIssue,
  });
  return Object.freeze({ router, authorizationEngine, composition, serviceBoundaries });
}
