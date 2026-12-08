import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const fileTransferRuntimeOperations = Object.freeze([
  'fileCapabilities', 'dialog', 'inspectFile', 'loadTransferQueue', 'saveTransferQueue', 'defenderStatus', 'defenderScan',
  'sanitizeImageFile', 'loadSafeImage', 'saveVoiceClip', 'loadVoiceClip', 'createBondedTransferKey',
  'createBondedTransferManifest', 'BondedTransferScheduler', 'BondedPieceAssembler', 'readEncryptedPiece',
  'bondedTransferSessions', 'bondedReceiveSessions'
]);

export function createFileTransferRuntime(source) {
  return createSubsystemRuntime('FileTransfer', source, fileTransferRuntimeOperations);
}
