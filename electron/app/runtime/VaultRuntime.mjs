import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const vaultRuntimeOperations = Object.freeze([
  'selectRecoveryKit', 'runRecoveryOperation', 'exportRecoveryKit', 'verifyRecoveryKit', 'importRecoveryKit', 'saveRecoveryCodes',
  'clearEphemeralData', 'secureVaultHandlePattern', 'nativeVaultCrypto', 'deleteManagedFiles'
]);

export function createVaultRuntime(source) {
  return createSubsystemRuntime('Vault', source, vaultRuntimeOperations);
}
