import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const identityDeviceRuntimeOperations = Object.freeze([
  'normalizeDeviceFingerprint', 'loadContacts', 'saveContact', 'deleteContact', 'clearSavedConnections', 'deleteAllContactsAndVault',
  'prepareIdentityTransparency', 'ingestIdentityTransparencyBundle', 'transparencySummaries', 'loadIdentityTransparencyStore',
  'witnessIdentityTransparencyCheckpoint', 'attachIdentityTransparencyWitnesses', 'publishIdentityTransparencyWitness',
  'lookupIdentityTransparencyWitness', 'forgetIdentityTransparency'
]);

export function createIdentityDeviceRuntime(source) {
  return createSubsystemRuntime('IdentityDevice', source, identityDeviceRuntimeOperations);
}
