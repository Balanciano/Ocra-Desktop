import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const offlineDeliveryRuntimeOperations = Object.freeze([
  'testNostrRelay', 'testDht', 'generateMagnet', 'rendezvousPublicIdentity', 'loadOrCreateNostrRendezvousIdentity',
  'observedNetworkOperation', 'publishNostrRendezvous', 'lookupNostrRendezvous', 'publishDhtRendezvous', 'lookupDhtRendezvous',
  'sealedOfflineOutbox', 'sealedOfflineReplayCache', 'sealOfflineBundle', 'openOfflineBundle',
  'createOfflineAcknowledgement', 'verifyOfflineControl', 'createOfflineTombstone',
  'publishDirectDataFrame', 'syncDirectDataFrames', 'publishGroupDataFrame', 'syncGroupDataFrames'
]);

export function createOfflineDeliveryRuntime(source) {
  return createSubsystemRuntime('OfflineDelivery', source, offlineDeliveryRuntimeOperations);
}
