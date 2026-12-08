import { sameDeviceFingerprint } from '../../../../electron/deviceFingerprint.mjs';
const interruptedStatuses = new Set(['hashing', 'offering', 'offered', 'waiting', 'active', 'transferring', 'paused']);

export function restoreInterruptedTransferQueue(entries) {
  if (!Array.isArray(entries)) return [];
  return entries.map(entry => interruptedStatuses.has(entry.status)
    ? { ...entry, status: 'failed', error: 'Transfer interrupted. Reconnect to the original peer and choose Retry.' }
    : entry);
}

export function nextQueuedTransfer(entries, fingerprint) {
  if (!Array.isArray(entries) || !fingerprint) return null;
  return entries.find(entry => entry.status === 'queued' && sameDeviceFingerprint(entry.peerFingerprint, fingerprint)) || null;
}
