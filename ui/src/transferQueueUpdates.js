// Native completion paths describe the transfer output. Queue paths identify
// the user's selected upload source and must survive success or failure events.
export function applyTransferQueueUpdate(queue, id, patch) {
  return queue.map(item => item.id === id
    ? { ...item, ...patch, id: item.id, path: item.path, peerFingerprint: item.peerFingerprint }
    : item);
}
