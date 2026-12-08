const defaultCreatedAt = '1970-01-01T00:00:00.000Z';

export function toPersistentTransferQueueItem(item = {}) {
  return {
    id: item.id,
    path: item.path,
    fileName: item.fileName,
    size: item.size ?? '0',
    modifiedAt: item.modifiedAt ?? '0',
    sha256: item.sha256 ?? '',
    mime: item.mime ?? 'application/octet-stream',
    detectedType: item.detectedType ?? 'Binary data',
    extension: item.extension ?? '',
    extensionMismatch: Boolean(item.extensionMismatch),
    risk: ['low', 'medium', 'high', 'unknown'].includes(item.risk) ? item.risk : 'unknown',
    activeContent: Boolean(item.activeContent),
    kind: item.kind === 'voice' ? 'voice' : 'file',
    status: item.status || 'queued',
    completed: item.completed ?? '0',
    peerFingerprint: item.peerFingerprint ?? '',
    createdAt: item.createdAt || defaultCreatedAt,
    error: item.error ?? '',
    groupId: item.groupId ?? '',
    groupName: item.groupName ?? '',
    fanoutId: item.fanoutId ?? '',
    fanoutRecipientCount: Number.isSafeInteger(Number(item.fanoutRecipientCount)) ? Number(item.fanoutRecipientCount) : 0,
    sending: item.sending !== false,
  };
}

export function persistentTransferQueue(queue = []) {
  return queue
    .filter((item) => item.sending && !['complete', 'declined'].includes(item.status))
    .map(toPersistentTransferQueueItem);
}


export function createRateLimitedSnapshotScheduler(saveSnapshot, minimumIntervalMs = 2000) {
  if (typeof saveSnapshot !== 'function') throw new TypeError('A persistence function is required');
  const minimum = Math.max(0, Math.floor(Number(minimumIntervalMs) || 0));
  let running = false;
  let pending = null;
  let lastAttemptAt = 0;
  let lastSaved = null;
  let current = Promise.resolve(null);

  const drain = async () => {
    running = true;
    let result = null;
    try {
      while (pending !== null) {
        const wait = Math.max(0, minimum - (Date.now() - lastAttemptAt));
        if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
        const snapshot = pending;
        pending = null;
        if (snapshot.serialized === lastSaved) continue;
        lastAttemptAt = Date.now();
        try {
          result = await saveSnapshot(snapshot.value);
          lastSaved = snapshot.serialized;
        } catch {
          result = null;
        }
      }
      return result;
    } finally {
      running = false;
    }
  };

  return Object.freeze({
    schedule(value) {
      const serialized = JSON.stringify(value);
      if (serialized === lastSaved && pending === null) return current;
      pending = { value, serialized };
      if (!running) current = drain();
      return current;
    },
    flush() {
      return current;
    },
  });
}

export function createTransferQueuePersistenceScheduler(saveTransferQueue) {
  if (typeof saveTransferQueue !== 'function')
    throw new TypeError('A transfer queue persistence function is required');
  const scheduler = createRateLimitedSnapshotScheduler(saveTransferQueue, 2000);
  return Object.freeze({
    schedule(queue = []) {
      return scheduler.schedule(persistentTransferQueue(queue));
    },
    flush() {
      return scheduler.flush();
    },
  });
}
