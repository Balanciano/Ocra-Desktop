export function createLatestSingleFlightQueue() {
  let tail = Promise.resolve();
  let requestedKey = '';
  let committedKey = '';

  const isLatest = (key) => Boolean(key) && requestedKey === key;

  const reset = () => {
    requestedKey = '';
    committedKey = '';
  };

  const schedule = (key, task) => {
    const normalizedKey = String(key || '');
    if (!normalizedKey || typeof task !== 'function') return null;
    if (normalizedKey === requestedKey || normalizedKey === committedKey) return null;

    requestedKey = normalizedKey;
    const run = async () => {
      if (!isLatest(normalizedKey) || committedKey === normalizedKey) return false;
      try {
        const published = await task({
          key: normalizedKey,
          isLatest: () => isLatest(normalizedKey),
        });
        if (published !== false && isLatest(normalizedKey)) {
          committedKey = normalizedKey;
          requestedKey = '';
          return true;
        }
        return false;
      } catch (error) {
        if (isLatest(normalizedKey)) requestedKey = '';
        throw error;
      }
    };

    tail = tail.catch(() => {}).then(run);
    return tail;
  };

  return Object.freeze({
    schedule,
    reset,
    isLatest,
    state: () => Object.freeze({ requestedKey, committedKey }),
  });
}
