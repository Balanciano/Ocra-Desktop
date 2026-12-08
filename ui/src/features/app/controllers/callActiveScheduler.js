export function createCallActiveTransitionState() {
  return { tail: Promise.resolve(), lastQueuedKey: '', lastQueuedPromise: null };
}

export function queueCallActiveTransition(ref, key, task) {
  if (!ref?.current || typeof task !== 'function')
    throw new Error('A call-active transition queue and task are required');
  const state = ref.current;
  const normalizedKey = String(key || '');
  if (normalizedKey && state.lastQueuedKey === normalizedKey && state.lastQueuedPromise)
    return state.lastQueuedPromise;

  const run = Promise.resolve(state.tail)
    .catch(() => {})
    .then(() => task());
  state.lastQueuedKey = normalizedKey;
  state.lastQueuedPromise = run;
  state.tail = run.catch(() => {});
  void run.finally(() => {
    if (state.lastQueuedPromise === run) {
      state.lastQueuedKey = '';
      state.lastQueuedPromise = null;
    }
  }).catch(() => {});
  return run;
}
