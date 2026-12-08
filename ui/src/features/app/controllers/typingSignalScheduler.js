export const TYPING_REFRESH_MS = 2000;

export function queueTypingSignal({
  request,
  typingStateRef,
  typingLastSentAtRef,
  typingSendChainRef,
  typing,
  now = Date.now(),
  refreshMs = TYPING_REFRESH_MS,
}) {
  const next = Boolean(typing);
  const at = Number(now) || 0;
  const lastAt = Number(typingLastSentAtRef.current || 0);

  if (next) {
    if (typingStateRef.current && at - lastAt < refreshMs)
      return typingSendChainRef.current || Promise.resolve();
  } else if (!typingStateRef.current) {
    return typingSendChainRef.current || Promise.resolve();
  }

  typingStateRef.current = next;
  typingLastSentAtRef.current = at;
  const previous = Promise.resolve(typingSendChainRef.current).catch(() => {});
  const queued = previous.then(() =>
    request('typing', { typing: next }, { silent: true }),
  );
  typingSendChainRef.current = queued.catch(() => {});
  return queued;
}

export function resetTypingSignalState({
  typingStateRef,
  typingLastSentAtRef,
  typingSendChainRef,
}) {
  typingStateRef.current = false;
  typingLastSentAtRef.current = 0;
  typingSendChainRef.current = Promise.resolve();
}
