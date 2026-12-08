// ICE candidates arrive in bursts. Preserve signaling order without exceeding
// the native IPC concurrency limit or allowing an unbounded renderer queue.
export function queueMediaSignal(queue, send, signal) {
  if (queue.pending >= 64) return Promise.reject(new Error('The call signaling queue is full'));
  queue.pending += 1;
  const result = queue.tail.catch(() => {}).then(() => send(signal));
  queue.tail = result.finally(() => { queue.pending -= 1; });
  // The returned promise reports failure to its caller; the tail only orders work.
  queue.tail.catch(() => {});
  return result;
}
