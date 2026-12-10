export function createOnionFragmentSender({ send, onFailure, maximumQueuedBytes = 16 * 1024 * 1024, fragmentBytes = 176 * 1024, maximumQueuedAgeMs = Infinity, now = () => performance.now() }) {
  if (typeof send !== 'function' || !Number.isSafeInteger(maximumQueuedBytes) || maximumQueuedBytes < 1 || !Number.isSafeInteger(fragmentBytes) || fragmentBytes < 1 || fragmentBytes > 192 * 1024) throw new Error('Invalid onion media fragment sender configuration');
  let chain = Promise.resolve();
  let pendingBytes = 0;
  let failed = null;
  let finalRequested = false;
  const failure = (error) => {
    if (!failed) {
      failed = error instanceof Error ? error : new Error(String(error));
      if (typeof onFailure === 'function') onFailure(failed);
    }
    return failed;
  };
  const enqueueBlob = (blob) => {
    if (failed) return Promise.reject(failed);
    if (finalRequested) return Promise.reject(new Error('The onion media stream is already ending'));
    const size = Number(blob?.size);
    if (!Number.isSafeInteger(size) || size < 0 || typeof blob?.arrayBuffer !== 'function') return Promise.reject(failure(new Error('Invalid recorded media fragment')));
    if (size + pendingBytes > maximumQueuedBytes) return Promise.reject(failure(new Error('Tor media upload cannot keep up with capture; the bounded media queue is full')));
    const deadline = now() + maximumQueuedAgeMs;
    const requireFresh = () => {
      if (now() > deadline) throw new Error('Tor media upload fell behind the live call');
    };
    pendingBytes += size;
    const work = chain.then(async () => {
      if (failed) throw failed;
      requireFresh();
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (bytes.byteLength !== size) throw new Error('The recorded media fragment changed while being read');
      for (let offset = 0; offset < bytes.byteLength; offset += fragmentBytes) {
        if (failed) throw failed;
        requireFresh();
        await send(bytes.subarray(offset, Math.min(bytes.byteLength, offset + fragmentBytes)), false);
      }
    }).catch(error => { throw failure(error); }).finally(() => { pendingBytes -= size; });
    chain = work.catch(() => {});
    return work;
  };
  const finish = () => {
    if (finalRequested) return Promise.reject(new Error('The onion media stream was already finalized'));
    finalRequested = true;
    const work = chain.then(async () => {
      if (failed) throw failed;
      await send(new Uint8Array(0), true);
    }).catch(error => { throw failure(error); });
    chain = work.catch(() => {});
    return work;
  };
  return { enqueueBlob, finish, pendingBytes: () => pendingBytes };
}
