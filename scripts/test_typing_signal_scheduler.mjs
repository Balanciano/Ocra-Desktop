import assert from 'node:assert/strict';
import { queueTypingSignal, resetTypingSignalState } from '../ui/src/features/app/controllers/typingSignalScheduler.js';

const typingStateRef = { current: false };
const typingLastSentAtRef = { current: 0 };
const typingSendChainRef = { current: Promise.resolve() };
const observed = [];
let releaseFirst;
const firstGate = new Promise(resolve => { releaseFirst = resolve; });
let first = true;
const request = async (command, payload, options) => {
  assert.equal(command, 'typing');
  assert.deepEqual(options, { silent: true });
  observed.push(payload.typing);
  if (first) {
    first = false;
    await firstGate;
  }
  return null;
};

const args = { request, typingStateRef, typingLastSentAtRef, typingSendChainRef };
const p1 = queueTypingSignal({ ...args, typing: true, now: 1000 });
const pDuplicate = queueTypingSignal({ ...args, typing: true, now: 1100 });
await new Promise(resolve => setImmediate(resolve));
assert.deepEqual(observed, [true], 'the first typing-on signal should start immediately');
assert.equal(pDuplicate, typingSendChainRef.current, 'duplicate typing-on should reuse the existing serialized chain');

const pRefresh = queueTypingSignal({ ...args, typing: true, now: 3200 });
const pOff = queueTypingSignal({ ...args, typing: false, now: 3300 });
await new Promise(resolve => setImmediate(resolve));
assert.deepEqual(observed, [true], 'refresh/off signals must not overlap the in-flight IPC');
releaseFirst();
await Promise.allSettled([p1, pRefresh, pOff, typingSendChainRef.current]);
assert.deepEqual(observed, [true, true, false], 'continuous typing should refresh once and then serialize typing-off');
assert.equal(typingStateRef.current, false);

const countBeforeDuplicateOff = observed.length;
await queueTypingSignal({ ...args, typing: false, now: 3400 });
assert.equal(observed.length, countBeforeDuplicateOff, 'duplicate typing-off should be coalesced');

resetTypingSignalState(args);
assert.equal(typingStateRef.current, false);
assert.equal(typingLastSentAtRef.current, 0);
await typingSendChainRef.current;
console.log('Typing indicator coalescing and serialized IPC test passed');
