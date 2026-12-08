import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createCallActiveTransitionState, queueCallActiveTransition } from '../ui/src/features/app/controllers/callActiveScheduler.js';
import { queueMediaSignal } from '../ui/src/features/app/controllers/mediaSignalQueue.js';

const signalQueue = { tail: Promise.resolve(), pending: 0 };
const sentSignals = [];
let activeSignals = 0;
let maximumSignals = 0;
const sendSignal = async index => {
  activeSignals += 1;
  maximumSignals = Math.max(maximumSignals, activeSignals);
  await new Promise(resolve => setImmediate(resolve));
  sentSignals.push(index);
  activeSignals -= 1;
  if (index === 9) throw new Error('deliberate signaling failure');
};
const burst = Array.from({ length: 64 }, (_, index) => queueMediaSignal(signalQueue, sendSignal, index));
await assert.rejects(queueMediaSignal(signalQueue, sendSignal, 65), /queue is full/);
const outcomes = await Promise.allSettled(burst);
assert.equal(outcomes.filter(item => item.status === 'rejected').length, 1);
assert.deepEqual(sentSignals, Array.from({ length: 64 }, (_, index) => index));
assert.equal(maximumSignals, 1, 'ICE bursts must not overlap native signaling authorization');
await signalQueue.tail;
assert.equal(signalQueue.pending, 0);
await queueMediaSignal(signalQueue, sendSignal, 66);

const ref = { current: createCallActiveTransitionState() };
const observed = [];
let inFlight = 0;
let maxInFlight = 0;
let releaseFirst;
const gate = new Promise(resolve => { releaseFirst = resolve; });
let first = true;
const task = (value) => async () => {
  inFlight++;
  maxInFlight = Math.max(maxInFlight, inFlight);
  observed.push(value);
  if (first) { first = false; await gate; }
  inFlight--;
  return value;
};

const p1 = queueCallActiveTransition(ref, 'active:call-a', task('active-a'));
const pDuplicate = queueCallActiveTransition(ref, 'active:call-a', task('duplicate-a'));
const pOff = queueCallActiveTransition(ref, 'inactive', task('inactive'));
await new Promise(resolve => setImmediate(resolve));
assert.deepEqual(observed, ['active-a']);
assert.equal(pDuplicate, p1, 'duplicate call-active transitions should coalesce');
releaseFirst();
await Promise.all([p1, pDuplicate, pOff]);
assert.deepEqual(observed, ['active-a', 'inactive']);
assert.equal(maxInFlight, 1, 'call-active IPC transitions must never overlap');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const media = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'MediaProtocol.cpp'), 'utf8');
if (!media.includes('const bool newCall = !callActive_ || activeCallId_ != callId;'))
  throw new Error('native call activation must detect a new call id');
if (!media.includes('outgoingOnionMediaSequences_.clear();'))
  throw new Error('new calls must clear stale outgoing onion media slots');
if (!media.includes('!it.key().startsWith(activeCallId_ + ":")'))
  throw new Error('onion media slot accounting must purge stale call ids');

console.log('Call-active serialization and onion media lifecycle regression passed');
