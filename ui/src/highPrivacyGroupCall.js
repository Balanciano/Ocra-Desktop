const RECORD_BYTES = new Set([65536, 262144, 1048576]);
const RECORD_INTERVALS = new Set([50, 100, 250, 500]);
const LIFECYCLE_EPOCHS = new Set([1000, 2000, 4000]);

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value);
  if (!Number.isSafeInteger(number)) return fallback;
  return Math.min(maximum, Math.max(minimum, number));
}

export function highPrivacyGroupProfile(preferences = {}) {
  const recordBytes = RECORD_BYTES.has(Number(preferences.highPrivacyRecordBytes))
    ? Number(preferences.highPrivacyRecordBytes)
    : 262144;
  const intervalMs = RECORD_INTERVALS.has(Number(preferences.highPrivacyIntervalMs))
    ? Number(preferences.highPrivacyIntervalMs)
    : 100;
  const lifecycleEpochMs = LIFECYCLE_EPOCHS.has(Number(preferences.highPrivacyGroupEpochMs))
    ? Number(preferences.highPrivacyGroupEpochMs)
    : 2000;
  const stopPaddingEpochs = boundedInteger(
    preferences.highPrivacyGroupStopPaddingEpochs,
    1,
    4,
    2,
  );
  const payloadBytes = Math.max(8192, Math.min(176 * 1024, recordBytes - 512));
  const logicalCapacityBitsPerSecond = Math.floor((payloadBytes * 8 * 1000) / intervalMs);
  return Object.freeze({
    version: 1,
    enabled:
      preferences.trafficCamouflage === 'high-privacy' &&
      preferences.highPrivacyGroupCalls === true,
    recordBytes,
    intervalMs,
    lifecycleEpochMs,
    stopPaddingEpochs,
    payloadBytes,
    logicalCapacityBitsPerSecond,
    senderEpochProtocol: 'GPQ-GroupSenderEpoch/1',
  });
}

export function estimateHighPrivacyGroupBandwidth(preferences = {}, participantCount = 2) {
  const profile = highPrivacyGroupProfile(preferences);
  const participants = boundedInteger(participantCount, 1, 9, 2);
  const peerLinks = Math.max(0, participants - 1);
  const perLinkMbps =
    (profile.recordBytes * 8 * 1000) / (profile.intervalMs * 1_000_000);
  const outgoingMbps = perLinkMbps * peerLinks;
  const incomingMbps = perLinkMbps * peerLinks;
  return Object.freeze({
    participantCount: participants,
    peerLinks,
    perLinkMbps,
    outgoingMbps,
    incomingMbps,
    combinedMbps: outgoingMbps + incomingMbps,
    bytesPerSecondEachDirection: Math.round(
      (profile.recordBytes * 1000 * peerLinks) / profile.intervalMs,
    ),
  });
}

export function nextPaddedEpoch(now, epochMs, minimumEpochs = 1) {
  const current = Math.max(0, Number(now) || 0);
  const epoch = boundedInteger(epochMs, 250, 10000, 2000);
  const minimum = boundedInteger(minimumEpochs, 1, 16, 1);
  return (Math.floor(current / epoch) + minimum) * epoch;
}

export class PaddedLifecycleScheduler {
  constructor(options = {}) {
    this.epochMs = boundedInteger(options.epochMs, 250, 10000, 2000);
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.sleep =
      typeof options.sleep === 'function'
        ? options.sleep
        : (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
    this.closed = false;
    this.chain = Promise.resolve();
  }

  schedule(task, minimumEpochs = 1) {
    if (this.closed) return Promise.reject(new Error('The padded lifecycle scheduler is closed'));
    if (typeof task !== 'function') return Promise.reject(new Error('A lifecycle task is required'));
    const run = async () => {
      const target = nextPaddedEpoch(this.now(), this.epochMs, minimumEpochs);
      const delay = Math.max(0, target - this.now());
      if (delay) await this.sleep(delay);
      if (this.closed) throw new Error('The padded lifecycle scheduler is closed');
      return await task({ epoch: Math.floor(target / this.epochMs), target });
    };
    const result = this.chain.then(run, run);
    this.chain = result.catch(() => {});
    return result;
  }

  async close() {
    this.closed = true;
    await this.chain.catch(() => {});
  }
}

export class HighPrivacyMediaEpochQueue {
  constructor(options = {}) {
    if (typeof options.send !== 'function') throw new Error('A high-privacy media sender is required');
    this.send = options.send;
    this.intervalMs = boundedInteger(options.intervalMs, 20, 2000, 100);
    this.maxFragmentBytes = boundedInteger(options.maxFragmentBytes, 1024, 192 * 1024, 64 * 1024);
    this.maxQueueBytes = boundedInteger(options.maxQueueBytes, this.maxFragmentBytes, 32 * 1024 * 1024, 16 * 1024 * 1024);
    this.profileEpochRecords = boundedInteger(options.profileEpochRecords, 2, 256, 20);
    this.onProfile = typeof options.onProfile === 'function' ? options.onProfile : () => {};
    this.setTimer = typeof options.setTimer === 'function' ? options.setTimer : setInterval;
    this.clearTimer = typeof options.clearTimer === 'function' ? options.clearTimer : clearInterval;
    this.queue = [];
    this.queueBytes = 0;
    this.timer = null;
    this.started = false;
    this.finishing = false;
    this.finished = false;
    this.sending = false;
    this.sequence = 0;
    this.records = 0;
    this.pendingProfile = null;
    this.profile = null;
    this.finishPromise = null;
    this.finishResolve = null;
  }

  async start(metadata) {
    if (this.started) return;
    this.started = true;
    this.metadata = Object.freeze({ ...metadata });
    await this.send(new Uint8Array(0), true, false, this.sequence, this.metadata);
    this.timer = this.setTimer(() => void this.flushOne().catch(() => {}), this.intervalMs);
  }

  enqueue(value) {
    if (!this.started || this.finishing || this.finished) return false;
    const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
    if (!bytes.byteLength) return true;
    if (this.queueBytes + bytes.byteLength > this.maxQueueBytes) {
      throw new Error('The high-privacy group media queue reached its bounded capacity');
    }
    for (let offset = 0; offset < bytes.byteLength; offset += this.maxFragmentBytes) {
      const fragment = bytes
        .subarray(offset, Math.min(bytes.byteLength, offset + this.maxFragmentBytes))
        .slice();
      this.queue.push(fragment);
      this.queueBytes += fragment.byteLength;
    }
    return true;
  }

  requestProfile(profile) {
    this.pendingProfile = Object.freeze({ ...profile });
  }

  async flushOne() {
    if (!this.started || this.finished || this.sending) return false;
    if (this.pendingProfile && this.records > 0 && this.records % this.profileEpochRecords === 0) {
      this.profile = this.pendingProfile;
      this.pendingProfile = null;
      await this.onProfile(this.profile, this.records / this.profileEpochRecords);
    }
    const fragment = this.queue.shift();
    if (!fragment) {
      if (this.finishing) await this.sendFinal();
      return false;
    }
    this.queueBytes -= fragment.byteLength;
    this.sending = true;
    try {
      this.sequence += 1;
      await this.send(fragment, false, false, this.sequence, this.metadata);
      this.records += 1;
    } finally {
      fragment.fill(0);
      this.sending = false;
    }
    if (this.finishing && !this.queue.length) await this.sendFinal();
    return true;
  }

  async sendFinal() {
    if (this.finished || this.sending) return;
    this.finished = true;
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    this.sequence += 1;
    await this.send(new Uint8Array(0), false, true, this.sequence, this.metadata);
    this.finishResolve?.();
    this.finishResolve = null;
  }

  async finish() {
    if (this.finished) return;
    if (!this.finishPromise) {
      this.finishPromise = new Promise((resolve) => {
        this.finishResolve = resolve;
      });
    }
    this.finishing = true;
    if (!this.queue.length && !this.sending) await this.sendFinal();
    await this.finishPromise;
  }

  async destroy() {
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    for (const fragment of this.queue) fragment.fill(0);
    this.queue.splice(0);
    this.queueBytes = 0;
    this.finishing = true;
    while (this.sending) await new Promise((resolve) => setTimeout(resolve, 1));
    if (!this.finished && this.started) await this.sendFinal().catch(() => {});
  }
}
