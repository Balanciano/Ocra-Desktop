const RECORD_MAGIC = Object.freeze([71, 72, 80, 50]);
const BATCH_MAGIC = Object.freeze([71, 72, 66, 50]);
const RECORD_HEADER_BYTES = 52;
const RECORD_TAG_BYTES = 16;
const CLEAR_HEADER_BYTES = 32;
const BATCH_HEADER_BYTES = 32;
const PARTICIPANT_DOMAIN = 'GooglePQShare/HighPrivacyRelay/Participant/v2';
const COVER_DOMAIN = 'GooglePQShare/HighPrivacyRelay/Cover/v2';
const TAG_DOMAIN = 'GooglePQShare/HighPrivacyRelay/SenderTag/v2';
const encoder = new TextEncoder();

function boundedInteger(value, minimum, maximum, fallback) {
  const number = Number(value);
  if (!Number.isSafeInteger(number)) return fallback;
  return Math.min(maximum, Math.max(minimum, number));
}

function bytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  return new Uint8Array(value || 0);
}

function textBytes(value) {
  return encoder.encode(String(value || ''));
}

function joinBytes(values) {
  const chunks = values.map(bytes);
  const length = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function normalizeFingerprint(value) {
  return String(value || '').replace(/[^A-Fa-f0-9:-]/g, '').toUpperCase().slice(0, 256);
}

function base64UrlToBytes(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(normalized + '='.repeat((4 - normalized.length % 4) % 4));
  const output = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) output[index] = binary.charCodeAt(index);
  return output;
}

function bytesToBase64Url(value) {
  const input = bytes(value);
  let binary = '';
  for (let offset = 0; offset < input.length; offset += 0x8000) binary += String.fromCharCode(...input.subarray(offset, Math.min(input.length, offset + 0x8000)));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function equalBytes(leftValue, rightValue) {
  const left = bytes(leftValue);
  const right = bytes(rightValue);
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function isCryptoKey(value) {
  return Boolean(value && typeof value === 'object' && value.type && value.algorithm && Array.isArray(value.usages));
}

function randomBytes(length) {
  return crypto.getRandomValues(new Uint8Array(length));
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes(value)));
}

async function importHmacKey(value) {
  return await crypto.subtle.importKey('raw', bytes(value), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function hmac(keyValue, value) {
  const key = isCryptoKey(keyValue) ? keyValue : await importHmacKey(keyValue);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, bytes(value)));
}

function validRecordSize(value) {
  return [65536, 262144, 1048576].includes(Number(value));
}

function validInterval(value) {
  return [50, 100, 250, 500].includes(Number(value));
}

function validLifecycleEpoch(value) {
  return [1000, 2000, 4000].includes(Number(value));
}

export function highPrivacyRelayProfile(preferences = {}, participantCount = 4) {
  const recordBytes = validRecordSize(preferences.highPrivacyRecordBytes) ? Number(preferences.highPrivacyRecordBytes) : 262144;
  const intervalMs = validInterval(preferences.highPrivacyIntervalMs) ? Number(preferences.highPrivacyIntervalMs) : 100;
  const lifecycleEpochMs = validLifecycleEpoch(preferences.highPrivacyGroupEpochMs) ? Number(preferences.highPrivacyGroupEpochMs) : 2000;
  const participants = boundedInteger(participantCount, 2, 16, 4);
  const batchSlots = boundedInteger(preferences.highPrivacyGroupBatchSlots, participants, 16, Math.max(4, participants));
  const identifierRotationEpochs = boundedInteger(preferences.highPrivacyGroupIdentifierEpochs, 1, 16, 4);
  const stopPaddingEpochs = boundedInteger(preferences.highPrivacyGroupStopPaddingEpochs, 1, 8, 2);
  const relayMode = preferences.highPrivacyGroupRelayMode === 'split-trust' ? 'split-trust' : preferences.highPrivacyGroupRelayMode === 'onion-mesh' ? 'onion-mesh' : 'one-relay';
  const fragmentBytes = recordBytes - RECORD_HEADER_BYTES - RECORD_TAG_BYTES - CLEAR_HEADER_BYTES;
  return Object.freeze({
    version: 2,
    protocol: 'GPQ-HighPrivacyRelay/2',
    enabled: preferences.trafficCamouflage === 'high-privacy' && preferences.highPrivacyGroupCalls === true && relayMode !== 'onion-mesh',
    relayMode,
    recordBytes,
    intervalMs,
    lifecycleEpochMs,
    batchSlots,
    identifierRotationEpochs,
    stopPaddingEpochs,
    fragmentBytes,
    batchBytes: BATCH_HEADER_BYTES + recordBytes * batchSlots,
    participantCount: participants,
    senderEpochProtocol: 'GPQ-RelaySenderEpoch/2',
  });
}

export function estimateHighPrivacyRelayBandwidth(preferences = {}, participantCount = 4) {
  const profile = highPrivacyRelayProfile(preferences, participantCount);
  const perRecordMbps = profile.recordBytes * 8 * 1000 / (profile.intervalMs * 1_000_000);
  const batchMbps = profile.batchBytes * 8 * 1000 / (profile.intervalMs * 1_000_000);
  const pairwiseLinks = Math.max(0, profile.participantCount - 1);
  const pairwise = Object.freeze({
    outgoingMbps: perRecordMbps * pairwiseLinks,
    incomingMbps: perRecordMbps * pairwiseLinks,
    combinedMbps: perRecordMbps * pairwiseLinks * 2,
  });
  const oneRelay = Object.freeze({
    outgoingMbps: perRecordMbps,
    incomingMbps: batchMbps,
    combinedMbps: perRecordMbps + batchMbps,
    relayIngressMbps: perRecordMbps * profile.participantCount,
    relayEgressMbps: batchMbps * profile.participantCount,
  });
  const splitTrust = Object.freeze({
    outgoingMbps: perRecordMbps,
    incomingMbps: batchMbps,
    combinedMbps: perRecordMbps + batchMbps,
    ingressRelayReceiveMbps: perRecordMbps * profile.participantCount,
    interRelayMbps: batchMbps,
    egressRelaySendMbps: batchMbps * profile.participantCount,
  });
  return Object.freeze({
    participantCount: profile.participantCount,
    batchSlots: profile.batchSlots,
    recordBytes: profile.recordBytes,
    batchBytes: profile.batchBytes,
    intervalMs: profile.intervalMs,
    perRecordMbps,
    pairwise,
    oneRelay,
    splitTrust,
  });
}

export function relayBatchEpoch(now, intervalMs) {
  return Math.floor(Math.max(0, Number(now) || 0) / boundedInteger(intervalMs, 20, 2000, 100)) >>> 0;
}

export function relayLifecycleEpoch(now, lifecycleEpochMs) {
  return Math.floor(Math.max(0, Number(now) || 0) / boundedInteger(lifecycleEpochMs, 250, 10000, 2000));
}

export function relayIdentifierEpoch(now, lifecycleEpochMs, rotationEpochs) {
  const lifecycle = relayLifecycleEpoch(now, lifecycleEpochMs);
  return Math.floor(lifecycle / boundedInteger(rotationEpochs, 1, 16, 4));
}

export function nextRelayLifecycleBoundary(now, lifecycleEpochMs, minimumEpochs = 1) {
  const epochMs = boundedInteger(lifecycleEpochMs, 250, 10000, 2000);
  const minimum = boundedInteger(minimumEpochs, 1, 32, 1);
  return (Math.floor(Math.max(0, Number(now) || 0) / epochMs) + minimum) * epochMs;
}

export async function deriveHighPrivacyParticipantCapability(accessToken, roomId, clientId, activationEpoch, relayMode, role) {
  const token = base64UrlToBytes(accessToken);
  if (token.length !== 32) {
    token.fill(0);
    throw new Error('The relay room capability is invalid');
  }
  try {
    const material = textBytes(`${PARTICIPANT_DOMAIN}\0${String(roomId || '')}\0${String(clientId || '')}\0${Number(activationEpoch || 0)}\0${String(relayMode || '')}\0${String(role || '')}`);
    return bytesToBase64Url(await hmac(token, material));
  } finally {
    token.fill(0);
  }
}

export async function deriveHighPrivacyRelayCoverKey(accessToken, roomId) {
  const token = base64UrlToBytes(accessToken);
  if (token.length !== 32) {
    token.fill(0);
    throw new Error('The relay room capability is invalid');
  }
  try {
    return await hmac(token, textBytes(`${COVER_DOMAIN}\0${String(roomId || '')}`));
  } finally {
    token.fill(0);
  }
}

export async function deriveHighPrivacySenderTag(fingerprint, callId, identifierEpoch) {
  return (await sha256(textBytes(`${TAG_DOMAIN}\0${normalizeFingerprint(fingerprint)}\0${String(callId || '')}\0${Number(identifierEpoch || 0)}`))).slice(0, 16);
}

function validateRecord(recordValue, expectedRecordBytes = 0) {
  const record = bytes(recordValue);
  if (record.length < 65536 || record.length > 1048576 || (expectedRecordBytes && record.length !== expectedRecordBytes)) throw new Error('The high-privacy relay record has an invalid fixed size');
  if (record[0] !== RECORD_MAGIC[0] || record[1] !== RECORD_MAGIC[1] || record[2] !== RECORD_MAGIC[2] || record[3] !== RECORD_MAGIC[3] || record[4] !== 2) throw new Error('The high-privacy relay record header is invalid');
  return record;
}

export function parseHighPrivacyRelayRecordHeader(recordValue, expectedRecordBytes = 0) {
  const record = validateRecord(recordValue, expectedRecordBytes);
  const view = new DataView(record.buffer, record.byteOffset, record.byteLength);
  return Object.freeze({
    record,
    epoch: view.getUint32(8),
    sequence: view.getUint32(12),
    identifierEpoch: view.getUint32(16),
    senderTag: record.slice(24, 40),
    nonce: record.slice(40, 52),
    header: record.slice(0, RECORD_HEADER_BYTES),
    ciphertext: record.slice(RECORD_HEADER_BYTES),
  });
}

export async function sealHighPrivacyRelayRecord(options = {}) {
  const recordBytes = Number(options.recordBytes || 0);
  if (!validRecordSize(recordBytes)) throw new Error('The high-privacy relay record size is unsupported');
  if (!isCryptoKey(options.key)) throw new Error('A sender media key is required');
  const senderTag = bytes(options.senderTag);
  if (senderTag.length !== 16) throw new Error('The rotating sender tag is invalid');
  const payload = bytes(options.payload);
  const clearBytes = recordBytes - RECORD_HEADER_BYTES - RECORD_TAG_BYTES;
  const maximumPayload = clearBytes - CLEAR_HEADER_BYTES;
  if (payload.length > maximumPayload) throw new Error('The high-privacy relay fragment exceeds one record');
  const fragmentCount = boundedInteger(options.fragmentCount, 0, 65535, 0);
  const fragmentIndex = boundedInteger(options.fragmentIndex, 0, Math.max(0, fragmentCount - 1), 0);
  const totalBytes = boundedInteger(options.totalBytes, 0, 16 * 1024 * 1024, 0);
  const cover = options.cover === true;
  if (!cover && (!fragmentCount || fragmentIndex >= fragmentCount || totalBytes < payload.length)) throw new Error('The high-privacy relay fragment metadata is invalid');
  const messageId = bytes(options.messageId || randomBytes(16));
  if (messageId.length !== 16) throw new Error('The high-privacy relay message identifier is invalid');
  const header = randomBytes(RECORD_HEADER_BYTES);
  header.set(RECORD_MAGIC, 0);
  header[4] = 2;
  const view = new DataView(header.buffer);
  view.setUint32(8, Number(options.epoch || 0) >>> 0);
  view.setUint32(12, Number(options.sequence || 0) >>> 0);
  view.setUint32(16, Number(options.identifierEpoch || 0) >>> 0);
  header.set(senderTag, 24);
  const nonce = randomBytes(12);
  header.set(nonce, 40);
  const clear = randomBytes(clearBytes);
  const clearView = new DataView(clear.buffer);
  clear[0] = 1;
  clear[1] = cover ? 1 : 0;
  clear.set(messageId, 4);
  clearView.setUint16(20, cover ? 0 : fragmentIndex);
  clearView.setUint16(22, cover ? 0 : fragmentCount);
  clearView.setUint32(24, cover ? 0 : totalBytes);
  clearView.setUint32(28, cover ? 0 : payload.length);
  if (!cover) clear.set(payload, CLEAR_HEADER_BYTES);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: header, tagLength: 128 }, options.key, clear));
  const record = new Uint8Array(recordBytes);
  record.set(header);
  record.set(ciphertext, RECORD_HEADER_BYTES);
  clear.fill(0);
  nonce.fill(0);
  return record;
}

export async function isAuthenticatedRelayCover(recordValue, coverKeyValue) {
  const record = validateRecord(recordValue);
  const coverKey = bytes(coverKeyValue);
  if (coverKey.length !== 32) return false;
  const macOffset = record.length - 32;
  const expected = record.subarray(macOffset);
  const calculated = await hmac(coverKey, record.subarray(0, macOffset));
  const valid = equalBytes(expected, calculated);
  calculated.fill(0);
  return valid;
}

export async function openHighPrivacyRelayRecord(recordValue, key) {
  const parsed = parseHighPrivacyRelayRecordHeader(recordValue);
  if (!isCryptoKey(key)) throw new Error('A remote sender key is required');
  const clear = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: parsed.nonce, additionalData: parsed.header, tagLength: 128 }, key, parsed.ciphertext));
  try {
    if (clear.length < CLEAR_HEADER_BYTES || clear[0] !== 1) throw new Error('The high-privacy relay clear record is invalid');
    const view = new DataView(clear.buffer, clear.byteOffset, clear.byteLength);
    const cover = clear[1] === 1;
    const fragmentIndex = view.getUint16(20);
    const fragmentCount = view.getUint16(22);
    const totalBytes = view.getUint32(24);
    const payloadBytes = view.getUint32(28);
    if (cover) return Object.freeze({ ...parsed, cover: true, messageId: clear.slice(4, 20), fragmentIndex: 0, fragmentCount: 0, totalBytes: 0, payload: new Uint8Array(0) });
    if (!fragmentCount || fragmentIndex >= fragmentCount || totalBytes < payloadBytes || totalBytes > 16 * 1024 * 1024 || payloadBytes > clear.length - CLEAR_HEADER_BYTES) throw new Error('The high-privacy relay fragment lengths are invalid');
    return Object.freeze({ ...parsed, cover: false, messageId: clear.slice(4, 20), fragmentIndex, fragmentCount, totalBytes, payload: clear.slice(CLEAR_HEADER_BYTES, CLEAR_HEADER_BYTES + payloadBytes) });
  } finally {
    clear.fill(0);
  }
}

export function encodeHighPrivacyRelayBatch(options = {}) {
  const records = Array.isArray(options.records) ? options.records.map(bytes) : [];
  const slots = boundedInteger(options.slots, 2, 16, records.length);
  const recordBytes = Number(options.recordBytes || records[0]?.length || 0);
  const intervalMs = boundedInteger(options.intervalMs, 20, 2000, 100);
  if (!validRecordSize(recordBytes) || records.length !== slots || records.some((record) => record.length !== recordBytes)) throw new Error('The high-privacy relay batch slots are invalid');
  const output = randomBytes(BATCH_HEADER_BYTES + slots * recordBytes);
  output.set(BATCH_MAGIC, 0);
  output[4] = 2;
  output[5] = boundedInteger(options.pass, 1, 2, 1);
  const view = new DataView(output.buffer);
  view.setUint16(6, slots);
  view.setUint32(8, recordBytes);
  view.setUint32(12, Number(options.epoch || 0) >>> 0);
  view.setUint32(16, intervalMs);
  view.setUint32(20, Number(options.identifierEpoch || 0) >>> 0);
  for (let index = 0; index < records.length; index += 1) output.set(records[index], BATCH_HEADER_BYTES + index * recordBytes);
  return output;
}

export function decodeHighPrivacyRelayBatch(value, expected = {}) {
  const batch = bytes(value);
  if (batch.length < BATCH_HEADER_BYTES || batch[0] !== BATCH_MAGIC[0] || batch[1] !== BATCH_MAGIC[1] || batch[2] !== BATCH_MAGIC[2] || batch[3] !== BATCH_MAGIC[3] || batch[4] !== 2) throw new Error('The high-privacy relay batch header is invalid');
  const view = new DataView(batch.buffer, batch.byteOffset, batch.byteLength);
  const pass = batch[5];
  const slots = view.getUint16(6);
  const recordBytes = view.getUint32(8);
  const epoch = view.getUint32(12);
  const intervalMs = view.getUint32(16);
  const identifierEpoch = view.getUint32(20);
  if (![1, 2].includes(pass) || slots < 2 || slots > 16 || !validRecordSize(recordBytes) || !validInterval(intervalMs) || batch.length !== BATCH_HEADER_BYTES + slots * recordBytes) throw new Error('The high-privacy relay batch dimensions are invalid');
  if (expected.slots && slots !== expected.slots) throw new Error('The high-privacy relay batch slot count changed');
  if (expected.recordBytes && recordBytes !== expected.recordBytes) throw new Error('The high-privacy relay record size changed');
  if (expected.intervalMs && intervalMs !== expected.intervalMs) throw new Error('The high-privacy relay interval changed');
  const records = [];
  for (let index = 0; index < slots; index += 1) records.push(batch.slice(BATCH_HEADER_BYTES + index * recordBytes, BATCH_HEADER_BYTES + (index + 1) * recordBytes));
  return Object.freeze({ batch, pass, slots, recordBytes, epoch, intervalMs, identifierEpoch, records: Object.freeze(records) });
}

export class HighPrivacyRelayReassembler {
  constructor(options = {}) {
    this.maximumMessages = boundedInteger(options.maximumMessages, 1, 512, 128);
    this.maximumBytes = boundedInteger(options.maximumBytes, 1024, 64 * 1024 * 1024, 24 * 1024 * 1024);
    this.ttlMs = boundedInteger(options.ttlMs, 1000, 120000, 20000);
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.messages = new Map();
    this.bytes = 0;
  }

  prune() {
    const now = this.now();
    for (const [id, item] of this.messages) {
      if (now - item.updatedAt <= this.ttlMs) continue;
      this.messages.delete(id);
      this.bytes -= item.bytes;
      for (const fragment of item.fragments.values()) fragment.fill(0);
    }
    while (this.messages.size > this.maximumMessages || this.bytes > this.maximumBytes) {
      const first = this.messages.keys().next().value;
      if (!first) break;
      const item = this.messages.get(first);
      this.messages.delete(first);
      this.bytes -= item.bytes;
      for (const fragment of item.fragments.values()) fragment.fill(0);
    }
  }

  accept(record) {
    if (!record || record.cover) return null;
    this.prune();
    const id = bytesToBase64Url(record.messageId);
    let item = this.messages.get(id);
    if (!item) {
      item = { fragmentCount: record.fragmentCount, totalBytes: record.totalBytes, fragments: new Map(), bytes: 0, updatedAt: this.now() };
      this.messages.set(id, item);
    }
    if (item.fragmentCount !== record.fragmentCount || item.totalBytes !== record.totalBytes || item.fragments.has(record.fragmentIndex)) return null;
    const payload = record.payload.slice();
    item.fragments.set(record.fragmentIndex, payload);
    item.bytes += payload.length;
    item.updatedAt = this.now();
    this.bytes += payload.length;
    this.prune();
    if (item.fragments.size !== item.fragmentCount) return null;
    let length = 0;
    for (let index = 0; index < item.fragmentCount; index += 1) {
      const fragment = item.fragments.get(index);
      if (!fragment) return null;
      length += fragment.length;
    }
    if (length !== item.totalBytes) {
      this.messages.delete(id);
      this.bytes -= item.bytes;
      for (const fragment of item.fragments.values()) fragment.fill(0);
      throw new Error('The high-privacy relay message length does not match its fragments');
    }
    const output = new Uint8Array(length);
    let offset = 0;
    for (let index = 0; index < item.fragmentCount; index += 1) {
      const fragment = item.fragments.get(index);
      output.set(fragment, offset);
      offset += fragment.length;
      fragment.fill(0);
    }
    this.messages.delete(id);
    this.bytes -= item.bytes;
    return output;
  }

  destroy() {
    for (const item of this.messages.values()) for (const fragment of item.fragments.values()) fragment.fill(0);
    this.messages.clear();
    this.bytes = 0;
  }
}

export class HighPrivacyRelayRecordScheduler {
  constructor(options = {}) {
    if (typeof options.send !== 'function') throw new Error('A high-privacy relay sender is required');
    if (typeof options.keyProvider !== 'function') throw new Error('A high-privacy relay key provider is required');
    if (typeof options.tagProvider !== 'function') throw new Error('A high-privacy rotating tag provider is required');
    this.profile = options.profile?.protocol === 'GPQ-HighPrivacyRelay/2' ? Object.freeze({ ...options.profile }) : highPrivacyRelayProfile(options.preferences || options.profile || {}, options.participantCount || 4);
    this.send = options.send;
    this.keyProvider = options.keyProvider;
    this.tagProvider = options.tagProvider;
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
    this.setTimeout = typeof options.setTimeout === 'function' ? options.setTimeout : globalThis.setTimeout;
    this.clearTimeout = typeof options.clearTimeout === 'function' ? options.clearTimeout : globalThis.clearTimeout;
    this.maximumQueueBytes = boundedInteger(options.maximumQueueBytes, this.profile.fragmentBytes, 64 * 1024 * 1024, 24 * 1024 * 1024);
    this.queue = [];
    this.queueBytes = 0;
    this.timer = null;
    this.started = false;
    this.closed = false;
    this.finishing = false;
    this.stopAt = 0;
    this.identifierEpoch = -1;
    this.sequence = 0;
    this.sending = Promise.resolve();
    this.finishPromise = null;
    this.finishResolve = null;
  }

  enqueue(value) {
    if (!this.started || this.closed || this.finishing) return false;
    const packet = bytes(value);
    if (!packet.length) return true;
    if (packet.length > 16 * 1024 * 1024 || this.queueBytes + packet.length > this.maximumQueueBytes) throw new Error('The high-privacy relay sender queue reached its bounded capacity');
    const fragmentCount = Math.ceil(packet.length / this.profile.fragmentBytes);
    if (fragmentCount > 65535) throw new Error('The high-privacy relay packet requires too many fragments');
    const messageId = randomBytes(16);
    for (let index = 0; index < fragmentCount; index += 1) {
      const payload = new Uint8Array(packet.subarray(index * this.profile.fragmentBytes, Math.min(packet.length, (index + 1) * this.profile.fragmentBytes)));
      this.queue.push({ messageId: messageId.slice(), fragmentIndex: index, fragmentCount, totalBytes: packet.length, payload });
      this.queueBytes += payload.length;
    }
    messageId.fill(0);
    return true;
  }

  start() {
    if (this.started || this.closed) return;
    this.started = true;
    this.scheduleNext();
  }

  scheduleNext() {
    if (this.closed) return;
    const now = this.now();
    const next = (Math.floor(now / this.profile.intervalMs) + 1) * this.profile.intervalMs;
    this.timer = this.setTimeout(() => {
      this.timer = null;
      this.sending = this.sending.then(() => this.flushAt(next)).catch(() => {});
      this.scheduleNext();
    }, Math.max(0, next - now));
  }

  async flushAt(now = this.now()) {
    if (!this.started || this.closed) return false;
    const key = await this.keyProvider();
    if (!isCryptoKey(key)) throw new Error('The high-privacy relay sender key is unavailable');
    const epoch = relayBatchEpoch(now, this.profile.intervalMs);
    const identifierEpoch = relayIdentifierEpoch(now, this.profile.lifecycleEpochMs, this.profile.identifierRotationEpochs);
    if (identifierEpoch !== this.identifierEpoch) {
      this.identifierEpoch = identifierEpoch;
      this.sequence = 0;
    }
    this.sequence += 1;
    const tag = await this.tagProvider(identifierEpoch);
    const fragment = this.queue.shift() || null;
    if (fragment) this.queueBytes -= fragment.payload.length;
    const record = await sealHighPrivacyRelayRecord({
      recordBytes: this.profile.recordBytes,
      key,
      epoch,
      sequence: this.sequence,
      identifierEpoch,
      senderTag: tag,
      cover: !fragment,
      messageId: fragment?.messageId,
      fragmentIndex: fragment?.fragmentIndex,
      fragmentCount: fragment?.fragmentCount,
      totalBytes: fragment?.totalBytes,
      payload: fragment?.payload || new Uint8Array(0),
    });
    if (fragment) {
      fragment.messageId.fill(0);
      fragment.payload.fill(0);
    }
    await this.send(record, { epoch, identifierEpoch, cover: !fragment });
    record.fill(0);
    if (this.finishing && now >= this.stopAt && !this.queue.length) this.completeFinish();
    return Boolean(fragment);
  }

  completeFinish() {
    if (this.closed) return;
    this.closed = true;
    if (this.timer !== null) this.clearTimeout(this.timer);
    this.timer = null;
    this.finishResolve?.();
    this.finishResolve = null;
  }

  async finish(stopPaddingEpochs = this.profile.stopPaddingEpochs) {
    if (this.closed) return;
    if (!this.finishPromise) this.finishPromise = new Promise((resolve) => { this.finishResolve = resolve; });
    this.finishing = true;
    this.stopAt = nextRelayLifecycleBoundary(this.now(), this.profile.lifecycleEpochMs, boundedInteger(stopPaddingEpochs, 1, 8, this.profile.stopPaddingEpochs));
    await this.finishPromise;
  }

  async destroy() {
    if (this.timer !== null) this.clearTimeout(this.timer);
    this.timer = null;
    this.closed = true;
    for (const fragment of this.queue) {
      fragment.messageId.fill(0);
      fragment.payload.fill(0);
    }
    this.queue.splice(0);
    this.queueBytes = 0;
    await this.sending.catch(() => {});
    this.finishResolve?.();
    this.finishResolve = null;
  }
}

export const highPrivacyRelayConstants = Object.freeze({
  recordMagic: 'GHP2',
  batchMagic: 'GHB2',
  recordHeaderBytes: RECORD_HEADER_BYTES,
  clearHeaderBytes: CLEAR_HEADER_BYTES,
  batchHeaderBytes: BATCH_HEADER_BYTES,
  maximumBatchBytes: BATCH_HEADER_BYTES + 16 * 1048576,
});

export const highPrivacyRelayTestHooks = Object.freeze({
  base64UrlToBytes,
  bytesToBase64Url,
  equalBytes,
  hmac,
  importHmacKey,
  sha256,
});
