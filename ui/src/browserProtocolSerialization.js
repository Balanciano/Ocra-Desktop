const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const magic = encoder.encode('GPQP');

const schemas = Object.freeze({
  media_frame_metadata: { protocolId: 6, messageType: 6, domain: 'GooglePQShare/Protocol/MediaFrameMetadata/v1', maximumBytes: 8192, required: { version: ['integer', 1, 1], callId: ['text', 128], kind: ['text', 16], layer: ['integer', 0, 2], streamId: ['text', 256], redundantSequence: ['integer', -1, 0xffffffff] }, optional: { mime: ['text', 128], start: ['boolean'], final: ['boolean'], durationMs: ['integer', 0, 60000] } },
  media_keyframe_request: { protocolId: 6, messageType: 7, domain: 'GooglePQShare/Protocol/MediaKeyframeRequest/v1', maximumBytes: 8192, required: { version: ['integer', 1, 1], type: ['text', 64], targetTag: ['text', 64], kind: ['text', 16], layer: ['integer', 0, 2], sentAt: ['integer', 0, Number.MAX_SAFE_INTEGER], sequence: ['integer', 0, Number.MAX_SAFE_INTEGER], expiresAt: ['integer', 0, Number.MAX_SAFE_INTEGER], replayId: ['text', 32] }, optional: {} },
});

function concat(values) {
  const length = values.reduce((total, value) => total + value.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const value of values) {
    output.set(value, offset);
    offset += value.length;
  }
  return output;
}

function compare(left, right) {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) if (left[index] !== right[index]) return left[index] - right[index];
  return left.length - right.length;
}

function uintHeader(major, value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('CBOR integer is outside the supported range');
  if (value < 24) return Uint8Array.of((major << 5) | value);
  if (value <= 0xff) return Uint8Array.of((major << 5) | 24, value);
  if (value <= 0xffff) {
    const output = new Uint8Array(3);
    const view = new DataView(output.buffer);
    output[0] = (major << 5) | 25;
    view.setUint16(1, value);
    return output;
  }
  if (value <= 0xffffffff) {
    const output = new Uint8Array(5);
    const view = new DataView(output.buffer);
    output[0] = (major << 5) | 26;
    view.setUint32(1, value);
    return output;
  }
  const output = new Uint8Array(9);
  const view = new DataView(output.buffer);
  output[0] = (major << 5) | 27;
  view.setBigUint64(1, BigInt(value));
  return output;
}

function encodeItem(value, depth = 0) {
  if (depth > 20) throw new Error('CBOR nesting is too deep');
  if (value === null) return Uint8Array.of(0xf6);
  if (value === false) return Uint8Array.of(0xf4);
  if (value === true) return Uint8Array.of(0xf5);
  if (typeof value === 'number') return value >= 0 ? uintHeader(0, value) : uintHeader(1, -1 - value);
  if (typeof value === 'string') {
    const bytes = encoder.encode(value);
    if (bytes.length > 1024 * 1024) throw new Error('CBOR text is too large');
    return concat([uintHeader(3, bytes.length), bytes]);
  }
  if (value instanceof Uint8Array) {
    if (value.length > 1024 * 1024) throw new Error('CBOR byte string is too large');
    return concat([uintHeader(2, value.length), value]);
  }
  if (Array.isArray(value)) {
    if (value.length > 4096) throw new Error('CBOR array is too large');
    return concat([uintHeader(4, value.length), ...value.map((item) => encodeItem(item, depth + 1))]);
  }
  if (value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype) {
    const entries = Object.keys(value).map((key) => ({ key: encodeItem(key, depth + 1), value: encodeItem(value[key], depth + 1) }));
    if (entries.length > 512) throw new Error('CBOR map is too large');
    entries.sort((left, right) => left.key.length - right.key.length || compare(left.key, right.key));
    return concat([uintHeader(5, entries.length), ...entries.flatMap((entry) => [entry.key, entry.value])]);
  }
  throw new Error('Unsupported canonical CBOR value');
}

export function encodeCanonicalCborBrowser(value) {
  return encodeItem(value);
}

function readLength(bytes, state, additional) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (additional < 24) return additional;
  if (additional === 24) {
    if (state.offset + 1 > bytes.length) throw new Error('Truncated CBOR length');
    return bytes[state.offset++];
  }
  if (additional === 25) {
    if (state.offset + 2 > bytes.length) throw new Error('Truncated CBOR length');
    const value = view.getUint16(state.offset);
    state.offset += 2;
    return value;
  }
  if (additional === 26) {
    if (state.offset + 4 > bytes.length) throw new Error('Truncated CBOR length');
    const value = view.getUint32(state.offset);
    state.offset += 4;
    return value;
  }
  if (additional === 27) {
    if (state.offset + 8 > bytes.length) throw new Error('Truncated CBOR length');
    const value = view.getBigUint64(state.offset);
    state.offset += 8;
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('CBOR integer exceeds the safe range');
    return Number(value);
  }
  throw new Error('Indefinite or reserved CBOR length is forbidden');
}

function decodeItem(bytes, state, depth = 0) {
  if (depth > 20 || state.offset >= bytes.length) throw new Error('Malformed CBOR item');
  const initial = bytes[state.offset++];
  const major = initial >> 5;
  const additional = initial & 31;
  if (major === 7) {
    if (additional === 20) return false;
    if (additional === 21) return true;
    if (additional === 22) return null;
    throw new Error('Floating-point and simple CBOR values are forbidden');
  }
  if (major === 6) throw new Error('CBOR tags are forbidden');
  const length = readLength(bytes, state, additional);
  if (major === 0) return length;
  if (major === 1) return -1 - length;
  if (major === 2 || major === 3) {
    if (state.offset + length > bytes.length) throw new Error('Truncated CBOR string');
    const value = bytes.slice(state.offset, state.offset + length);
    state.offset += length;
    return major === 2 ? value : decoder.decode(value);
  }
  if (major === 4) {
    if (length > 4096) throw new Error('CBOR array is too large');
    const output = [];
    for (let index = 0; index < length; index += 1) output.push(decodeItem(bytes, state, depth + 1));
    return output;
  }
  if (major === 5) {
    if (length > 512) throw new Error('CBOR map is too large');
    const output = {};
    const seen = new Set();
    let previous = null;
    for (let index = 0; index < length; index += 1) {
      const start = state.offset;
      const key = decodeItem(bytes, state, depth + 1);
      const encodedKey = bytes.slice(start, state.offset);
      if (previous && (encodedKey.length < previous.length || (encodedKey.length === previous.length && compare(previous, encodedKey) >= 0))) throw new Error('CBOR map keys are not deterministic');
      previous = encodedKey;
      if (typeof key !== 'string' && typeof key !== 'number') throw new Error('CBOR map key type is forbidden');
      const normalized = String(key);
      if (seen.has(normalized)) throw new Error('Duplicate CBOR map key');
      seen.add(normalized);
      output[normalized] = decodeItem(bytes, state, depth + 1);
    }
    return output;
  }
  throw new Error('Unsupported CBOR major type');
}

function equal(left, right) {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

export function decodeCanonicalCborBrowser(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  if (!bytes.length || bytes.length > 1024 * 1024) throw new Error('CBOR packet is empty or too large');
  const state = { offset: 0 };
  const decoded = decodeItem(bytes, state);
  if (state.offset !== bytes.length) throw new Error('Trailing bytes after CBOR value');
  const canonical = encodeCanonicalCborBrowser(decoded);
  if (!equal(canonical, bytes)) throw new Error('CBOR packet is not deterministic');
  return decoded;
}

function validateBody(name, body) {
  const schema = schemas[name];
  if (!schema || !body || typeof body !== 'object' || Array.isArray(body) || body instanceof Uint8Array) throw new Error('Invalid protocol body');
  const allowed = new Set([...Object.keys(schema.required), ...Object.keys(schema.optional)]);
  for (const key of Object.keys(body)) if (!allowed.has(key)) throw new Error(`Unknown field ${key} is forbidden`);
  const validate = (key, rule) => {
    if (!Object.hasOwn(body, key)) throw new Error(`Required field ${key} is missing`);
    const value = body[key];
    if (rule[0] === 'text' && (typeof value !== 'string' || encoder.encode(value).length > rule[1])) throw new Error(`Field ${key} is invalid`);
    if (rule[0] === 'integer' && (!Number.isSafeInteger(value) || value < rule[1] || value > rule[2])) throw new Error(`Field ${key} is invalid`);
    if (rule[0] === 'boolean' && typeof value !== 'boolean') throw new Error(`Field ${key} is invalid`);
  };
  for (const [key, rule] of Object.entries(schema.required)) validate(key, rule);
  for (const [key, rule] of Object.entries(schema.optional)) if (Object.hasOwn(body, key)) validate(key, rule);
  const encoded = encodeCanonicalCborBrowser(body);
  if (encoded.length > schema.maximumBytes) throw new Error('Protocol body is too large');
  return schema;
}

async function sha256Bytes(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', value));
}

async function replayBytes(body, supplied) {
  if (supplied instanceof Uint8Array && supplied.length === 16) return supplied.slice();
  const value = String(supplied || body.replayId || '').replace(/-/g, '');
  if (/^[0-9a-fA-F]{32}$/.test(value)) return Uint8Array.from(value.match(/../g).map((part) => Number.parseInt(part, 16)));
  return (await sha256Bytes(encodeCanonicalCborBrowser(body))).slice(0, 16);
}

export async function encodeBrowserProtocolMessage(name, body, metadata = {}) {
  const schema = validateBody(name, body);
  const sequence = Number(metadata.sequence ?? body.sequence ?? 0);
  const createdAt = Number(metadata.createdAt ?? body.sentAt ?? 0);
  const expiresAt = Number(metadata.expiresAt ?? body.expiresAt ?? 0);
  if (!Number.isSafeInteger(sequence) || sequence < 0 || !Number.isSafeInteger(createdAt) || createdAt < 0 || !Number.isSafeInteger(expiresAt) || expiresAt < 0 || (createdAt && expiresAt && expiresAt <= createdAt)) throw new Error('Invalid protocol header');
  const envelope = [magic, 1, schema.protocolId, 1, schema.messageType, 1, sequence, createdAt, expiresAt, await replayBytes(body, metadata.replayId), body];
  const encodedEnvelope = encodeCanonicalCborBrowser(envelope);
  const transcriptHash = await sha256Bytes(encodeCanonicalCborBrowser(['GooglePQShare/ProtocolTranscript/v1', schema.domain, encodedEnvelope]));
  return encodeCanonicalCborBrowser([envelope, transcriptHash]);
}

export async function decodeBrowserProtocolMessage(name, value, options = {}) {
  const schema = schemas[name];
  if (!schema) throw new Error('Unknown protocol message type');
  const packet = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  if (packet.length > schema.maximumBytes + 2048) throw new Error('Protocol packet is too large');
  const decoded = decodeCanonicalCborBrowser(packet);
  if (!Array.isArray(decoded) || decoded.length !== 2 || !Array.isArray(decoded[0]) || decoded[0].length !== 11 || !(decoded[1] instanceof Uint8Array) || decoded[1].length !== 32) throw new Error('Invalid protocol envelope');
  const envelope = decoded[0];
  if (!(envelope[0] instanceof Uint8Array) || !equal(envelope[0], magic) || envelope[1] !== 1 || envelope[2] !== schema.protocolId || envelope[3] !== 1 || envelope[4] !== schema.messageType || envelope[5] !== 1) throw new Error('Protocol downgrade or substitution was rejected');
  if (!Number.isSafeInteger(envelope[6]) || envelope[6] < 0 || !Number.isSafeInteger(envelope[7]) || envelope[7] < 0 || !Number.isSafeInteger(envelope[8]) || envelope[8] < 0 || !(envelope[9] instanceof Uint8Array) || envelope[9].length !== 16) throw new Error('Invalid protocol header');
  validateBody(name, envelope[10]);
  const expected = await sha256Bytes(encodeCanonicalCborBrowser(['GooglePQShare/ProtocolTranscript/v1', schema.domain, encodeCanonicalCborBrowser(envelope)]));
  if (!equal(expected, decoded[1])) throw new Error('Protocol transcript hash mismatch');
  const now = Number(options.now ?? Date.now());
  if (options.rejectExpired !== false && envelope[8] && envelope[8] <= now) throw new Error('Protocol message expired');
  if (options.maximumClockSkewMs !== false && envelope[7] > now + Number(options.maximumClockSkewMs ?? 300000)) throw new Error('Protocol message is too far in the future');
  return { body: envelope[10], header: { sequence: envelope[6], createdAt: envelope[7], expiresAt: envelope[8], replayId: [...envelope[9]].map((value) => value.toString(16).padStart(2, '0')).join(''), transcriptHash: [...decoded[1]].map((value) => value.toString(16).padStart(2, '0')).join('') } };
}
