import { captureDesktopSource, releaseDesktopCapture } from './desktopCapture.js';
import { decodeBrowserProtocolMessage, encodeBrowserProtocolMessage, encodeCanonicalCborBrowser } from './browserProtocolSerialization.js';
import { HighPrivacyRelayReassembler, HighPrivacyRelayRecordScheduler, decodeHighPrivacyRelayBatch, deriveHighPrivacyRelayCoverKey, deriveHighPrivacySenderTag, highPrivacyRelayProfile, isAuthenticatedRelayCover, nextRelayLifecycleBoundary, openHighPrivacyRelayRecord, parseHighPrivacyRelayRecordHeader } from './highPrivacyRelayProtocol.js';

const SECURE_RELAY_GROUP_TRANSPORT = 'gpq-media-relay-v1';
const MEDIA_SUITE = 'GPQ-MediaRelay/1-AES-256-GCM';
const HIGH_PRIVACY_MEDIA_SUITE = 'GPQ-HighPrivacyRelay/2-AES-256-GCM';
const KEY_ROTATION_MS = 120000;
const PRESENCE_INTERVAL_MS = 10000;
const MAX_PENDING_PACKETS = 512;
const MAX_PENDING_BYTES = 16 * 1024 * 1024;
const PENDING_PACKET_TTL_MS = 20000;
const MAX_SEEN_EVENTS = 4096;
const HEADER_BYTES = 52;
const KIND_CONTROL = 0;
const KIND_AUDIO = 1;
const KIND_CAMERA = 2;
const KIND_SCREEN = 3;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function normalizeFingerprint(value) {
  return String(value || '')
    .replace(/[^A-Fa-f0-9:-]/g, '')
    .toUpperCase()
    .slice(0, 256);
}

function approvedMember(group, fingerprint) {
  const target = normalizeFingerprint(fingerprint);
  return (group?.members || []).some(
    (member) => member.approved && normalizeFingerprint(member.fingerprint) === target,
  );
}

function stopStream(stream) {
  stream?.getTracks().forEach((track) => {
    try {
      track.stop();
    } catch {}
  });
}

function base64UrlToBytes(value) {
  const normalized = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(normalized + '='.repeat((4 - (normalized.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function bytesToBase64Url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(bytes.length, offset + 0x8000)));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', value instanceof Uint8Array ? value : encoder.encode(String(value || ''))));
}

async function deriveRelayRoom(group, callId, derive = globalThis.window?.gpq?.deriveGroupMediaMaterial) {
  if (typeof derive !== 'function') throw new Error('The native group media derivation service is unavailable');
  const result = await derive({
    mode: 'relay-room',
    groupHandle: group.mailboxSecret,
    groupId: group.id,
    callId,
  });
  const roomId = String(result?.roomId || '');
  const accessToken = String(result?.accessToken || '');
  if (!/^[0-9a-f]{64}$/.test(roomId) || !/^[A-Za-z0-9_-]{43}$/.test(accessToken)) throw new Error('The native group relay capability is invalid');
  return { roomId, accessToken };
}

async function relaySetHash(group) {
  return bytesToBase64Url(await sha256(encodeCanonicalCborBrowser(group?.mediaRelays || [])));
}

async function senderTag(fingerprint) {
  return (await sha256(normalizeFingerprint(fingerprint))).slice(0, 16);
}

function equalBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function uint32(value) {
  return Math.max(0, Math.min(0xffffffff, Math.floor(Number(value || 0)))) >>> 0;
}

function kindCode(kind) {
  if (kind === 'audio') return KIND_AUDIO;
  if (kind === 'screen') return KIND_SCREEN;
  if (kind === 'video') return KIND_CAMERA;
  return KIND_CONTROL;
}

function kindName(code) {
  if (code === KIND_AUDIO) return 'audio';
  if (code === KIND_SCREEN) return 'screen';
  if (code === KIND_CAMERA) return 'video';
  return 'control';
}

async function packClear(metadata, payload, redundancy) {
  const meta = await encodeBrowserProtocolMessage('media_frame_metadata', { version: 1, ...(metadata || {}) });
  const data = payload instanceof Uint8Array ? payload : new Uint8Array(payload || 0);
  const backup = redundancy instanceof Uint8Array ? redundancy : new Uint8Array(0);
  if (meta.length > 4096 || data.length > 768 * 1024 || backup.length > 64 * 1024) throw new Error('The media frame exceeded its encrypted envelope bound');
  const output = new Uint8Array(12 + meta.length + data.length + backup.length);
  const view = new DataView(output.buffer);
  view.setUint32(0, meta.length);
  view.setUint32(4, data.length);
  view.setUint32(8, backup.length);
  output.set(meta, 12);
  output.set(data, 12 + meta.length);
  output.set(backup, 12 + meta.length + data.length);
  return output;
}

async function unpackClear(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  if (bytes.length < 12) throw new Error('The decrypted media frame is truncated');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const metaLength = view.getUint32(0);
  const payloadLength = view.getUint32(4);
  const backupLength = view.getUint32(8);
  if (metaLength > 4096 || payloadLength > 768 * 1024 || backupLength > 64 * 1024 || 12 + metaLength + payloadLength + backupLength !== bytes.length) throw new Error('The decrypted media frame lengths are invalid');
  const metadata = (await decodeBrowserProtocolMessage('media_frame_metadata', bytes.subarray(12, 12 + metaLength), { rejectExpired: false, maximumClockSkewMs: false })).body;
  const payload = bytes.slice(12 + metaLength, 12 + metaLength + payloadLength);
  const redundancy = bytes.slice(12 + metaLength + payloadLength);
  return { metadata, payload, redundancy };
}

async function importSenderKey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) throw new Error('The sender media key is invalid');
  return await crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function sealPacket({ key, keyId, sequence, timestamp, tag, kind, layer, flags, clear }) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const header = new Uint8Array(HEADER_BYTES);
  header.set([71, 77, 82, 49, 1, kindCode(kind), Math.max(0, Math.min(2, Number(layer || 0))), Number(flags || 0) & 0xff], 0);
  const view = new DataView(header.buffer);
  view.setUint32(8, uint32(keyId));
  view.setUint32(12, uint32(sequence));
  view.setBigUint64(16, BigInt(Math.max(0, Math.floor(Number(timestamp || performance.timeOrigin * 1000 + performance.now() * 1000)))));
  header.set(tag.slice(0, 16), 24);
  header.set(nonce, 40);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: header, tagLength: 128 }, key, clear));
  const packet = new Uint8Array(header.length + ciphertext.length);
  packet.set(header);
  packet.set(ciphertext, header.length);
  return packet;
}

function parseHeader(packetValue) {
  const packet = packetValue instanceof Uint8Array ? packetValue : new Uint8Array(packetValue || 0);
  if (packet.length < HEADER_BYTES + 16 || packet[0] !== 71 || packet[1] !== 77 || packet[2] !== 82 || packet[3] !== 49 || packet[4] !== 1) throw new Error('The media-relay packet header is invalid');
  const header = packet.slice(0, HEADER_BYTES);
  const view = new DataView(header.buffer);
  return {
    packet,
    header,
    kind: kindName(header[5]),
    kindCode: header[5],
    layer: header[6],
    flags: header[7],
    keyId: view.getUint32(8),
    sequence: view.getUint32(12),
    timestamp: Number(view.getBigUint64(16)),
    senderTag: header.slice(24, 40),
    nonce: header.slice(40, 52),
    ciphertext: packet.slice(HEADER_BYTES),
  };
}

async function openPacket(parsed, key) {
  const clear = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: parsed.nonce, additionalData: parsed.header, tagLength: 128 }, key, parsed.ciphertext));
  return await unpackClear(clear);
}

function supportedMime(kind, preferred = '') {
  const candidates = kind === 'audio'
    ? ['audio/webm;codecs=opus', 'audio/webm']
    : ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm'];
  const ordered = preferred ? [preferred, ...candidates.filter((value) => value !== preferred)] : candidates;
  const selected = ordered.find((value) => (!MediaRecorder.isTypeSupported || MediaRecorder.isTypeSupported(value)) && (!MediaSource.isTypeSupported || MediaSource.isTypeSupported(value)));
  if (!selected) throw new Error(`No supported ${kind} relay codec is available`);
  return selected;
}

function createMediaSink(mime, onUrl, onFailure) {
  const mediaSource = new MediaSource();
  const url = URL.createObjectURL(mediaSource);
  const queue = [];
  let sourceBuffer = null;
  let bytesQueued = 0;
  let destroyed = false;
  let finalRequested = false;
  onUrl(url);
  const fail = (error) => { if (!destroyed) onFailure(error instanceof Error ? error : new Error(String(error))); };
  const pump = () => {
    if (destroyed || !sourceBuffer || sourceBuffer.updating) return;
    try {
      if (sourceBuffer.buffered.length) {
        const start = sourceBuffer.buffered.start(0);
        const end = sourceBuffer.buffered.end(sourceBuffer.buffered.length - 1);
        if (end - start > 40) {
          sourceBuffer.remove(start, end - 25);
          return;
        }
      }
      const next = queue.shift();
      if (next) {
        bytesQueued -= next.byteLength;
        sourceBuffer.appendBuffer(next);
      } else if (finalRequested && mediaSource.readyState === 'open') mediaSource.endOfStream();
    } catch (error) {
      fail(error);
    }
  };
  mediaSource.addEventListener('sourceopen', () => {
    if (destroyed) return;
    try {
      sourceBuffer = mediaSource.addSourceBuffer(mime);
      sourceBuffer.mode = 'sequence';
      sourceBuffer.addEventListener('updateend', pump);
      sourceBuffer.addEventListener('error', () => fail(new Error('The encrypted relay media buffer rejected a fragment')));
      pump();
    } catch (error) {
      fail(error);
    }
  }, { once: true });
  return {
    append(bytes) {
      if (destroyed || finalRequested || !(bytes instanceof Uint8Array) || !bytes.length) return;
      if (bytesQueued + bytes.length > 24 * 1024 * 1024) throw new Error('The relay jitter/playback queue exceeded its memory bound');
      const copy = bytes.slice().buffer;
      queue.push(copy);
      bytesQueued += copy.byteLength;
      pump();
    },
    finish() {
      finalRequested = true;
      pump();
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      queue.splice(0);
      bytesQueued = 0;
      try { if (sourceBuffer && mediaSource.readyState === 'open') mediaSource.removeSourceBuffer(sourceBuffer); } catch {}
      try { if (mediaSource.readyState === 'open') mediaSource.endOfStream(); } catch {}
      URL.revokeObjectURL(url);
    },
  };
}

class JitterBuffer {
  constructor(options = {}) {
    this.delayMs = Number(options.delayMs || 120);
    this.maximum = Number(options.maximum || 96);
    this.onDeliver = options.onDeliver;
    this.onLoss = options.onLoss;
    this.frames = new Map();
    this.expected = null;
    this.timer = null;
    this.closed = false;
  }

  push(frame) {
    if (this.closed || !Number.isSafeInteger(frame.sequence)) return;
    if (this.expected == null) this.expected = frame.sequence;
    if (frame.sequence < this.expected || this.frames.has(frame.sequence)) return;
    this.frames.set(frame.sequence, frame);
    while (this.frames.size > this.maximum) {
      const first = Math.min(...this.frames.keys());
      this.frames.delete(first);
      if (this.expected <= first) this.expected = first + 1;
    }
    this.schedule();
  }

  schedule() {
    if (this.timer || this.closed) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.drain();
    }, this.delayMs);
  }

  drain() {
    if (this.closed || this.expected == null) return;
    let delivered = 0;
    while (delivered < 12) {
      const frame = this.frames.get(this.expected);
      if (frame) {
        this.frames.delete(this.expected);
        this.onDeliver?.(frame, false);
        this.expected += 1;
        delivered += 1;
        continue;
      }
      const next = this.frames.get(this.expected + 1);
      if (next?.redundantSequence === this.expected && next.redundancy?.length) {
        this.onDeliver?.({ ...next, payload: next.redundancy, sequence: this.expected }, true);
        this.expected += 1;
        delivered += 1;
        continue;
      }
      if (this.frames.size) {
        this.onLoss?.(this.expected);
        this.expected += 1;
        delivered += 1;
        continue;
      }
      break;
    }
    if (this.frames.size) this.schedule();
  }

  close() {
    this.closed = true;
    clearTimeout(this.timer);
    this.frames.clear();
  }
}

function qualityLayer(preferences) {
  if (preferences.callQuality === 'data-saver') return 0;
  if (preferences.callQuality === 'balanced') return 1;
  if (preferences.callQuality === 'high') return 2;
  return 2;
}

function layerProfiles(kind, preferences) {
  if (kind === 'screen') {
    const maximumFps = Math.max(5, Math.min(30, Number(preferences.screenFrameRate || 15)));
    return [
      { layer: 0, width: 640, height: 360, frameRate: Math.min(5, maximumFps), bitrate: 180000 },
      { layer: 1, width: 1280, height: 720, frameRate: Math.min(10, maximumFps), bitrate: 650000 },
      { layer: 2, width: 1920, height: 1080, frameRate: Math.min(20, maximumFps), bitrate: 1600000 },
    ];
  }
  return [
    { layer: 0, width: 320, height: 180, frameRate: 6, bitrate: 110000 },
    { layer: 1, width: 640, height: 360, frameRate: 12, bitrate: 340000 },
    { layer: 2, width: 960, height: 540, frameRate: 20, bitrate: 820000 },
  ];
}

function idleState() {
  return {
    state: 'idle',
    groupId: '',
    callId: '',
    mode: 'voice',
    transport: SECURE_RELAY_GROUP_TRANSPORT,
    hostFingerprint: '',
    participants: [],
    muted: false,
    camera: false,
    screen: false,
    keyVersion: 0,
    relay: '',
    sendLayer: 0,
    receiveLayer: 0,
    packetLoss: 0,
    privacyMode: 'off',
    relayMode: 'off',
    batchSlots: 0,
    recordBytes: 0,
    intervalMs: 0,
  };
}

export class SecureRelayGroupMediaController {
  constructor(options = {}) {
    this.options = options;
    this.state = idleState();
    this.group = null;
    this.localStream = null;
    this.microphoneStream = null;
    this.cameraStream = null;
    this.screenStream = null;
    this.audioContext = null;
    this.mixedAudioStream = null;
    this.senderKeyBytes = null;
    this.senderKey = null;
    this.senderKeyId = 0;
    this.localTag = null;
    this.mediaTypes = [];
    this.tagMembers = new Map();
    this.remoteKeys = new Map();
    this.remoteKeyOrder = new Map();
    this.controlSequences = new Map();
    this.deferredSenderKeys = new Map();
    this.pendingPackets = [];
    this.pendingPacketBytes = 0;
    this.recorders = new Map();
    this.recorderGeneration = 0;
    this.sendChains = new Map();
    this.sequences = new Map();
    this.previousAudio = new Map();
    this.entries = new Map();
    this.seen = new Set();
    this.presenceTimer = null;
    this.rotationTimer = null;
    this.adaptationTimer = null;
    this.lastRelayStats = null;
    this.stableSince = Date.now();
    this.sendMaximumLayer = 2;
    this.receiveMaximumLayer = 2;
    this.forceKeyframe = false;
    this.stopping = false;
    this.privacyProfileState = null;
    this.privacyCoverKey = null;
    this.privacyScheduler = null;
    this.privacyReassembler = new HighPrivacyRelayReassembler();
    this.privacyTagCache = new Map();
    this.pendingPrivacyRecords = [];
    this.privacyActivationEpoch = 0;
    this.unsubscribePacket = window.gpq.onMediaRelayPacket?.((packet) => void this.handleRelayPacket(packet).catch((error) => this.fail(error)));
    this.unsubscribeStatus = window.gpq.onMediaRelayStatus?.((status) => this.handleRelayStatus(status));
  }

  localFingerprint() {
    return normalizeFingerprint(this.options.getLocalFingerprint?.());
  }

  preferences() {
    return this.options.getPreferences?.() || {};
  }

  privacyProfile(participantCount = 0) {
    const approved = participantCount || (this.group?.members || []).filter((member) => member.approved).length || 2;
    return highPrivacyRelayProfile(this.preferences(), approved);
  }

  highPrivacyEnabled() {
    return this.privacyProfileState?.enabled === true;
  }

  currentMediaSuite() {
    return this.highPrivacyEnabled() ? HIGH_PRIVACY_MEDIA_SUITE : MEDIA_SUITE;
  }

  wirePrivacyProfile() {
    const profile = this.privacyProfileState;
    if (!profile?.enabled) return null;
    return {
      version: 2,
      recordBytes: profile.recordBytes,
      intervalMs: profile.intervalMs,
      lifecycleEpochMs: profile.lifecycleEpochMs,
      senderEpochProtocol: profile.senderEpochProtocol,
      relayMode: profile.relayMode,
      batchSlots: profile.batchSlots,
      identifierRotationEpochs: profile.identifierRotationEpochs,
    };
  }

  privacyEventFields(epoch = 0) {
    const privacyProfile = this.wirePrivacyProfile();
    return privacyProfile ? { privacyProfile, privacyEpoch: Math.max(0, Number(epoch || Math.floor(Date.now() / privacyProfile.lifecycleEpochMs))) } : {};
  }

  privacyProfileMatches(event) {
    if (!this.highPrivacyEnabled()) return !event?.privacyProfile;
    const local = this.wirePrivacyProfile();
    const remote = event?.privacyProfile;
    return Boolean(remote && Number(remote.version) === 2 && Number(remote.recordBytes) === local.recordBytes && Number(remote.intervalMs) === local.intervalMs && Number(remote.lifecycleEpochMs) === local.lifecycleEpochMs && remote.senderEpochProtocol === local.senderEpochProtocol && remote.relayMode === local.relayMode && Number(remote.batchSlots) === local.batchSlots && Number(remote.identifierRotationEpochs) === local.identifierRotationEpochs);
  }

  async atPrivacyBoundary(task, minimumEpochs = 1) {
    if (!this.highPrivacyEnabled()) return await task({ epoch: 0, at: Date.now() });
    const target = nextRelayLifecycleBoundary(Date.now(), this.privacyProfileState.lifecycleEpochMs, minimumEpochs);
    const delay = Math.max(0, target - Date.now());
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay));
    return await task({ epoch: Math.floor(target / this.privacyProfileState.lifecycleEpochMs), at: target });
  }

  async startPrivacyScheduler() {
    if (!this.highPrivacyEnabled() || this.privacyScheduler) return;
    this.privacyScheduler = new HighPrivacyRelayRecordScheduler({
      profile: this.privacyProfileState,
      keyProvider: async () => this.senderKey,
      tagProvider: async (identifierEpoch) => await deriveHighPrivacySenderTag(this.localFingerprint(), this.state.callId, identifierEpoch),
      send: async (record) => await window.gpq.sendMediaRelayFrame(record),
    });
    this.privacyScheduler.start();
  }

  async sendMediaPacket(packet) {
    if (!this.highPrivacyEnabled()) return await window.gpq.sendMediaRelayFrame(packet);
    if (!this.privacyScheduler) throw new Error('The high-privacy relay cadence is not active');
    if (!this.privacyScheduler.enqueue(packet)) throw new Error('The high-privacy relay cadence rejected a media packet');
    return { queued: true };
  }

  emitState() {
    this.options.onState?.({ ...this.state, participants: [...this.state.participants] });
  }

  emitStreams() {
    const values = [];
    for (const entry of this.entries.values()) {
      const videoLayers = [...entry.video.values()].filter((value) => value.url && value.layer <= this.receiveMaximumLayer).sort((left, right) => right.layer - left.layer);
      const video = videoLayers[0] || null;
      const audio = entry.audio;
      if (!video?.url && !audio?.url) continue;
      values.push({
        fingerprint: entry.fingerprint,
        stream: null,
        url: video?.url || audio?.url || '',
        audioUrl: video?.url ? audio?.url || '' : '',
        mime: video?.mime || audio?.mime || '',
        kind: video?.kind || 'audio',
        layer: video?.layer ?? 0,
        muted: Boolean(entry.remoteState.muted),
        camera: Boolean(entry.remoteState.camera),
        screen: Boolean(entry.remoteState.screen),
        transport: SECURE_RELAY_GROUP_TRANSPORT,
      });
    }
    this.options.onRemoteStreams?.(values);
  }

  fail(error) {
    this.options.onError?.(error instanceof Error ? error.message : String(error || 'Encrypted media relay failed'));
  }

  markSeen(id) {
    if (!id || this.seen.has(id)) return false;
    this.seen.add(id);
    if (this.seen.size > MAX_SEEN_EVENTS) this.seen.delete(this.seen.values().next().value);
    return true;
  }

  requireGroup(group) {
    const local = this.localFingerprint();
    if (!local || !group?.id || !group.mailboxSecret || !approvedMember(group, local)) throw new Error('An approved encrypted group identity is required');
    if (!Array.isArray(group.mediaRelays) || !group.mediaRelays.length) throw new Error('This group has no quorum-approved scalable media relays');
    const approvedCount = (group.members || []).filter((member) => member.approved).length || 2;
    const profile = highPrivacyRelayProfile(this.preferences(), approvedCount);
    if (profile.enabled && approvedCount > 16) throw new Error('Scalable high-privacy relay calls support at most 16 approved participants');
    if (profile.enabled && profile.relayMode === 'split-trust' && group.mediaRelays.length < 2) throw new Error('Split-trust high-privacy calls require at least two independently operated relays');
    if (typeof MediaRecorder !== 'function' || typeof MediaSource !== 'function') throw new Error('This Electron runtime lacks the required encrypted media-relay codecs');
    supportedMime('audio');
    supportedMime('video');
    return local;
  }

  async prepareTags(group) {
    this.tagMembers.clear();
    for (const member of group.members || []) {
      if (!member.approved || !member.fingerprint) continue;
      const tag = await senderTag(member.fingerprint);
      this.tagMembers.set(bytesToBase64Url(tag), normalizeFingerprint(member.fingerprint));
    }
    this.localTag = await senderTag(this.localFingerprint());
  }

  async createLocalStream(mode) {
    const preferences = this.preferences();
    const audio = preferences.audioinput
      ? { deviceId: { exact: preferences.audioinput }, echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 }
      : { echoCancellation: true, noiseSuppression: true, autoGainControl: true, channelCount: 1 };
    const video = mode === 'video'
      ? preferences.videoinput
        ? { deviceId: { exact: preferences.videoinput }, width: { ideal: 960 }, height: { ideal: 540 }, frameRate: { ideal: 20, max: 24 } }
        : { width: { ideal: 960 }, height: { ideal: 540 }, frameRate: { ideal: 20, max: 24 } }
      : false;
    const stream = await navigator.mediaDevices.getUserMedia({ audio, video });
    stream.getVideoTracks().forEach((track) => { track.contentHint = 'motion'; });
    this.microphoneStream = new MediaStream(stream.getAudioTracks());
    this.cameraStream = new MediaStream(stream.getVideoTracks());
    this.localStream = stream;
    this.options.onLocalStream?.(stream);
  }

  async connectRelay(group, callId) {
    const room = await deriveRelayRoom(group, callId, this.options.deriveGroupMediaMaterial);
    const clientBytes = await senderTag(`${this.localFingerprint()}\0${callId}`);
    this.receiveMaximumLayer = qualityLayer(this.preferences());
    let privacy;
    if (this.highPrivacyEnabled()) {
      const boundary = nextRelayLifecycleBoundary(Date.now(), this.privacyProfileState.lifecycleEpochMs, 1);
      this.privacyActivationEpoch = Math.ceil(boundary / this.privacyProfileState.intervalMs) >>> 0;
      this.privacyCoverKey?.fill(0);
      this.privacyCoverKey = await deriveHighPrivacyRelayCoverKey(room.accessToken, room.roomId);
      privacy = {
        mode: 'fixed-batch',
        relayMode: this.privacyProfileState.relayMode,
        recordBytes: this.privacyProfileState.recordBytes,
        intervalMs: this.privacyProfileState.intervalMs,
        lifecycleEpochMs: this.privacyProfileState.lifecycleEpochMs,
        batchSlots: this.privacyProfileState.batchSlots,
        identifierRotationEpochs: this.privacyProfileState.identifierRotationEpochs,
        activationEpoch: this.privacyActivationEpoch,
      };
    }
    const status = await window.gpq.connectMediaRelay({
      roomId: room.roomId,
      accessToken: room.accessToken,
      clientId: [...clientBytes].map((value) => value.toString(16).padStart(2, '0')).join(''),
      relays: group.mediaRelays,
      maximumLayer: this.receiveMaximumLayer,
      ...(privacy ? { privacy } : {}),
    });
    clientBytes.fill(0);
    this.state = {
      ...this.state,
      relay: status.primary || '',
      receiveLayer: this.receiveMaximumLayer,
      privacyMode: privacy ? 'fixed-batch' : 'off',
      relayMode: privacy?.relayMode || 'off',
      batchSlots: privacy?.batchSlots || 0,
      recordBytes: privacy?.recordBytes || 0,
      intervalMs: privacy?.intervalMs || 0,
    };
  }

  deferSenderKey(group, event) {
    const id = String(event?.id || '');
    if (!id || Number(event.expiresAt || 0) <= Date.now() || Number(event.keyVersion) !== Number(group?.mailboxKeyVersion || 1)) return;
    this.deferredSenderKeys.set(id, { groupId: group.id, event });
    while (this.deferredSenderKeys.size > 128) this.deferredSenderKeys.delete(this.deferredSenderKeys.keys().next().value);
  }

  async installDeferredSenderKeys(group, callId) {
    for (const [id, item] of [...this.deferredSenderKeys.entries()]) {
      const event = item.event;
      if (Number(event.expiresAt || 0) <= Date.now()) {
        this.deferredSenderKeys.delete(id);
        continue;
      }
      if (item.groupId !== group.id || event.callId !== callId || Number(event.keyVersion) !== Number(group.mailboxKeyVersion || 1)) continue;
      const sender = normalizeFingerprint(event.senderFingerprint);
      this.deferredSenderKeys.delete(id);
      if (!sender || sender === this.localFingerprint() || !approvedMember(group, sender) || !this.markSeen(id)) continue;
      await this.installRemoteKey(sender, event);
    }
  }

  discardDeferredCall(groupId, callId) {
    for (const [id, item] of this.deferredSenderKeys) if (item.groupId === groupId && item.event?.callId === callId) this.deferredSenderKeys.delete(id);
  }

  async start(group, mode = 'voice') {
    if (this.state.state !== 'idle') throw new Error('A group call is already active');
    const local = this.requireGroup(group);
    this.group = group;
    this.privacyProfileState = this.privacyProfile((group.members || []).filter((member) => member.approved).length || 2);
    this.mediaTypes = [supportedMime('audio'), supportedMime('video')];
    this.sendMaximumLayer = qualityLayer(this.preferences());
    this.stableSince = Date.now();
    await this.prepareTags(group);
    await this.createLocalStream(mode === 'video' ? 'video' : 'voice');
    const callId = crypto.randomUUID();
    this.state = {
      ...idleState(),
      state: 'connecting',
      groupId: group.id,
      callId,
      mode: mode === 'video' ? 'video' : 'voice',
      hostFingerprint: local,
      participants: [local],
      camera: mode === 'video',
      keyVersion: Number(group.mailboxKeyVersion || 1),
      sendLayer: this.sendMaximumLayer,
    };
    this.emitState();
    await this.connectRelay(group, callId);
    await this.atPrivacyBoundary(async ({ epoch }) => {
      await this.publish({
        kind: 'group_call_invite',
        callId,
        mode: this.state.mode,
        keyVersion: this.state.keyVersion,
        transport: SECURE_RELAY_GROUP_TRANSPORT,
        mediaSuite: this.currentMediaSuite(),
        mediaTypes: this.mediaTypes,
        relaySetHash: await relaySetHash(group),
        ...this.privacyEventFields(epoch),
        expiresSeconds: 900,
      });
    });
    await this.rotateSenderKey(true);
    await this.startPrivacyScheduler();
    await this.publishPresence();
    await this.restartRecorders();
    this.startTimers();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return { ...this.state, participants: [...this.state.participants] };
  }

  async accept(group, invitation) {
    if (this.state.state !== 'idle') throw new Error('A group call is already active');
    const local = this.requireGroup(group);
    if (invitation?.transport !== SECURE_RELAY_GROUP_TRANSPORT || !invitation.callId || invitation.groupId !== group.id || Number(invitation.keyVersion) !== Number(group.mailboxKeyVersion || 1)) throw new Error('The scalable relay invitation is stale or invalid');
    this.group = group;
    this.privacyProfileState = this.privacyProfile((group.members || []).filter((member) => member.approved).length || 2);
    const expectedRelaySetHash = await relaySetHash(group);
    if (invitation.relaySetHash !== expectedRelaySetHash || invitation.mediaSuite !== this.currentMediaSuite() || !this.privacyProfileMatches(invitation)) throw new Error('The scalable relay invitation does not match the committed relay or privacy profile');
    const advertised = Array.isArray(invitation.mediaTypes) ? invitation.mediaTypes : [];
    const audioType = advertised.find((value) => String(value).startsWith('audio/')) || '';
    const videoType = advertised.find((value) => String(value).startsWith('video/')) || '';
    this.mediaTypes = [supportedMime('audio', audioType), supportedMime('video', videoType)];
    if (this.mediaTypes[0] !== audioType || this.mediaTypes[1] !== videoType) throw new Error('This client does not support the call audio or video codec');
    this.sendMaximumLayer = qualityLayer(this.preferences());
    this.stableSince = Date.now();
    await this.prepareTags(group);
    await this.createLocalStream(invitation.mode === 'video' ? 'video' : 'voice');
    this.state = {
      ...idleState(),
      state: 'connecting',
      groupId: group.id,
      callId: invitation.callId,
      mode: invitation.mode === 'video' ? 'video' : 'voice',
      hostFingerprint: normalizeFingerprint(invitation.senderFingerprint),
      participants: [local],
      camera: invitation.mode === 'video',
      keyVersion: Number(group.mailboxKeyVersion || 1),
      sendLayer: this.sendMaximumLayer,
    };
    this.options.onIncoming?.(null);
    this.emitState();
    await this.installDeferredSenderKeys(group, invitation.callId);
    await this.connectRelay(group, invitation.callId);
    await this.atPrivacyBoundary(async () => {});
    await this.rotateSenderKey(true);
    await this.startPrivacyScheduler();
    await this.publishPresence();
    await this.restartRecorders();
    this.startTimers();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return { ...this.state, participants: [...this.state.participants] };
  }

  async decline(group, invitation) {
    if (!group?.id || !invitation?.callId) return;
    this.group = group;
    this.privacyProfileState = this.privacyProfile((group.members || []).filter((member) => member.approved).length || 2);
    if (!this.privacyProfileMatches(invitation)) throw new Error('The declined call has a mismatched high-privacy relay profile');
    await this.atPrivacyBoundary(async ({ epoch }) => await this.options.publish?.(group, { kind: 'group_call_leave', callId: invitation.callId, transport: SECURE_RELAY_GROUP_TRANSPORT, ...this.privacyEventFields(epoch), expiresSeconds: 300 }));
    this.discardDeferredCall(group.id, invitation.callId);
    this.group = null;
    this.privacyProfileState = null;
    this.options.onIncoming?.(null);
  }

  async publish(event) {
    if (!this.group) throw new Error('The encrypted relay call has no active group');
    return await this.options.publish?.(this.group, event);
  }

  async publishPresence(aligned = false) {
    if (this.state.state === 'idle') return;
    const publish = async ({ epoch = 0 } = {}) => await this.publish({
      kind: 'group_call_presence',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: SECURE_RELAY_GROUP_TRANSPORT,
      mediaSuite: this.currentMediaSuite(),
      mediaTypes: this.mediaTypes,
      relaySetHash: await relaySetHash(this.group),
      relay: this.state.relay,
      ...this.privacyEventFields(epoch),
      expiresSeconds: 120,
    });
    if (aligned) await this.atPrivacyBoundary(publish);
    else await publish();
  }

  async rotateSenderKey(initial = false) {
    if (this.state.state === 'idle') return;
    this.senderKeyBytes?.fill(0);
    this.senderKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    this.senderKey = await importSenderKey(this.senderKeyBytes);
    this.senderKeyId = crypto.getRandomValues(new Uint32Array(1))[0] || 1;
    await this.publish({
      kind: 'group_media_sender_key',
      callId: this.state.callId,
      keyVersion: this.state.keyVersion,
      transport: SECURE_RELAY_GROUP_TRANSPORT,
      senderKeyId: this.senderKeyId,
      senderKey: bytesToBase64Url(this.senderKeyBytes),
      initial: Boolean(initial),
      expiresSeconds: 240,
    });
    if (!initial) await this.restartRecorders();
  }

  startTimers() {
    clearInterval(this.presenceTimer);
    clearInterval(this.rotationTimer);
    clearInterval(this.adaptationTimer);
    const presenceInterval = this.highPrivacyEnabled() ? Math.max(PRESENCE_INTERVAL_MS, this.privacyProfileState.lifecycleEpochMs) : PRESENCE_INTERVAL_MS;
    this.presenceTimer = setInterval(() => void this.publishPresence(true).catch((error) => this.fail(error)), presenceInterval);
    this.rotationTimer = setInterval(() => void this.atPrivacyBoundary(async () => await this.rotateSenderKey(false)).catch((error) => this.fail(error)), KEY_ROTATION_MS);
    this.adaptationTimer = setInterval(() => void this.adaptQuality().catch((error) => this.fail(error)), 4000);
  }

  async adaptQuality() {
    if (this.state.state === 'idle') return;
    const stats = await window.gpq.mediaRelayStats();
    const prior = this.lastRelayStats;
    this.lastRelayStats = stats;
    const dropped = prior ? Math.max(0, Number(stats.droppedPackets || 0) - Number(prior.droppedPackets || 0)) : 0;
    const failovers = prior ? Math.max(0, Number(stats.failovers || 0) - Number(prior.failovers || 0)) : 0;
    const previousLayer = this.sendMaximumLayer;
    let nextLayer = previousLayer;
    if (dropped > 0 || failovers > 0 || stats.state !== 'connected') {
      nextLayer = Math.max(0, previousLayer - 1);
      this.stableSince = Date.now();
    } else if (Date.now() - this.stableSince > 16000) {
      nextLayer = Math.min(qualityLayer(this.preferences()), previousLayer + 1);
      this.stableSince = Date.now();
    }
    const apply = async () => {
      this.sendMaximumLayer = nextLayer;
      this.state = { ...this.state, relay: stats.primary || this.state.relay, sendLayer: nextLayer };
      this.emitState();
      if (previousLayer !== nextLayer) {
        await this.restartVideoRecorders();
        await this.publishState();
      }
    };
    if (previousLayer !== nextLayer) await this.atPrivacyBoundary(apply);
    else await apply();
  }

  handleRelayStatus(status) {
    if (this.state.state === 'idle') return;
    this.state = { ...this.state, relay: status?.primary || this.state.relay };
    this.emitState();
  }

  async makeRecorder({ stream, kind, layer, bitrate, timeslice }) {
    const mediaKind = kind === 'audio' ? 'audio' : 'video';
    const preferred = this.mediaTypes.find((value) => String(value).startsWith(`${mediaKind}/`)) || '';
    const mime = supportedMime(mediaKind, preferred);
    const key = `${kind}:${layer}`;
    const streamId = crypto.randomUUID();
    let sequence = 0;
    let first = true;
    const options = { mimeType: mime };
    if (kind === 'audio') options.audioBitsPerSecond = this.preferences().callQuality === 'data-saver' ? 32000 : 56000;
    else options.videoBitsPerSecond = bitrate;
    const recorder = new MediaRecorder(stream, options);
    const generation = this.recorderGeneration;
    recorder.ondataavailable = (event) => {
      if (!event.data?.size || this.stopping || generation !== this.recorderGeneration) return;
      void event.data.arrayBuffer().then(async (buffer) => {
        const payload = new Uint8Array(buffer);
        const currentSequence = sequence++;
        const previous = kind === 'audio' ? this.previousAudio.get(key) || null : null;
        const metadata = {
          callId: this.state.callId,
          streamId,
          mime,
          kind,
          layer,
          start: first,
          final: false,
          redundantSequence: previous ? currentSequence - 1 : -1,
          durationMs: timeslice,
        };
        first = false;
        if (kind === 'audio') this.previousAudio.set(key, payload.slice());
        const clear = await packClear(metadata, payload, previous || new Uint8Array(0));
        const packet = await sealPacket({
          key: this.senderKey,
          keyId: this.senderKeyId,
          sequence: currentSequence,
          timestamp: Date.now() * 1000,
          tag: this.localTag,
          kind,
          layer,
          flags: metadata.start ? 1 : 0,
          clear,
        });
        const chain = this.sendChains.get(key) || Promise.resolve();
        const next = chain.then(() => this.sendMediaPacket(packet));
        this.sendChains.set(key, next.catch(() => {}));
        await next;
      }).catch((error) => this.fail(error));
    };
    recorder.onerror = (event) => this.fail(event.error || new Error('The media relay encoder failed'));
    recorder.start(timeslice);
    this.recorders.set(key, { recorder, stream, kind, layer });
  }

  async restartRecorders() {
    await this.stopRecorders();
    if (!this.localStream || !this.senderKey) return;
    this.recorderGeneration += 1;
    const audioTracks = this.localStream.getAudioTracks().filter((track) => track.readyState === 'live');
    if (audioTracks.length) await this.makeRecorder({ stream: new MediaStream(audioTracks), kind: 'audio', layer: 0, bitrate: 56000, timeslice: 100 });
    await this.startVideoRecorders();
  }

  async restartVideoRecorders() {
    for (const [key, entry] of [...this.recorders.entries()]) {
      if (entry.kind === 'audio') continue;
      try { if (entry.recorder.state !== 'inactive') entry.recorder.stop(); } catch {}
      stopStream(entry.stream);
      this.recorders.delete(key);
    }
    await this.startVideoRecorders();
  }

  async startVideoRecorders() {
    const track = this.localStream?.getVideoTracks().find((value) => value.readyState === 'live' && value.enabled);
    if (!track || !this.senderKey) return;
    const kind = this.state.screen ? 'screen' : 'video';
    const profiles = layerProfiles(kind, this.preferences()).filter((profile) => profile.layer <= this.sendMaximumLayer);
    for (const profile of profiles) {
      const clone = track.clone();
      clone.contentHint = kind === 'screen' && this.preferences().screenContentMode !== 'motion' ? 'detail' : 'motion';
      await clone.applyConstraints({ width: { ideal: profile.width }, height: { ideal: profile.height }, frameRate: { ideal: profile.frameRate, max: profile.frameRate } }).catch(() => {});
      await this.makeRecorder({ stream: new MediaStream([clone]), kind, layer: profile.layer, bitrate: profile.bitrate, timeslice: kind === 'screen' ? 300 : 240 });
    }
  }

  async stopRecorders() {
    this.recorderGeneration += 1;
    const entries = [...this.recorders.values()];
    this.recorders.clear();
    for (const entry of entries) {
      try { if (entry.recorder.state !== 'inactive') entry.recorder.stop(); } catch {}
      if (entry.kind !== 'audio') stopStream(entry.stream);
    }
    this.sendChains.clear();
    for (const value of this.previousAudio.values()) value.fill(0);
    this.previousAudio.clear();
  }

  entryFor(fingerprint) {
    const normalized = normalizeFingerprint(fingerprint);
    let entry = this.entries.get(normalized);
    if (!entry) {
      entry = { fingerprint: normalized, audio: null, video: new Map(), remoteState: {}, lastSeenAt: Date.now(), buffers: new Map(), loss: 0 };
      this.entries.set(normalized, entry);
    }
    return entry;
  }

  sinkFor(entry, metadata) {
    const kind = String(metadata.kind || 'audio');
    const layer = Math.max(0, Math.min(2, Number(metadata.layer || 0)));
    if (kind === 'audio') {
      if (!entry.audio || entry.audio.streamId !== metadata.streamId) {
        entry.audio?.sink?.destroy();
        const value = { streamId: metadata.streamId, mime: metadata.mime, url: '', kind, layer: 0, sink: null };
        value.sink = createMediaSink(metadata.mime, (url) => { value.url = url; this.emitStreams(); }, (error) => this.fail(error));
        entry.audio = value;
      }
      return entry.audio;
    }
    let value = entry.video.get(layer);
    if (!value || value.streamId !== metadata.streamId) {
      value?.sink?.destroy();
      value = { streamId: metadata.streamId, mime: metadata.mime, url: '', kind, layer, sink: null };
      value.sink = createMediaSink(metadata.mime, (url) => { value.url = url; this.emitStreams(); }, (error) => this.fail(error));
      entry.video.set(layer, value);
    }
    return value;
  }

  bufferFor(entry, frame) {
    const metadata = frame.metadata;
    const key = `${metadata.streamId}:${metadata.kind}:${metadata.layer}`;
    let buffer = entry.buffers.get(key);
    if (!buffer) {
      buffer = new JitterBuffer({
        delayMs: metadata.kind === 'audio' ? 100 : metadata.kind === 'screen' ? 260 : 180,
        maximum: metadata.kind === 'audio' ? 128 : 48,
        onDeliver: (delivered, concealed) => {
          const sink = this.sinkFor(entry, delivered.metadata);
          if (delivered.payload?.length) sink.sink.append(delivered.payload);
          if (delivered.metadata.final) sink.sink.finish();
          if (concealed) entry.loss += 1;
        },
        onLoss: () => {
          entry.loss += 1;
          this.state = { ...this.state, packetLoss: this.state.packetLoss + 1 };
          if (metadata.kind !== 'audio') void this.sendKeyframeRequest(entry.fingerprint, metadata.kind, metadata.layer).catch(() => {});
        },
      });
      entry.buffers.set(key, buffer);
    }
    return buffer;
  }

  async privacyTagMembers(identifierEpoch) {
    const cacheKey = Number(identifierEpoch || 0);
    let tags = this.privacyTagCache.get(cacheKey);
    if (tags) return tags;
    tags = new Map();
    for (const member of this.group?.members || []) {
      if (!member.approved || !member.fingerprint) continue;
      const tag = await deriveHighPrivacySenderTag(member.fingerprint, this.state.callId, cacheKey);
      tags.set(bytesToBase64Url(tag), normalizeFingerprint(member.fingerprint));
      tag.fill(0);
    }
    this.privacyTagCache.set(cacheKey, tags);
    while (this.privacyTagCache.size > 3) this.privacyTagCache.delete(this.privacyTagCache.keys().next().value);
    return tags;
  }

  async openPrivacyRecord(fingerprint, record) {
    const order = [...(this.remoteKeyOrder.get(fingerprint) || [])].reverse();
    for (const keyId of order) {
      const key = this.remoteKeys.get(`${fingerprint}:${keyId}`);
      if (!key) continue;
      try {
        return await openHighPrivacyRelayRecord(record, key);
      } catch {}
    }
    return null;
  }

  queuePendingPrivacyRecord(fingerprint, record) {
    if (!(record instanceof Uint8Array) || record.length !== this.privacyProfileState?.recordBytes) return;
    while (this.pendingPrivacyRecords.length >= 256) this.pendingPrivacyRecords.shift()?.record?.fill(0);
    this.pendingPrivacyRecords.push({ fingerprint, record: record.slice(), receivedAt: Date.now() });
  }

  async handlePrivacyRecord(record) {
    if (await isAuthenticatedRelayCover(record, this.privacyCoverKey)) return;
    const header = parseHighPrivacyRelayRecordHeader(record, this.privacyProfileState.recordBytes);
    const tags = await this.privacyTagMembers(header.identifierEpoch);
    const fingerprint = tags.get(bytesToBase64Url(header.senderTag));
    if (!fingerprint || fingerprint === this.localFingerprint() || !approvedMember(this.group, fingerprint)) return;
    const opened = await this.openPrivacyRecord(fingerprint, record);
    if (!opened) {
      this.queuePendingPrivacyRecord(fingerprint, record);
      return;
    }
    if (opened.cover) return;
    const packet = this.privacyReassembler.accept(opened);
    if (packet) await this.handleInnerRelayPacket(packet);
  }

  async handleRelayPacket(packetValue) {
    if (this.state.state === 'idle') return;
    if (!this.highPrivacyEnabled()) {
      await this.handleInnerRelayPacket(packetValue);
      return;
    }
    const batch = decodeHighPrivacyRelayBatch(packetValue, {
      slots: this.privacyProfileState.batchSlots,
      recordBytes: this.privacyProfileState.recordBytes,
      intervalMs: this.privacyProfileState.intervalMs,
    });
    if (this.privacyProfileState.relayMode === 'split-trust' && batch.pass !== 2) throw new Error('The split-trust egress relay did not perform the second shuffle');
    if (this.privacyProfileState.relayMode === 'one-relay' && batch.pass !== 1) throw new Error('The one-relay batch has an invalid shuffle pass');
    for (const record of batch.records) await this.handlePrivacyRecord(record);
  }

  async handleInnerRelayPacket(packetValue) {
    const parsed = parseHeader(packetValue);
    const tagText = bytesToBase64Url(parsed.senderTag);
    const fingerprint = this.tagMembers.get(tagText);
    if (!fingerprint || fingerprint === this.localFingerprint() || !approvedMember(this.group, fingerprint)) return;
    const key = this.remoteKeys.get(`${fingerprint}:${parsed.keyId}`);
    if (!key) {
      this.queuePendingPacket({ fingerprint, parsed, receivedAt: Date.now() });
      return;
    }
    await this.openAndRoute(fingerprint, parsed, key);
  }


  queuePendingPacket(item) {
    const size = Number(item?.parsed?.packet?.byteLength || 0);
    if (!size || size > MAX_PENDING_BYTES) return;
    while (this.pendingPackets.length && (this.pendingPackets.length >= MAX_PENDING_PACKETS || this.pendingPacketBytes + size > MAX_PENDING_BYTES)) {
      const removed = this.pendingPackets.shift();
      this.pendingPacketBytes = Math.max(0, this.pendingPacketBytes - Number(removed?.parsed?.packet?.byteLength || 0));
    }
    this.pendingPackets.push(item);
    this.pendingPacketBytes += size;
  }

  async openAndRoute(fingerprint, parsed, key) {
    const opened = await openPacket(parsed, key);
    if (opened.metadata.callId !== this.state.callId || opened.metadata.kind !== parsed.kind || Number(opened.metadata.layer || 0) !== parsed.layer) return;
    if (parsed.kind === 'control') {
      const replayKey = `${fingerprint}:${parsed.keyId}`;
      const previous = this.controlSequences.get(replayKey);
      if (Number.isSafeInteger(previous) && parsed.sequence <= previous) return;
      this.controlSequences.set(replayKey, parsed.sequence);
      await this.handleControl(fingerprint, opened.payload);
      return;
    }
    const entry = this.entryFor(fingerprint);
    entry.lastSeenAt = Date.now();
    const frame = {
      sequence: parsed.sequence,
      metadata: opened.metadata,
      payload: opened.payload,
      redundancy: opened.redundancy,
      redundantSequence: Number(opened.metadata.redundantSequence),
    };
    this.bufferFor(entry, frame).push(frame);
    this.refreshParticipants();
  }

  async installRemoteKey(fingerprint, event) {
    const bytes = base64UrlToBytes(event.senderKey || '');
    if (bytes.length !== 32) {
      bytes.fill(0);
      throw new Error('A group sender published an invalid media key');
    }
    const keyId = uint32(event.senderKeyId);
    const key = await importSenderKey(bytes);
    bytes.fill(0);
    this.remoteKeys.set(`${fingerprint}:${keyId}`, key);
    const order = [...(this.remoteKeyOrder.get(fingerprint) || []).filter((value) => value !== keyId), keyId];
    while (order.length > 2) {
      const expired = order.shift();
      this.remoteKeys.delete(`${fingerprint}:${expired}`);
      this.controlSequences.delete(`${fingerprint}:${expired}`);
    }
    this.remoteKeyOrder.set(fingerprint, order);
    const pending = this.pendingPackets.splice(0);
    this.pendingPacketBytes = 0;
    for (const item of pending) {
      if (item.fingerprint === fingerprint && item.parsed.keyId === keyId) await this.openAndRoute(fingerprint, item.parsed, key).catch(() => {});
      else if (Date.now() - item.receivedAt < PENDING_PACKET_TTL_MS) this.queuePendingPacket(item);
    }
    const pendingPrivacy = this.pendingPrivacyRecords.splice(0);
    for (const item of pendingPrivacy) {
      if (Date.now() - item.receivedAt >= PENDING_PACKET_TTL_MS) {
        item.record.fill(0);
        continue;
      }
      if (item.fingerprint !== fingerprint) {
        this.pendingPrivacyRecords.push(item);
        continue;
      }
      const opened = await this.openPrivacyRecord(fingerprint, item.record).catch(() => null);
      item.record.fill(0);
      if (!opened || opened.cover) continue;
      const packet = this.privacyReassembler.accept(opened);
      if (packet) await this.handleInnerRelayPacket(packet).catch(() => {});
    }
  }

  async sendControl(value) {
    if (!this.senderKey || !this.localTag) return;
    const sequenceKey = 'control:0';
    const sequence = (this.sequences.get(sequenceKey) || 0) + 1;
    this.sequences.set(sequenceKey, sequence);
    const sentAt = Number(value?.sentAt || Date.now());
    const replayBytes = crypto.getRandomValues(new Uint8Array(16));
    const replayId = [...replayBytes].map((item) => item.toString(16).padStart(2, '0')).join('');
    replayBytes.fill(0);
    const payload = await encodeBrowserProtocolMessage('media_keyframe_request', { version: 1, type: 'keyframe_request', targetTag: String(value?.targetTag || ''), kind: String(value?.kind || ''), layer: Math.max(0, Math.min(2, Number(value?.layer || 0))), sentAt, sequence, expiresAt: sentAt + 15000, replayId });
    const clear = await packClear({ callId: this.state.callId, kind: 'control', layer: 0, streamId: 'control', redundantSequence: -1 }, payload, new Uint8Array(0));
    const packet = await sealPacket({ key: this.senderKey, keyId: this.senderKeyId, sequence, timestamp: Date.now() * 1000, tag: this.localTag, kind: 'control', layer: 0, flags: 0, clear });
    await this.sendMediaPacket(packet);
  }

  async sendKeyframeRequest(fingerprint, kind, layer) {
    const tag = await senderTag(fingerprint);
    await this.sendControl({ type: 'keyframe_request', targetTag: bytesToBase64Url(tag), kind, layer, sentAt: Date.now() });
  }

  async handleControl(_fingerprint, payload) {
    let value;
    try { value = (await decodeBrowserProtocolMessage('media_keyframe_request', payload)).body; } catch { return; }
    if (value.type !== 'keyframe_request' || !this.localTag) return;
    let target;
    try { target = base64UrlToBytes(value.targetTag || ''); } catch { return; }
    if (!equalBytes(target, this.localTag)) return;
    this.forceKeyframe = true;
    await this.restartVideoRecorders();
    this.forceKeyframe = false;
  }

  refreshParticipants() {
    const now = Date.now();
    for (const [fingerprint, entry] of this.entries) {
      if (now - entry.lastSeenAt > 45000) {
        entry.audio?.sink?.destroy();
        for (const value of entry.video.values()) value.sink?.destroy();
        for (const buffer of entry.buffers.values()) buffer.close();
        this.entries.delete(fingerprint);
      }
    }
    this.state = { ...this.state, participants: [this.localFingerprint(), ...[...this.entries.keys()]] };
    this.emitStreams();
    this.emitState();
  }

  async publishState(epoch = 0) {
    if (this.state.state === 'idle') return;
    await this.publish({ kind: 'group_call_state', callId: this.state.callId, transport: SECURE_RELAY_GROUP_TRANSPORT, muted: this.state.muted, camera: this.state.camera, screen: this.state.screen, relay: this.state.relay, sendLayer: this.sendMaximumLayer, ...this.privacyEventFields(epoch), expiresSeconds: 180 });
  }

  async toggleMute() {
    if (this.state.state === 'idle') return;
    await this.atPrivacyBoundary(async ({ epoch }) => {
      const muted = !this.state.muted;
      this.localStream?.getAudioTracks().forEach((track) => { track.enabled = !muted; });
      this.state = { ...this.state, muted };
      this.emitState();
      await this.publishState(epoch);
    });
  }

  async toggleCamera() {
    if (this.state.state === 'idle' || this.state.screen) return;
    let preparedStream = null;
    if (!this.state.camera) {
      const preferences = this.preferences();
      preparedStream = await navigator.mediaDevices.getUserMedia({ video: preferences.videoinput ? { deviceId: { exact: preferences.videoinput } } : true });
      const track = preparedStream.getVideoTracks()[0];
      if (!track) {
        stopStream(preparedStream);
        throw new Error('The selected camera did not provide video');
      }
      track.contentHint = 'motion';
    }
    await this.atPrivacyBoundary(async ({ epoch }) => {
      if (this.state.camera) {
        this.localStream?.getVideoTracks().forEach((track) => { track.enabled = false; });
        this.localStream = new MediaStream(this.localStream?.getAudioTracks() || []);
        this.state = { ...this.state, camera: false };
      } else {
        stopStream(this.cameraStream);
        this.cameraStream = preparedStream;
        const track = preparedStream.getVideoTracks()[0];
        this.localStream = new MediaStream([...(this.microphoneStream?.getAudioTracks() || []), track]);
        this.state = { ...this.state, camera: true };
      }
      this.options.onLocalStream?.(this.localStream);
      this.emitState();
      await this.restartRecorders();
      await this.publishState(epoch);
    });
  }

  async shareScreenSource(sourceId) {
    if (this.state.state === 'idle') return;
    const preferences = this.preferences();
    const stream = await captureDesktopSource(sourceId, preferences);
    const video = stream.getVideoTracks()[0];
    if (!video) {
      stopStream(stream);
      throw new Error('The selected source did not provide a screen track');
    }
    video.contentHint = preferences.screenContentMode === 'motion' ? 'motion' : 'detail';
    let audio = this.microphoneStream?.getAudioTracks()[0] || stream.getAudioTracks()[0] || null;
    const system = stream.getAudioTracks()[0];
    const microphone = this.microphoneStream?.getAudioTracks()[0];
    let audioContext = null;
    let mixedAudioStream = null;
    if (system && microphone) {
      audioContext = new AudioContext();
      const destination = audioContext.createMediaStreamDestination();
      audioContext.createMediaStreamSource(new MediaStream([system])).connect(destination);
      audioContext.createMediaStreamSource(new MediaStream([microphone])).connect(destination);
      mixedAudioStream = destination.stream;
      audio = destination.stream.getAudioTracks()[0] || audio;
    }
    await this.atPrivacyBoundary(async ({ epoch }) => {
      await releaseDesktopCapture(this.screenStream);
      stopStream(this.screenStream);
      try { await this.audioContext?.close(); } catch {}
      stopStream(this.mixedAudioStream);
      this.screenStream = stream;
      this.audioContext = audioContext;
      this.mixedAudioStream = mixedAudioStream;
      this.localStream = new MediaStream([...(audio ? [audio] : []), video]);
      this.state = { ...this.state, screen: true, camera: false };
      this.options.onLocalStream?.(this.localStream);
      this.emitState();
      await this.restartRecorders();
      await this.publishState(epoch);
      video.onended = () => void this.stopScreenShare().catch((error) => this.fail(error));
    });
  }

  async stopScreenShare() {
    if (this.state.state === 'idle' || !this.state.screen) return;
    await this.atPrivacyBoundary(async ({ epoch }) => {
      this.screenStream?.getVideoTracks().forEach((track) => { track.onended = null; });
      await releaseDesktopCapture(this.screenStream);
      stopStream(this.screenStream);
      this.screenStream = null;
      try { await this.audioContext?.close(); } catch {}
      this.audioContext = null;
      stopStream(this.mixedAudioStream);
      this.mixedAudioStream = null;
      const camera = this.cameraStream?.getVideoTracks().find((track) => track.readyState === 'live' && track.enabled) || null;
      const microphone = this.microphoneStream?.getAudioTracks().find((track) => track.readyState === 'live') || null;
      this.localStream = new MediaStream([...(microphone ? [microphone] : []), ...(camera ? [camera] : [])]);
      this.state = { ...this.state, screen: false, camera: Boolean(camera) };
      this.options.onLocalStream?.(this.localStream);
      this.emitState();
      await this.restartRecorders();
      await this.publishState(epoch);
    });
  }

  async handleEvents(group, events = []) {
    const local = this.localFingerprint();
    if (!local || !group?.id) return;
    if (this.state.state !== 'idle' && this.state.groupId === group.id && Number(group.mailboxKeyVersion || 1) !== this.state.keyVersion) {
      await this.stop(false);
      this.fail('Group membership changed, so old sender keys and relay access were destroyed');
    }
    for (const event of events) {
      if (event?.transport !== SECURE_RELAY_GROUP_TRANSPORT) continue;
      const sender = normalizeFingerprint(event.senderFingerprint);
      if (!sender || sender === local || !approvedMember(group, sender)) continue;
      if (event.kind === 'group_media_sender_key' && this.state.state === 'idle') {
        this.deferSenderKey(group, event);
        continue;
      }
      if (event.kind === 'group_media_sender_key' && (this.state.groupId !== group.id || event.callId !== this.state.callId)) continue;
      if (!this.markSeen(event.id)) continue;
      if (event.kind === 'group_call_invite') {
        if (this.state.state === 'idle' && Number(event.keyVersion) === Number(group.mailboxKeyVersion || 1)) this.options.onIncoming?.({ ...event, groupId: group.id, groupName: group.name });
        continue;
      }
      if (this.state.state === 'idle' || this.state.groupId !== group.id || event.callId !== this.state.callId) continue;
      if (event.kind === 'group_media_sender_key') {
        if (Number(event.keyVersion) === this.state.keyVersion) await this.installRemoteKey(sender, event);
        continue;
      }
      if (!this.privacyProfileMatches(event)) continue;
      const entry = this.entryFor(sender);
      entry.lastSeenAt = Date.now();
      if (event.kind === 'group_call_state') {
        entry.remoteState = { muted: Boolean(event.muted), camera: Boolean(event.camera), screen: Boolean(event.screen) };
        this.emitStreams();
      } else if (event.kind === 'group_call_presence') this.refreshParticipants();
      else if (event.kind === 'group_call_leave') {
        entry.audio?.sink?.destroy();
        for (const value of entry.video.values()) value.sink?.destroy();
        for (const buffer of entry.buffers.values()) buffer.close();
        this.entries.delete(sender);
        this.refreshParticipants();
      } else if (event.kind === 'group_call_end' && sender === this.state.hostFingerprint) await this.stop(false);
    }
  }

  async stop(publish = true) {
    if (this.stopping || this.state.state === 'idle') return;
    this.stopping = true;
    try {
      clearInterval(this.presenceTimer);
      clearInterval(this.rotationTimer);
      clearInterval(this.adaptationTimer);
      await this.stopRecorders();
      if (this.highPrivacyEnabled() && this.privacyScheduler) await this.privacyScheduler.finish(this.privacyProfileState.stopPaddingEpochs).catch(() => {});
      if (publish && this.group) {
        const kind = this.localFingerprint() === this.state.hostFingerprint ? 'group_call_end' : 'group_call_leave';
        await this.publish({ kind, callId: this.state.callId, transport: SECURE_RELAY_GROUP_TRANSPORT, ...this.privacyEventFields(), expiresSeconds: 300 }).catch(() => {});
      }
      await this.privacyScheduler?.destroy().catch(() => {});
      this.privacyScheduler = null;
      await window.gpq.disconnectMediaRelay().catch(() => {});
      for (const entry of this.entries.values()) {
        entry.audio?.sink?.destroy();
        for (const value of entry.video.values()) value.sink?.destroy();
        for (const buffer of entry.buffers.values()) buffer.close();
      }
      this.entries.clear();
      this.remoteKeys.clear();
      this.remoteKeyOrder.clear();
      this.controlSequences.clear();
      this.deferredSenderKeys.clear();
      this.pendingPackets.splice(0);
      this.pendingPacketBytes = 0;
      for (const item of this.pendingPrivacyRecords) item.record?.fill(0);
      this.pendingPrivacyRecords.splice(0);
      this.privacyReassembler.destroy();
      this.privacyTagCache.clear();
      this.privacyCoverKey?.fill(0);
      this.privacyCoverKey = null;
      this.privacyActivationEpoch = 0;
      this.senderKeyBytes?.fill(0);
      this.senderKeyBytes = null;
      this.senderKey = null;
      stopStream(this.localStream);
      stopStream(this.microphoneStream);
      if (this.cameraStream !== this.localStream) stopStream(this.cameraStream);
      await releaseDesktopCapture(this.screenStream);
      stopStream(this.screenStream);
      stopStream(this.mixedAudioStream);
      try { await this.audioContext?.close(); } catch {}
      this.audioContext = null;
      this.localStream = null;
      this.microphoneStream = null;
      this.cameraStream = null;
      this.screenStream = null;
      this.mixedAudioStream = null;
      this.group = null;
      this.mediaTypes = [];
      this.privacyProfileState = null;
      this.options.onLocalStream?.(null);
      this.options.onRemoteStreams?.([]);
      this.options.onIncoming?.(null);
      this.state = idleState();
      this.emitState();
    } finally {
      this.stopping = false;
    }
  }

  async destroy() {
    await this.stop(false);
    this.unsubscribePacket?.();
    this.unsubscribeStatus?.();
    this.unsubscribePacket = null;
    this.unsubscribeStatus = null;
  }
}

const secureRelayTestHooks = {
  JitterBuffer,
  deriveRelayRoom,
  importSenderKey,
  openPacket,
  packClear,
  parseHeader,
  sealPacket,
  unpackClear,
};

export { HIGH_PRIVACY_MEDIA_SUITE, SECURE_RELAY_GROUP_TRANSPORT, MEDIA_SUITE, secureRelayTestHooks };
