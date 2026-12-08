import { captureDesktopSource, releaseDesktopCapture } from './desktopCapture.js';
const RELAY_GROUP_TRANSPORT = 'nostr-dht-stream-v1';
const PRESENCE_INTERVAL_MS = 10000;
const POLL_INTERVAL_NOSTR_MS = 900;
const POLL_INTERVAL_DHT_MS = 3500;
const MAX_SEEN_EVENTS = 4096;
const AUDIO_TYPES = [
  'audio/webm;codecs=opus',
  'audio/webm',
  'audio/ogg;codecs=opus',
];
const VIDEO_AUDIO_TYPES = [
  'video/webm;codecs=vp8,opus',
  'video/webm;codecs=vp9,opus',
  'video/webm;codecs=vp8',
  'video/webm',
];
const VIDEO_TYPES = [
  'video/webm;codecs=vp8',
  'video/webm;codecs=vp9',
  'video/webm',
];

function normalizeFingerprint(value) {
  return String(value || '')
    .replace(/[^A-Fa-f0-9:-]/g, '')
    .toUpperCase()
    .slice(0, 256);
}

function stopStream(stream) {
  stream?.getTracks().forEach((track) => {
    try {
      track.stop();
    } catch {}
  });
}

function approvedMember(group, fingerprint) {
  const target = normalizeFingerprint(fingerprint);
  return (group?.members || []).some(
    (member) =>
      member.approved && normalizeFingerprint(member.fingerprint) === target,
  );
}

function bytesToBase64Url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.length, offset + 0x8000)),
    );
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlToBytes(value) {
  const normalized = String(value || '')
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const binary = atob(
    normalized + '='.repeat((4 - (normalized.length % 4)) % 4),
  );
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function supportedMediaTypes() {
  if (
    typeof MediaRecorder !== 'function' ||
    typeof MediaSource !== 'function'
  ) {
    return [];
  }
  return [
    ...new Set([...AUDIO_TYPES, ...VIDEO_AUDIO_TYPES, ...VIDEO_TYPES]),
  ].filter(
    (value) =>
      (!MediaRecorder.isTypeSupported ||
        MediaRecorder.isTypeSupported(value)) &&
      MediaSource.isTypeSupported(value),
  );
}

function selectMime(stream) {
  const hasVideo = stream
    ?.getVideoTracks()
    .some((track) => track.readyState === 'live');
  const hasAudio = stream
    ?.getAudioTracks()
    .some((track) => track.readyState === 'live');
  const candidates = hasVideo
    ? hasAudio
      ? VIDEO_AUDIO_TYPES
      : VIDEO_TYPES
    : AUDIO_TYPES;
  const selected = candidates.find(
    (value) =>
      (!MediaRecorder.isTypeSupported ||
        MediaRecorder.isTypeSupported(value)) &&
      MediaSource.isTypeSupported(value),
  );
  if (!selected)
    throw new Error('No supported Nostr/DHT media container is available');
  return selected;
}

function createMediaSink(mime, onUrl, onFailure) {
  if (typeof MediaSource !== 'function' || !MediaSource.isTypeSupported(mime))
    throw new Error(`Streaming playback does not support ${mime}`);
  const mediaSource = new MediaSource();
  const url = URL.createObjectURL(mediaSource);
  let sourceBuffer = null;
  let destroyed = false;
  let finalRequested = false;
  let pendingBytes = 0;
  const queue = [];
  onUrl(url);
  const fail = (error) => {
    if (!destroyed)
      onFailure(error instanceof Error ? error : new Error(String(error)));
  };
  const pump = () => {
    if (destroyed || !sourceBuffer || sourceBuffer.updating) return;
    try {
      if (sourceBuffer.buffered.length) {
        const start = sourceBuffer.buffered.start(0);
        const end = sourceBuffer.buffered.end(sourceBuffer.buffered.length - 1);
        if (end - start > 180) {
          sourceBuffer.remove(start, end - 120);
          return;
        }
      }
      const next = queue.shift();
      if (next) {
        pendingBytes -= next.byteLength;
        sourceBuffer.appendBuffer(next);
      } else if (finalRequested && mediaSource.readyState === 'open') {
        mediaSource.endOfStream();
      }
    } catch (error) {
      fail(error);
    }
  };
  mediaSource.addEventListener(
    'sourceopen',
    () => {
      if (destroyed) return;
      try {
        sourceBuffer = mediaSource.addSourceBuffer(mime);
        sourceBuffer.mode = 'sequence';
        sourceBuffer.addEventListener('updateend', pump);
        sourceBuffer.addEventListener('error', () =>
          fail(new Error('The relay SourceBuffer rejected a media fragment')),
        );
        pump();
      } catch (error) {
        fail(error);
      }
    },
    { once: true },
  );
  return {
    append(bytes) {
      if (
        destroyed ||
        finalRequested ||
        !(bytes instanceof Uint8Array) ||
        !bytes.byteLength
      )
        return;
      if (pendingBytes + bytes.byteLength > 32 * 1024 * 1024)
        throw new Error('Relay playback exceeded its bounded media queue');
      const copy = bytes.slice().buffer;
      queue.push(copy);
      pendingBytes += copy.byteLength;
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
      pendingBytes = 0;
      try {
        if (sourceBuffer && mediaSource.readyState === 'open')
          mediaSource.removeSourceBuffer(sourceBuffer);
      } catch {}
      try {
        if (mediaSource.readyState === 'open') mediaSource.endOfStream();
      } catch {}
      URL.revokeObjectURL(url);
    },
  };
}

function idleState() {
  return {
    state: 'idle',
    groupId: '',
    callId: '',
    mode: 'voice',
    transport: RELAY_GROUP_TRANSPORT,
    hostFingerprint: '',
    participants: [],
    muted: false,
    camera: false,
    screen: false,
    keyVersion: 0,
  };
}

function publicState(state) {
  return { ...state, participants: [...state.participants] };
}

export class RelayGroupMediaController {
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
    this.recorder = null;
    this.recorderFinished = null;
    this.recorderFinish = null;
    this.sendChain = Promise.resolve();
    this.sequence = -1;
    this.streamId = '';
    this.entries = new Map();
    this.seen = new Set();
    this.presenceTimer = null;
    this.pollTimer = null;
    this.polling = false;
    this.stopping = false;
  }

  localFingerprint() {
    return normalizeFingerprint(this.options.getLocalFingerprint?.());
  }

  preferences() {
    return this.options.getPreferences?.() || {};
  }

  emitState() {
    this.options.onState?.(publicState(this.state));
  }

  emitStreams() {
    this.options.onRemoteStreams?.(
      [...this.entries.values()]
        .filter((entry) => entry.url)
        .map((entry) => ({
          fingerprint: entry.fingerprint,
          stream: null,
          url: entry.url,
          mime: entry.mime,
          kind: entry.kind,
          muted: Boolean(entry.remoteState.muted),
          camera: Boolean(entry.remoteState.camera),
          screen: Boolean(entry.remoteState.screen),
          transport: RELAY_GROUP_TRANSPORT,
        })),
    );
  }

  fail(error) {
    this.options.onError?.(
      error instanceof Error
        ? error.message
        : String(error || 'Nostr/DHT group media failed'),
    );
  }

  markSeen(id) {
    if (!id || this.seen.has(id)) return false;
    this.seen.add(id);
    if (this.seen.size > MAX_SEEN_EVENTS)
      this.seen.delete(this.seen.values().next().value);
    return true;
  }

  transports() {
    const preferences = this.preferences();
    if ((preferences.nostrRelays || []).length) return ['nostr'];
    if (preferences.networkMode === 'direct') return ['dht'];
    throw new Error(
      'Nostr/DHT media needs a configured Nostr relay in Tor mode or a DHT route in direct mode',
    );
  }

  requireGroup(group) {
    const local = this.localFingerprint();
    if (
      !local ||
      !group?.id ||
      !group.mailboxSecret ||
      !approvedMember(group, local)
    )
      throw new Error('An approved encrypted group identity is required');
    const types = supportedMediaTypes();
    if (!types.length)
      throw new Error('This Electron runtime cannot stream relay group media');
    this.transports();
    return { local, types };
  }

  async createLocalStream(mode) {
    const preferences = this.preferences();
    const audio = preferences.audioinput
      ? {
          deviceId: { exact: preferences.audioinput },
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1,
        }
      : {
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
          channelCount: 1,
        };
    const video =
      mode === 'video'
        ? preferences.videoinput
          ? {
              deviceId: { exact: preferences.videoinput },
              width: { ideal: 960 },
              height: { ideal: 540 },
              frameRate: { ideal: 15, max: 24 },
            }
          : {
              width: { ideal: 960 },
              height: { ideal: 540 },
              frameRate: { ideal: 15, max: 24 },
            }
        : false;
    const stream = await navigator.mediaDevices.getUserMedia({ audio, video });
    stream.getVideoTracks().forEach((track) => {
      track.contentHint = 'motion';
    });
    this.microphoneStream = new MediaStream(stream.getAudioTracks());
    this.cameraStream = new MediaStream(stream.getVideoTracks());
    this.localStream = stream;
    this.options.onLocalStream?.(stream);
  }

  async start(group, mode = 'voice') {
    if (this.state.state !== 'idle')
      throw new Error('A group call is already active');
    const { local, types } = this.requireGroup(group);
    this.group = group;
    await this.createLocalStream(mode === 'video' ? 'video' : 'voice');
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: crypto.randomUUID(),
      mode: mode === 'video' ? 'video' : 'voice',
      transport: RELAY_GROUP_TRANSPORT,
      hostFingerprint: local,
      participants: [local],
      muted: false,
      camera: mode === 'video',
      screen: false,
      keyVersion: Number(group.mailboxKeyVersion || 1),
    };
    this.emitState();
    await this.publish({
      kind: 'group_call_invite',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: RELAY_GROUP_TRANSPORT,
      mediaSuite: 'GPQ-FullData/1-group-relay',
      mediaTypes: types,
      expiresSeconds: 900,
    });
    await this.publishPresence();
    await this.startRecorder();
    this.startPresence();
    this.startPolling();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return publicState(this.state);
  }

  async accept(group, invitation) {
    if (this.state.state !== 'idle')
      throw new Error('A group call is already active');
    const { local } = this.requireGroup(group);
    if (
      invitation?.transport !== RELAY_GROUP_TRANSPORT ||
      !invitation.callId ||
      invitation.groupId !== group.id ||
      Number(invitation.keyVersion) !== Number(group.mailboxKeyVersion || 1)
    )
      throw new Error('The Nostr/DHT group call invitation is stale or invalid');
    this.group = group;
    await this.createLocalStream(
      invitation.mode === 'video' ? 'video' : 'voice',
    );
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: invitation.callId,
      mode: invitation.mode === 'video' ? 'video' : 'voice',
      transport: RELAY_GROUP_TRANSPORT,
      hostFingerprint: normalizeFingerprint(invitation.senderFingerprint),
      participants: [local],
      muted: false,
      camera: invitation.mode === 'video',
      screen: false,
      keyVersion: Number(group.mailboxKeyVersion || 1),
    };
    this.options.onIncoming?.(null);
    this.emitState();
    await this.publishPresence();
    await this.startRecorder();
    this.startPresence();
    this.startPolling();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return publicState(this.state);
  }

  async decline(group, invitation) {
    if (!group?.id || !invitation?.callId) return;
    await this.options.publish?.(group, {
      kind: 'group_call_leave',
      callId: invitation.callId,
      transport: RELAY_GROUP_TRANSPORT,
      expiresSeconds: 300,
    });
    this.options.onIncoming?.(null);
  }

  async publish(event) {
    if (!this.group) throw new Error('The relay group call has no active group');
    return await this.options.publish?.(this.group, event);
  }

  async publishPresence() {
    if (this.state.state === 'idle') return;
    await this.publish({
      kind: 'group_call_presence',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: RELAY_GROUP_TRANSPORT,
      mediaSuite: 'GPQ-FullData/1-group-relay',
      mediaTypes: supportedMediaTypes(),
      expiresSeconds: 120,
    });
  }

  startPresence() {
    clearInterval(this.presenceTimer);
    this.presenceTimer = setInterval(() => {
      if (this.state.state !== 'idle')
        void this.publishPresence().catch((error) => this.fail(error));
    }, PRESENCE_INTERVAL_MS);
  }

  entryFor(fingerprint) {
    const normalized = normalizeFingerprint(fingerprint);
    let entry = this.entries.get(normalized);
    if (!entry) {
      entry = {
        fingerprint: normalized,
        afterSequence: -1,
        sink: null,
        sinkKey: '',
        url: '',
        mime: '',
        kind: 'audio',
        remoteState: {},
        lastSeenAt: Date.now(),
      };
      this.entries.set(normalized, entry);
    }
    return entry;
  }

  startPolling() {
    clearInterval(this.pollTimer);
    const interval = (this.preferences().nostrRelays || []).length
      ? POLL_INTERVAL_NOSTR_MS
      : POLL_INTERVAL_DHT_MS;
    this.pollTimer = setInterval(() => void this.poll().catch((error) => this.fail(error)), interval);
    void this.poll().catch((error) => this.fail(error));
  }

  async poll() {
    if (this.polling || this.state.state === 'idle' || !this.group) return;
    this.polling = true;
    try {
      const local = this.localFingerprint();
      const remotes = (this.group.members || []).filter(
        (member) =>
          member.approved &&
          normalizeFingerprint(member.fingerprint) !== local &&
          member.fingerprint,
      );
      await Promise.allSettled(
        remotes.map(async (member) => {
          const fingerprint = normalizeFingerprint(member.fingerprint);
          const entry = this.entryFor(fingerprint);
          const result = await window.gpq.syncGroupDataFrames({
            groupId: this.group.id,
            groupSecret: this.group.mailboxSecret,
            groupRoutingSecret:
              this.group.mailboxRoutingSecret || this.group.mailboxSecret,
            localFingerprint: local,
            senderFingerprint: fingerprint,
            members: this.group.members || [],
            relays: this.preferences().nostrRelays || [],
            channelId: `${this.state.callId}:${fingerprint}`,
            afterSequence: entry.afterSequence,
            since: Date.now() - 5 * 60 * 1000,
            fanout: this.group.multicastFanout || 3,
            reseed: true,
          });
          for (const frame of result.frames || []) this.handleFrame(entry, frame);
        }),
      );
      const now = Date.now();
      for (const entry of this.entries.values()) {
        if (now - entry.lastSeenAt > 45000) {
          entry.sink?.destroy();
          this.entries.delete(entry.fingerprint);
        }
      }
      this.state = {
        ...this.state,
        participants: [
          local,
          ...[...this.entries.values()]
            .filter((entry) => now - entry.lastSeenAt <= 45000)
            .map((entry) => entry.fingerprint),
        ],
      };
      this.emitStreams();
      this.emitState();
    } finally {
      this.polling = false;
    }
  }

  handleFrame(entry, frame) {
    if (!Number.isSafeInteger(Number(frame.sequence))) return;
    const sequence = Number(frame.sequence);
    if (sequence <= entry.afterSequence) return;
    entry.afterSequence = sequence;
    entry.lastSeenAt = Date.now();
    const metadata = frame.metadata || {};
    if (metadata.callId !== this.state.callId) return;
    const key = `${metadata.callId}:${metadata.streamId}:${metadata.kind}`;
    if (metadata.start) {
      entry.sink?.destroy();
      entry.url = '';
      entry.sinkKey = key;
      entry.mime = String(metadata.mime || '');
      entry.kind = String(metadata.kind || 'audio');
      entry.sink = createMediaSink(
        entry.mime,
        (url) => {
          entry.url = url;
          this.emitStreams();
        },
        (error) => this.fail(error),
      );
    }
    if (!entry.sink || entry.sinkKey !== key) return;
    const bytes = base64UrlToBytes(frame.payloadBase64 || '');
    if (bytes.byteLength) entry.sink.append(bytes);
    if (metadata.final || frame.final) entry.sink.finish();
  }

  async startRecorder() {
    if (!this.localStream || this.state.state === 'idle') return;
    await this.stopRecorder();
    const mime = selectMime(this.localStream);
    const kind = this.state.screen
      ? 'screen'
      : this.localStream.getVideoTracks().length
        ? 'video'
        : 'audio';
    const options = { mimeType: mime };
    if (kind === 'audio')
      options.audioBitsPerSecond =
        this.preferences().callQuality === 'data-saver' ? 32000 : 56000;
    else {
      options.audioBitsPerSecond = 48000;
      options.videoBitsPerSecond =
        this.preferences().callQuality === 'data-saver'
          ? 300000
          : this.preferences().callQuality === 'high'
            ? 900000
            : 550000;
    }
    this.streamId = crypto.randomUUID();
    this.sequence = -1;
    this.sendChain = Promise.resolve();
    const recorder = new MediaRecorder(this.localStream, options);
    this.recorder = recorder;
    let resolveFinished;
    this.recorderFinished = new Promise((resolve) => {
      resolveFinished = resolve;
    });
    this.recorderFinish = resolveFinished;
    const send = (bytes, start = false, final = false) => {
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
      this.sequence += 1;
      const sequence = this.sequence;
      const metadata = {
        callId: this.state.callId,
        streamId: this.streamId,
        kind,
        mime,
        start,
        final,
      };
      this.sendChain = this.sendChain.then(() =>
        window.gpq.publishGroupDataFrame({
          groupId: this.group.id,
          groupSecret: this.group.mailboxSecret,
          groupRoutingSecret:
            this.group.mailboxRoutingSecret || this.group.mailboxSecret,
          localFingerprint: this.localFingerprint(),
          relays: this.preferences().nostrRelays || [],
          transports: this.transports(),
          members: this.group.members || [],
          fanout: this.group.multicastFanout || 3,
          channelId: `${this.state.callId}:${this.localFingerprint()}`,
          sequence,
          payloadBase64: bytesToBase64Url(data),
          metadata,
          final,
          expiresSeconds: 300,
        }),
      );
      return this.sendChain;
    };
    await send(new Uint8Array(0), true, false);
    recorder.ondataavailable = (event) => {
      if (!event.data?.size || this.stopping) return;
      void event.data
        .arrayBuffer()
        .then((buffer) => {
          const bytes = new Uint8Array(buffer);
          const frameBytes = this.transports().includes('dht')
            ? 48 * 1024
            : 160 * 1024;
          for (let offset = 0; offset < bytes.length; offset += frameBytes) {
            void send(
              bytes.subarray(
                offset,
                Math.min(bytes.length, offset + frameBytes),
              ),
            ).catch((error) => this.fail(error));
          }
        })
        .catch((error) => this.fail(error));
    };
    recorder.onerror = (event) =>
      this.fail(event.error || new Error('Relay MediaRecorder failed'));
    recorder.onstop = () => {
      void send(new Uint8Array(0), false, true)
        .catch(() => {})
        .finally(() => resolveFinished?.());
    };
    recorder.start((this.preferences().nostrRelays || []).length ? 750 : 2500);
  }

  async stopRecorder() {
    const recorder = this.recorder;
    if (!recorder) return;
    this.recorder = null;
    try {
      if (recorder.state !== 'inactive') recorder.stop();
      else this.recorderFinish?.();
    } catch {
      this.recorderFinish?.();
    }
    await Promise.race([
      this.recorderFinished || Promise.resolve(),
      new Promise((resolve) => setTimeout(resolve, 3000)),
    ]);
    this.recorderFinished = null;
    this.recorderFinish = null;
  }

  async restartRecorder() {
    if (this.state.state !== 'idle') await this.startRecorder();
  }

  async publishState() {
    if (this.state.state === 'idle') return;
    await this.publish({
      kind: 'group_call_state',
      callId: this.state.callId,
      transport: RELAY_GROUP_TRANSPORT,
      muted: this.state.muted,
      camera: this.state.camera,
      screen: this.state.screen,
      expiresSeconds: 180,
    });
  }

  async toggleMute() {
    if (this.state.state === 'idle') return;
    const muted = !this.state.muted;
    this.localStream?.getAudioTracks().forEach((track) => {
      track.enabled = !muted;
    });
    this.state = { ...this.state, muted };
    this.emitState();
    await this.publishState();
  }

  async toggleCamera() {
    if (this.state.state === 'idle' || this.state.screen) return;
    if (this.state.camera) {
      this.localStream?.getVideoTracks().forEach((track) => {
        track.enabled = false;
      });
      this.localStream = new MediaStream(
        this.localStream?.getAudioTracks() || [],
      );
      this.state = { ...this.state, camera: false };
    } else {
      const preferences = this.preferences();
      const stream = await navigator.mediaDevices.getUserMedia({
        video: preferences.videoinput
          ? { deviceId: { exact: preferences.videoinput } }
          : true,
      });
      stopStream(this.cameraStream);
      this.cameraStream = stream;
      const track = stream.getVideoTracks()[0];
      if (!track) throw new Error('The selected camera did not provide video');
      track.contentHint = 'motion';
      this.localStream = new MediaStream([
        ...(this.microphoneStream?.getAudioTracks() || []),
        track,
      ]);
      this.state = { ...this.state, camera: true };
    }
    this.options.onLocalStream?.(this.localStream);
    this.emitState();
    await this.restartRecorder();
    await this.publishState();
  }

  async shareScreenSource(sourceId) {
    if (this.state.state === 'idle') return;
    const preferences = this.preferences();
    const stream = await captureDesktopSource(sourceId, {
      ...preferences,
      screenFrameRate: preferences.screenFrameRate || 30,
    });
    const video = stream.getVideoTracks()[0];
    if (!video) {
      stopStream(stream);
      throw new Error('The selected source did not provide a screen track');
    }
    video.contentHint =
      preferences.screenContentMode === 'motion' ? 'motion' : 'detail';
    await releaseDesktopCapture(this.screenStream);
    stopStream(this.screenStream);
    this.screenStream = stream;
    let audio =
      this.microphoneStream?.getAudioTracks()[0] ||
      stream.getAudioTracks()[0] ||
      null;
    const system = stream.getAudioTracks()[0];
    const microphone = this.microphoneStream?.getAudioTracks()[0];
    if (system && microphone) {
      this.audioContext = new AudioContext();
      const destination = this.audioContext.createMediaStreamDestination();
      this.audioContext
        .createMediaStreamSource(new MediaStream([system]))
        .connect(destination);
      this.audioContext
        .createMediaStreamSource(new MediaStream([microphone]))
        .connect(destination);
      this.mixedAudioStream = destination.stream;
      audio = destination.stream.getAudioTracks()[0] || audio;
    }
    this.localStream = new MediaStream([...(audio ? [audio] : []), video]);
    this.state = { ...this.state, screen: true, camera: false };
    this.options.onLocalStream?.(this.localStream);
    this.emitState();
    await this.restartRecorder();
    await this.publishState();
    video.onended = () =>
      void this.stopScreenShare().catch((error) => this.fail(error));
  }

  async stopScreenShare() {
    if (this.state.state === 'idle' || !this.state.screen) return;
    this.screenStream?.getVideoTracks().forEach((track) => {
      track.onended = null;
    });
    await releaseDesktopCapture(this.screenStream);
    stopStream(this.screenStream);
    this.screenStream = null;
    try {
      await this.audioContext?.close();
    } catch {}
    this.audioContext = null;
    stopStream(this.mixedAudioStream);
    this.mixedAudioStream = null;
    const camera =
      this.cameraStream
        ?.getVideoTracks()
        .find((track) => track.readyState === 'live' && track.enabled) || null;
    const microphone =
      this.microphoneStream
        ?.getAudioTracks()
        .find((track) => track.readyState === 'live') || null;
    this.localStream = new MediaStream([
      ...(microphone ? [microphone] : []),
      ...(camera ? [camera] : []),
    ]);
    this.state = { ...this.state, screen: false, camera: Boolean(camera) };
    this.options.onLocalStream?.(this.localStream);
    this.emitState();
    await this.restartRecorder();
    await this.publishState();
  }

  async handleEvents(group, events = []) {
    const local = this.localFingerprint();
    if (!local || !group?.id) return;
    if (
      this.state.state !== 'idle' &&
      this.state.groupId === group.id &&
      Number(group.mailboxKeyVersion || 1) !== this.state.keyVersion
    ) {
      await this.stop(false);
      this.fail('The group key changed, so the Nostr/DHT group call was closed');
    }
    for (const event of events) {
      if (
        event?.transport !== RELAY_GROUP_TRANSPORT ||
        !this.markSeen(event.id)
      )
        continue;
      const sender = normalizeFingerprint(event.senderFingerprint);
      if (!sender || sender === local || !approvedMember(group, sender))
        continue;
      if (event.kind === 'group_call_invite') {
        if (
          this.state.state === 'idle' &&
          Number(event.keyVersion) === Number(group.mailboxKeyVersion || 1)
        )
          this.options.onIncoming?.({
            ...event,
            groupId: group.id,
            groupName: group.name,
          });
        continue;
      }
      if (
        this.state.state === 'idle' ||
        this.state.groupId !== group.id ||
        event.callId !== this.state.callId
      )
        continue;
      const entry = this.entryFor(sender);
      entry.lastSeenAt = Date.now();
      if (event.kind === 'group_call_state') {
        entry.remoteState = {
          muted: Boolean(event.muted),
          camera: Boolean(event.camera),
          screen: Boolean(event.screen),
        };
        this.emitStreams();
      } else if (event.kind === 'group_call_leave') {
        entry.sink?.destroy();
        this.entries.delete(sender);
      } else if (
        event.kind === 'group_call_end' &&
        sender === this.state.hostFingerprint
      ) {
        await this.stop(false);
      }
    }
  }

  async stop(publish = true) {
    if (this.stopping || this.state.state === 'idle') return;
    this.stopping = true;
    try {
      if (publish && this.group) {
        const kind =
          this.localFingerprint() === this.state.hostFingerprint
            ? 'group_call_end'
            : 'group_call_leave';
        await this.publish({
          kind,
          callId: this.state.callId,
          transport: RELAY_GROUP_TRANSPORT,
          expiresSeconds: 300,
        }).catch(() => {});
      }
      clearInterval(this.presenceTimer);
      clearInterval(this.pollTimer);
      this.presenceTimer = null;
      this.pollTimer = null;
      await this.stopRecorder();
      for (const entry of this.entries.values()) entry.sink?.destroy();
      this.entries.clear();
      stopStream(this.localStream);
      stopStream(this.microphoneStream);
      if (this.cameraStream !== this.localStream) stopStream(this.cameraStream);
      await releaseDesktopCapture(this.screenStream);
      stopStream(this.screenStream);
      stopStream(this.mixedAudioStream);
      try {
        await this.audioContext?.close();
      } catch {}
      this.audioContext = null;
      this.localStream = null;
      this.microphoneStream = null;
      this.cameraStream = null;
      this.screenStream = null;
      this.mixedAudioStream = null;
      this.group = null;
      this.options.onLocalStream?.(null);
      this.options.onRemoteStreams?.([]);
      this.options.onIncoming?.(null);
      this.state = idleState();
      this.emitState();
    } finally {
      this.stopping = false;
    }
  }

  destroy() {
    return this.stop(false);
  }
}

export { RELAY_GROUP_TRANSPORT };
