import { captureDesktopSource, releaseDesktopCapture } from './desktopCapture.js';
import { invokeNativeCommand } from './ipc/nativeCommandBindings.js';
import {
  HighPrivacyMediaEpochQueue,
  PaddedLifecycleScheduler,
  estimateHighPrivacyGroupBandwidth,
  highPrivacyGroupProfile,
} from './highPrivacyGroupCall.js';

const requestNativeSession = (nativeSessionId, command, payload = {}) => invokeNativeCommand(window.gpq, command, payload, nativeSessionId);

const TOR_GROUP_TRANSPORT = 'tor-onion-mesh-v1';
const MAX_REMOTE_PEERS = 8;
const PRESENCE_INTERVAL_MS = 10000;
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

function bytesToBase64(value) {
  const bytes =
    value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.length, offset + 0x8000)),
    );
  }
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(String(value || ''));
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

function selectMime(stream, remoteTypes) {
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
  const remote = new Set(Array.isArray(remoteTypes) ? remoteTypes : []);
  const selected = candidates.find(
    (value) =>
      (!MediaRecorder.isTypeSupported ||
        MediaRecorder.isTypeSupported(value)) &&
      MediaSource.isTypeSupported(value) &&
      remote.has(value),
  );
  if (!selected) {
    throw new Error(
      'No mutually supported Tor group media format is available',
    );
  }
  return selected;
}

function createMediaSink(mime, onUrl, onFailure) {
  if (typeof MediaSource !== 'function' || !MediaSource.isTypeSupported(mime)) {
    throw new Error(`Streaming playback does not support ${mime}`);
  }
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
          fail(new Error('The Tor group SourceBuffer rejected a fragment')),
        );
        pump();
      } catch (error) {
        fail(error);
      }
    },
    { once: true },
  );
  return {
    url,
    append(bytes) {
      if (
        destroyed ||
        finalRequested ||
        !(bytes instanceof Uint8Array) ||
        !bytes.byteLength
      )
        return;
      if (pendingBytes + bytes.byteLength > 24 * 1024 * 1024) {
        throw new Error('Tor group playback exceeded its bounded media queue');
      }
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
        if (sourceBuffer && mediaSource.readyState === 'open') {
          mediaSource.removeSourceBuffer(sourceBuffer);
        }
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
    transport: TOR_GROUP_TRANSPORT,
    hostFingerprint: '',
    participants: [],
    muted: false,
    camera: false,
    screen: false,
    keyVersion: 0,
    highPrivacy: false,
    privacyEpoch: 0,
    recordBytes: 0,
    recordIntervalMs: 0,
    outgoingMbps: 0,
    incomingMbps: 0,
    senderEpochProtocol: '',
  };
}

function publicState(state) {
  return { ...state, participants: [...state.participants] };
}

export class TorGroupMediaController {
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
    this.entries = new Map();
    this.sessions = new Map();
    this.seen = new Set();
    this.presenceTimer = null;
    this.lifecycleScheduler = null;
    this.unsubscribe = window.gpq.onEvent((message) =>
      this.handleNativeEvent(message),
    );
    this.stopping = false;
  }

  localFingerprint() {
    return normalizeFingerprint(this.options.getLocalFingerprint?.());
  }

  preferences() {
    return this.options.getPreferences?.() || {};
  }

  onionStatus() {
    return this.options.getManagedOnion?.() || {};
  }

  privacyProfile() {
    return highPrivacyGroupProfile(this.preferences());
  }

  highPrivacyActive() {
    return this.privacyProfile().enabled;
  }

  wirePrivacyProfile() {
    const profile = this.privacyProfile();
    return {
      version: profile.version,
      recordBytes: profile.recordBytes,
      intervalMs: profile.intervalMs,
      lifecycleEpochMs: profile.lifecycleEpochMs,
      senderEpochProtocol: profile.senderEpochProtocol,
    };
  }

  privacyEventMatches(event) {
    const profile = this.privacyProfile();
    const remote = event?.privacyProfile;
    if (!profile.enabled) return !remote;
    return Boolean(
      remote &&
      Number(remote.version) === profile.version &&
      Number(remote.recordBytes) === profile.recordBytes &&
      Number(remote.intervalMs) === profile.intervalMs &&
      Number(remote.lifecycleEpochMs) === profile.lifecycleEpochMs &&
      remote.senderEpochProtocol === profile.senderEpochProtocol &&
      Number.isSafeInteger(Number(event.privacyEpoch)) &&
      Number(event.privacyEpoch) >= 0,
    );
  }

  ensureLifecycleScheduler() {
    const profile = this.privacyProfile();
    if (!profile.enabled) return null;
    if (!this.lifecycleScheduler)
      this.lifecycleScheduler = new PaddedLifecycleScheduler({
        epochMs: profile.lifecycleEpochMs,
      });
    return this.lifecycleScheduler;
  }

  async publishLifecycle(event, minimumEpochs = 1) {
    const scheduler = this.ensureLifecycleScheduler();
    if (!scheduler) return await this.publish(event);
    return await scheduler.schedule(
      async ({ epoch }) => {
        this.state = { ...this.state, privacyEpoch: epoch };
        this.emitState();
        return await this.publish({
          ...event,
          privacyEpoch: epoch,
          privacyProfile: this.wirePrivacyProfile(),
        });
      },
      minimumEpochs,
    );
  }

  async waitForProfileEpoch() {
    const scheduler = this.ensureLifecycleScheduler();
    if (!scheduler) return;
    await scheduler.schedule(async ({ epoch }) => {
      this.state = { ...this.state, privacyEpoch: epoch };
      this.emitState();
    });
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
          transport: TOR_GROUP_TRANSPORT,
        })),
    );
  }

  fail(error) {
    this.options.onError?.(
      error instanceof Error
        ? error.message
        : String(error || 'Tor group media failed'),
    );
  }

  markSeen(id) {
    if (!id || this.seen.has(id)) return false;
    this.seen.add(id);
    if (this.seen.size > MAX_SEEN_EVENTS)
      this.seen.delete(this.seen.values().next().value);
    return true;
  }

  requireTorGroup(group) {
    const local = this.localFingerprint();
    const onion = this.onionStatus();
    const preferences = this.preferences();
    const privacy = highPrivacyGroupProfile(preferences);
    if (preferences.networkMode !== 'tor')
      throw new Error('Tor group media requires Tor mode');
    if (preferences.trafficCamouflage === 'high-privacy' && !privacy.enabled)
      throw new Error('Explicit high-privacy group calls are not enabled');
    if (
      !local ||
      !group?.id ||
      !group.mailboxSecret ||
      !approvedMember(group, local)
    ) {
      throw new Error('An approved encrypted group identity is required');
    }
    if (
      !onion.active ||
      !/^[a-z2-7]{56}\.onion$/.test(String(onion.onionAddress || ''))
    ) {
      throw new Error(
        'Start the managed Tor onion service before using Tor group media',
      );
    }
    const mediaTypes = supportedMediaTypes();
    if (!mediaTypes.length)
      throw new Error('This Electron runtime cannot stream Tor group media');
    return { local, onion, mediaTypes, privacy };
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
              width: { ideal: 1280 },
              height: { ideal: 720 },
              frameRate: { ideal: 30, max: 60 },
            }
          : {
              width: { ideal: 1280 },
              height: { ideal: 720 },
              frameRate: { ideal: 30, max: 60 },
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
    const { local, mediaTypes, privacy } = this.requireTorGroup(group);
    this.group = group;
    await this.createLocalStream(mode === 'video' ? 'video' : 'voice');
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: crypto.randomUUID(),
      mode: mode === 'video' ? 'video' : 'voice',
      transport: TOR_GROUP_TRANSPORT,
      hostFingerprint: local,
      participants: [local],
      muted: false,
      camera: mode === 'video',
      screen: false,
      keyVersion: Number(group.mailboxKeyVersion || 1),
      highPrivacy: privacy.enabled,
      privacyEpoch: 0,
      recordBytes: privacy.enabled ? privacy.recordBytes : 0,
      recordIntervalMs: privacy.enabled ? privacy.intervalMs : 0,
      ...estimateHighPrivacyGroupBandwidth(this.preferences(), 1),
      senderEpochProtocol: privacy.enabled ? privacy.senderEpochProtocol : '',
    };
    this.emitState();
    await this.publishLifecycle({
      kind: 'group_call_invite',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: TOR_GROUP_TRANSPORT,
      mediaSuite: 'GPQ-AEAD/3-group-onion',
      mediaTypes,
      expiresSeconds: 900,
    });
    await this.publishPresence();
    this.startPresence();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return publicState(this.state);
  }

  async accept(group, invitation) {
    if (this.state.state !== 'idle')
      throw new Error('A group call is already active');
    const { local, privacy } = this.requireTorGroup(group);
    if (
      invitation?.transport !== TOR_GROUP_TRANSPORT ||
      !invitation.callId ||
      invitation.groupId !== group.id ||
      Number(invitation.keyVersion) !== Number(group.mailboxKeyVersion || 1)
    ) {
      throw new Error('The Tor group call invitation is stale or invalid');
    }
    if (privacy.enabled) {
      const remote = invitation.privacyProfile || {};
      if (
        remote.version !== privacy.version ||
        Number(remote.recordBytes) !== privacy.recordBytes ||
        Number(remote.intervalMs) !== privacy.intervalMs ||
        Number(remote.lifecycleEpochMs) !== privacy.lifecycleEpochMs ||
        remote.senderEpochProtocol !== privacy.senderEpochProtocol
      )
        throw new Error('The high-privacy group-call profile does not match');
    } else if (invitation.privacyProfile) {
      throw new Error('This invitation requires explicit high-privacy group calls');
    }
    this.group = group;
    await this.createLocalStream(
      invitation.mode === 'video' ? 'video' : 'voice',
    );
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: invitation.callId,
      mode: invitation.mode === 'video' ? 'video' : 'voice',
      transport: TOR_GROUP_TRANSPORT,
      hostFingerprint: normalizeFingerprint(invitation.senderFingerprint),
      participants: [local],
      muted: false,
      camera: invitation.mode === 'video',
      screen: false,
      keyVersion: Number(group.mailboxKeyVersion || 1),
      highPrivacy: privacy.enabled,
      privacyEpoch: Number(invitation.privacyEpoch || 0),
      recordBytes: privacy.enabled ? privacy.recordBytes : 0,
      recordIntervalMs: privacy.enabled ? privacy.intervalMs : 0,
      ...estimateHighPrivacyGroupBandwidth(this.preferences(), 1),
      senderEpochProtocol: privacy.enabled ? privacy.senderEpochProtocol : '',
    };
    this.options.onIncoming?.(null);
    this.emitState();
    await this.publishPresence();
    this.startPresence();
    await this.ensurePeer(
      this.state.hostFingerprint,
      invitation.mediaTypes || [],
    );
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return publicState(this.state);
  }

  async decline(group, invitation) {
    if (!group?.id || !invitation?.callId) return;
    const event = {
      kind: 'group_call_leave',
      callId: invitation.callId,
      transport: TOR_GROUP_TRANSPORT,
      expiresSeconds: 300,
    };
    const profile = this.privacyProfile();
    if (invitation.privacyProfile && profile.enabled && this.privacyEventMatches(invitation)) {
      const scheduler = new PaddedLifecycleScheduler({ epochMs: profile.lifecycleEpochMs });
      try {
        await scheduler.schedule(async ({ epoch }) => await this.options.publish?.(group, { ...event, privacyEpoch: epoch, privacyProfile: this.wirePrivacyProfile() }));
      } finally {
        await scheduler.close().catch(() => {});
      }
    } else {
      await this.options.publish?.(group, event);
    }
    this.options.onIncoming?.(null);
  }

  startPresence() {
    clearInterval(this.presenceTimer);
    this.presenceTimer = setInterval(() => {
      if (this.state.state !== 'idle')
        void this.publishPresence().catch((error) => this.fail(error));
    }, PRESENCE_INTERVAL_MS);
  }

  async publishPresence() {
    if (this.state.state === 'idle') return;
    await this.publishLifecycle({
      kind: 'group_call_presence',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: TOR_GROUP_TRANSPORT,
      mediaSuite: 'GPQ-AEAD/3-group-onion',
      mediaTypes: supportedMediaTypes(),
      expiresSeconds: 120,
    });
  }

  async publish(event) {
    if (!this.group) throw new Error('The Tor group call has no active group');
    return await this.options.publish?.(this.group, event);
  }

  newEntry(fingerprint, mediaTypes = []) {
    const entry = {
      fingerprint,
      mediaTypes: [...new Set(mediaTypes)].slice(0, 16),
      nativeSessionId: '',
      hosting: false,
      joining: false,
      verified: false,
      peerIdentityValid: false,
      recorder: null,
      recorderFinished: null,
      recorderFinish: null,
      sendChain: Promise.resolve(),
      privacyQueue: null,
      senderEpochVerified: !this.highPrivacyActive(),
      senderEpochCommitment: '',
      sink: null,
      sinkKey: '',
      url: '',
      mime: '',
      kind: 'audio',
      remoteState: {},
      closing: false,
    };
    this.entries.set(fingerprint, entry);
    return entry;
  }

  async ensurePeer(remoteValue, mediaTypes = []) {
    const remote = normalizeFingerprint(remoteValue);
    const local = this.localFingerprint();
    if (
      !remote ||
      remote === local ||
      !this.group ||
      !approvedMember(this.group, remote)
    )
      return null;
    let entry = this.entries.get(remote);
    if (!entry) {
      if (this.entries.size >= MAX_REMOTE_PEERS)
        throw new Error(
          'Tor group media supports at most nine active participants',
        );
      entry = this.newEntry(remote, mediaTypes);
    } else if (mediaTypes.length) {
      entry.mediaTypes = [...new Set(mediaTypes)].slice(0, 16);
    }
    if (
      local.localeCompare(remote) < 0 &&
      !entry.nativeSessionId &&
      !entry.hosting
    ) {
      await this.hostPair(entry);
    }
    return entry;
  }

  async createSession(entry) {
    const created = await window.gpq.createNativeSession({
      label: `Tor group ${this.group?.name || 'call'} · ${entry.fingerprint.slice(0, 16)}`,
      expectedFingerprint: entry.fingerprint,
    });
    entry.nativeSessionId = created.nativeSessionId;
    this.sessions.set(entry.nativeSessionId, entry);
    return created;
  }

  async hostPair(entry) {
    entry.hosting = true;
    try {
      await this.createSession(entry);
      const onion = this.onionStatus();
      const offer = await requestNativeSession(
        entry.nativeSessionId,
        'createOnionOffer',
        {
          onionAddress: onion.onionAddress,
          virtualPort: Number(
            onion.virtualPort || this.preferences().onionVirtualPort || 443,
          ),
          localPort: Number(
            onion.localPort || this.preferences().onionLocalPort || 17654,
          ),
        },
      );
      if (!String(offer.inviteCode || '').startsWith('GPQO2:'))
        throw new Error(
          'The Tor group route did not produce a multiplexed onion invitation',
        );
      await this.publishLifecycle({
        kind: 'group_call_signal',
        callId: this.state.callId,
        targetFingerprint: entry.fingerprint,
        signalType: 'onion-route',
        transport: TOR_GROUP_TRANSPORT,
        onionInvite: offer.inviteCode,
        mediaTypes: supportedMediaTypes(),
        expiresSeconds: 300,
      });
    } catch (error) {
      await this.closeEntry(entry, false);
      throw error;
    } finally {
      entry.hosting = false;
    }
  }

  async joinPair(entry, event) {
    if (entry.nativeSessionId || entry.joining) return;
    entry.joining = true;
    try {
      entry.mediaTypes = [...new Set(event.mediaTypes || [])].slice(0, 16);
      await this.createSession(entry);
      await requestNativeSession(
        entry.nativeSessionId,
        'joinOnion',
        {
          inviteCode: event.onionInvite,
        },
      );
    } catch (error) {
      await this.closeEntry(entry, false);
      throw error;
    } finally {
      entry.joining = false;
    }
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
      this.fail('The group key changed, so the Tor group call was closed');
    }
    for (const event of events) {
      if (event?.transport !== TOR_GROUP_TRANSPORT || !this.markSeen(event.id))
        continue;
      const sender = normalizeFingerprint(event.senderFingerprint);
      if (!sender || sender === local || !approvedMember(group, sender))
        continue;
      if (!this.privacyEventMatches(event)) continue;
      if (event.kind === 'group_call_invite') {
        if (
          this.state.state === 'idle' &&
          Number(event.keyVersion) === Number(group.mailboxKeyVersion || 1)
        ) {
          this.options.onIncoming?.({
            ...event,
            groupId: group.id,
            groupName: group.name,
          });
        }
        continue;
      }
      if (
        this.state.state === 'idle' ||
        this.state.groupId !== group.id ||
        event.callId !== this.state.callId
      )
        continue;
      if (event.kind === 'group_call_presence') {
        if (Number(event.keyVersion) === this.state.keyVersion)
          await this.ensurePeer(sender, event.mediaTypes || []);
      } else if (event.kind === 'group_call_signal') {
        if (
          normalizeFingerprint(event.targetFingerprint) !== local ||
          event.signalType !== 'onion-route'
        )
          continue;
        let entry =
          this.entries.get(sender) ||
          this.newEntry(sender, event.mediaTypes || []);
        if (local.localeCompare(sender) > 0) await this.joinPair(entry, event);
      } else if (event.kind === 'group_call_state') {
        const entry = this.entries.get(sender);
        if (entry) {
          entry.remoteState = {
            muted: Boolean(event.muted),
            camera: Boolean(event.camera),
            screen: Boolean(event.screen),
          };
          this.emitStreams();
        }
      } else if (event.kind === 'group_call_leave') {
        const entry = this.entries.get(sender);
        if (entry) await this.closeEntry(entry);
      } else if (
        event.kind === 'group_call_end' &&
        sender === this.state.hostFingerprint
      ) {
        await this.stop(false);
      }
    }
  }

  async handleNativeEvent(message = {}) {
    const payload = message.payload || {};
    const id = String(payload.nativeSessionId || '');
    if (!id) return;
    const entry = this.sessions.get(id);
    if (!entry || entry.closing) return;
    try {
      if (message.event === 'peerDeviceIdentity') {
        const fingerprint = normalizeFingerprint(payload.fingerprint);
        if (!payload.signatureValid || fingerprint !== entry.fingerprint) {
          throw new Error(
            'A Tor group peer presented the wrong signed device identity',
          );
        }
        entry.peerIdentityValid = true;
        const result = await requestNativeSession(
          id,
          'verifySafety',
          { verified: true },
        );
        if (result.readyToContinue) await this.activateEntry(entry);
      } else if (
        message.event === 'safetyVerification' ||
        message.event === 'peerSafetyVerification'
      ) {
        if (payload.readyToContinue && entry.peerIdentityValid)
          await this.activateEntry(entry);
      } else if (message.event === 'onionMediaChunk') {
        await this.handleMediaChunk(entry, payload);
      } else if (
        message.event === 'disconnected' ||
        message.event === 'nativeSessionClosed'
      ) {
        await this.closeEntry(entry, false);
      }
    } catch (error) {
      this.fail(error);
      await this.closeEntry(entry);
    }
  }

  async activateEntry(entry) {
    if (entry.verified || entry.closing || !entry.peerIdentityValid) return;
    entry.verified = true;
    await requestNativeSession(
      entry.nativeSessionId,
      'setCallActive',
      {
        active: true,
        callId: this.state.callId,
      },
    );
    if (!this.state.participants.includes(entry.fingerprint)) {
      this.state = {
        ...this.state,
        participants: [...this.state.participants, entry.fingerprint],
      };
      this.emitState();
    }
    if (this.highPrivacyActive()) await this.announceSenderEpoch(entry);
    await this.startRecorder(entry);
    const estimate = estimateHighPrivacyGroupBandwidth(
      this.preferences(),
      this.state.participants.length,
    );
    this.state = { ...this.state, ...estimate };
    await this.publishState();
  }

  async senderEpochCommitment(fingerprint) {
    if (!this.group?.mailboxSecret || !this.state.callId)
      throw new Error('The high-privacy sender epoch has no group key context');
    const result = await window.gpq.deriveGroupMediaMaterial({
      mode: 'sender-epoch',
      groupHandle: this.group.mailboxSecret,
      groupId: this.group.id,
      callId: this.state.callId,
      senderFingerprint: normalizeFingerprint(fingerprint),
      kind: 'control',
    });
    if (!/^[0-9a-f]{64}$/.test(String(result.roomId || '')))
      throw new Error('The native sender epoch commitment is invalid');
    return result.roomId;
  }

  async announceSenderEpoch(entry) {
    const commitment = await this.senderEpochCommitment(this.localFingerprint());
    const streamId = crypto.randomUUID();
    const body = new TextEncoder().encode(
      JSON.stringify({
        version: 1,
        type: 'sender_epoch',
        callId: this.state.callId,
        senderFingerprint: this.localFingerprint(),
        keyVersion: this.state.keyVersion,
        commitment,
        privacyEpoch: this.state.privacyEpoch,
      }),
    );
    const send = async (sequence, start, final, data) =>
      await requestNativeSession(entry.nativeSessionId, 'sendOnionMediaChunk', {
        callId: this.state.callId,
        streamId,
        kind: 'control',
        mime: 'application/gpq-group-media-control',
        sequence: String(sequence),
        start,
        final,
        dataBase64: bytesToBase64(data),
      });
    await send(0, true, false, new Uint8Array(0));
    await send(1, false, false, body);
    body.fill(0);
    await send(2, false, true, new Uint8Array(0));
    entry.senderEpochCommitment = commitment;
  }

  async handlePrivacyControl(entry, payload) {
    if (!this.highPrivacyActive() || !entry.verified) return;
    const key = `${payload.callId}:${payload.streamId}:control`;
    if (payload.start) {
      entry.controlKey = key;
      entry.controlBytes = [];
      entry.controlLength = 0;
      return;
    }
    if (entry.controlKey !== key) return;
    const bytes = base64ToBytes(payload.dataBase64 || '');
    if (bytes.byteLength) {
      if (entry.controlLength + bytes.byteLength > 4096)
        throw new Error('The high-privacy sender epoch control exceeded its bound');
      entry.controlBytes.push(bytes);
      entry.controlLength += bytes.byteLength;
    }
    if (!payload.final) return;
    const combined = new Uint8Array(entry.controlLength);
    let offset = 0;
    for (const part of entry.controlBytes) {
      combined.set(part, offset);
      offset += part.byteLength;
      part.fill(0);
    }
    entry.controlBytes = [];
    entry.controlLength = 0;
    entry.controlKey = '';
    let value;
    try {
      value = JSON.parse(new TextDecoder().decode(combined));
    } finally {
      combined.fill(0);
    }
    if (
      value?.version !== 1 ||
      value.type !== 'sender_epoch' ||
      value.callId !== this.state.callId ||
      normalizeFingerprint(value.senderFingerprint) !== entry.fingerprint ||
      Number(value.keyVersion) !== this.state.keyVersion ||
      !/^[0-9a-f]{64}$/.test(String(value.commitment || ''))
    )
      throw new Error('The high-privacy sender epoch control is invalid');
    const expected = await this.senderEpochCommitment(entry.fingerprint);
    if (expected !== value.commitment)
      throw new Error('The high-privacy sender epoch commitment did not authenticate');
    entry.senderEpochVerified = true;
    entry.senderEpochCommitment = expected;
  }

  async startRecorder(entry) {
    if (!entry.verified || !this.localStream) return;
    await this.stopRecorder(entry);
    const mime = selectMime(this.localStream, entry.mediaTypes);
    const kind = this.state.screen
      ? 'screen'
      : this.localStream.getVideoTracks().length
        ? 'video'
        : 'audio';
    const privacy = this.privacyProfile();
    const options = { mimeType: mime };
    if (kind === 'audio') {
      const requested = this.preferences().callQuality === 'data-saver' ? 48000 : 80000;
      options.audioBitsPerSecond = privacy.enabled
        ? Math.min(requested, Math.floor(privacy.logicalCapacityBitsPerSecond * 0.45))
        : requested;
    } else {
      options.audioBitsPerSecond = 64000;
      const requested =
        this.preferences().callQuality === 'data-saver'
          ? 550000
          : this.preferences().callQuality === 'high'
            ? 1800000
            : 1100000;
      options.videoBitsPerSecond = privacy.enabled
        ? Math.max(180000, Math.min(requested, Math.floor(privacy.logicalCapacityBitsPerSecond * 0.7)))
        : requested;
    }
    const recorder = new MediaRecorder(this.localStream, options);
    const streamId = crypto.randomUUID();
    let sequence = 0;
    let resolveFinished;
    entry.recorderFinished = new Promise((resolve) => {
      resolveFinished = resolve;
    });
    entry.recorderFinish = resolveFinished;
    entry.recorder = recorder;
    entry.sendChain = Promise.resolve();
    const sendWithSequence = (bytes, start, final, currentSequence) => {
      const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
      entry.sendChain = entry.sendChain.then(() =>
        requestNativeSession(entry.nativeSessionId, 'sendOnionMediaChunk', {
          callId: this.state.callId,
          streamId,
          kind,
          mime,
          sequence: String(currentSequence),
          start,
          final,
          dataBase64: bytesToBase64(data),
        }),
      );
      return entry.sendChain;
    };
    const send = (bytes, start = false, final = false) => {
      const currentSequence = start ? 0 : ++sequence;
      return sendWithSequence(bytes, start, final, currentSequence);
    };
    if (privacy.enabled) {
      entry.privacyQueue = new HighPrivacyMediaEpochQueue({
        send: sendWithSequence,
        intervalMs: privacy.intervalMs,
        maxFragmentBytes: privacy.payloadBytes,
        maxQueueBytes: Math.min(32 * 1024 * 1024, privacy.payloadBytes * 128),
        profileEpochRecords: Math.max(2, Math.round(privacy.lifecycleEpochMs / privacy.intervalMs)),
        onProfile: async (_profile, epoch) => {
          this.state = { ...this.state, privacyEpoch: Math.max(this.state.privacyEpoch, epoch) };
          this.emitState();
        },
      });
      await entry.privacyQueue.start({ callId: this.state.callId, streamId, kind, mime });
    } else {
      await send(new Uint8Array(0), true, false);
    }
    recorder.ondataavailable = (event) => {
      if (!event.data?.size || entry.closing) return;
      void event.data
        .arrayBuffer()
        .then((buffer) => {
          const bytes = new Uint8Array(buffer);
          if (privacy.enabled) {
            entry.privacyQueue?.enqueue(bytes);
          } else {
            for (let offset = 0; offset < bytes.length; offset += 176 * 1024) {
              void send(
                bytes.subarray(offset, Math.min(bytes.length, offset + 176 * 1024)),
              ).catch((error) => this.fail(error));
            }
          }
        })
        .catch((error) => this.fail(error));
    };
    recorder.onerror = (event) =>
      this.fail(event.error || new Error('Tor group MediaRecorder failed'));
    recorder.onstop = () => {
      const finishing = privacy.enabled
        ? entry.privacyQueue?.finish()
        : send(new Uint8Array(0), false, true);
      void Promise.resolve(finishing)
        .catch(() => {})
        .finally(() => resolveFinished?.());
    };
    recorder.start(privacy.enabled ? privacy.intervalMs : 500);
  }

  async stopRecorder(entry) {
    const recorder = entry.recorder;
    if (!recorder) return;
    entry.recorder = null;
    try {
      if (recorder.state !== 'inactive') recorder.stop();
      else entry.recorderFinish?.();
    } catch {
      entry.recorderFinish?.();
    }
    await Promise.race([
      entry.recorderFinished || Promise.resolve(),
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
    await entry.privacyQueue?.destroy().catch(() => {});
    entry.privacyQueue = null;
    entry.recorderFinished = null;
    entry.recorderFinish = null;
  }

  async handleMediaChunk(entry, payload) {
    if (payload.kind === 'control') {
      await this.handlePrivacyControl(entry, payload);
      return;
    }
    if (this.highPrivacyActive() && !entry.senderEpochVerified) return;
    if (
      !entry.verified ||
      payload.callId !== this.state.callId ||
      !entry.mediaTypes.includes(payload.mime)
    )
      return;
    const key = `${payload.callId}:${payload.streamId}:${payload.kind}`;
    if (payload.start) {
      entry.sink?.destroy();
      entry.url = '';
      entry.sinkKey = key;
      entry.mime = payload.mime;
      entry.kind = payload.kind;
      entry.sink = createMediaSink(
        payload.mime,
        (url) => {
          entry.url = url;
          this.emitStreams();
        },
        (error) => this.fail(error),
      );
    }
    if (!entry.sink || entry.sinkKey !== key) return;
    const bytes = base64ToBytes(payload.dataBase64 || '');
    if (bytes.byteLength) entry.sink.append(bytes);
    if (payload.final) entry.sink.finish();
  }

  async restartRecorders() {
    await Promise.all(
      [...this.entries.values()]
        .filter((entry) => entry.verified)
        .map((entry) => this.startRecorder(entry)),
    );
  }

  async publishState() {
    if (this.state.state === 'idle') return;
    await this.publishLifecycle({
      kind: 'group_call_state',
      callId: this.state.callId,
      transport: TOR_GROUP_TRANSPORT,
      muted: this.state.muted,
      camera: this.state.camera,
      screen: this.state.screen,
      expiresSeconds: 180,
    });
  }

  async toggleMute() {
    if (this.state.state === 'idle') return;
    await this.waitForProfileEpoch();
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
    await this.waitForProfileEpoch();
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
    await this.restartRecorders();
    await this.publishState();
  }

  async shareScreenSource(sourceId) {
    if (this.state.state === 'idle') return;
    await this.waitForProfileEpoch();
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
    await this.restartRecorders();
    await this.publishState();
    video.onended = () =>
      void this.stopScreenShare().catch((error) => this.fail(error));
  }

  async stopScreenShare() {
    if (this.state.state === 'idle' || !this.state.screen) return;
    await this.waitForProfileEpoch();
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
    await this.restartRecorders();
    await this.publishState();
  }

  async closeEntry(entry, closeSession = true) {
    if (!entry || entry.closing) return;
    entry.closing = true;
    this.entries.delete(entry.fingerprint);
    if (entry.nativeSessionId) this.sessions.delete(entry.nativeSessionId);
    await this.stopRecorder(entry);
    entry.sink?.destroy();
    entry.sink = null;
    for (const part of entry.controlBytes || []) part.fill(0);
    entry.controlBytes = [];
    entry.controlLength = 0;
    entry.url = '';
    if (closeSession && entry.nativeSessionId) {
      await requestNativeSession(entry.nativeSessionId, 'setCallActive', {
          active: false,
        })
        .catch(() => {});
      await window.gpq
        .closeNativeSession(entry.nativeSessionId)
        .catch(() => {});
    }
    const participants = this.state.participants.filter(
      (value) => value !== entry.fingerprint,
    );
    this.state = {
      ...this.state,
      participants,
      ...estimateHighPrivacyGroupBandwidth(this.preferences(), participants.length),
    };
    this.emitStreams();
    this.emitState();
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
        await this.publishLifecycle({
          kind,
          callId: this.state.callId,
          transport: TOR_GROUP_TRANSPORT,
          expiresSeconds: 300,
        }).catch(() => {});
      }
      clearInterval(this.presenceTimer);
      this.presenceTimer = null;
      if (this.highPrivacyActive() && this.lifecycleScheduler)
        await this.lifecycleScheduler
          .schedule(async () => {}, this.privacyProfile().stopPaddingEpochs)
          .catch(() => {});
      await Promise.allSettled(
        [...this.entries.values()].map((entry) => this.closeEntry(entry)),
      );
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
      await this.lifecycleScheduler?.close().catch(() => {});
      this.lifecycleScheduler = null;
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
    this.unsubscribe?.();
    this.unsubscribe = null;
    return this.stop(false);
  }
}

export { TOR_GROUP_TRANSPORT };
