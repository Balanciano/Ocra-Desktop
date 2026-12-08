import { captureDesktopSource, releaseDesktopCapture } from './desktopCapture.js';
import { setEncryptedVideoCodecPreferences } from './encryptedVideoCodecs.js';
const CALL_EVENT_KINDS = new Set([
  'group_call_invite',
  'group_call_presence',
  'group_call_signal',
  'group_call_leave',
  'group_call_end',
  'group_call_state',
  'group_media_sender_key',
]);
const MAX_SEEN_EVENTS = 4096;
const PRESENCE_INTERVAL_MS = 10000;
const ICE_GATHER_TIMEOUT_MS = 8000;
const MAX_REMOTE_PEERS = 8;
const DIRECT_GROUP_TRANSPORT = 'direct-webrtc-mesh-v1';

function decodeBase64Url(value) {
  const normalized = String(value || '')
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1)
    bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function encodeBase64Url(bytes) {
  let binary = '';
  for (let index = 0; index < bytes.length; index += 1)
    binary += String.fromCharCode(bytes[index]);
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function normalizeFingerprint(value) {
  return String(value || '')
    .replace(/[^A-Fa-f0-9:-]/g, '')
    .toUpperCase()
    .slice(0, 256);
}

function supportsTransforms() {
  return (
    typeof Worker === 'function' &&
    typeof RTCRtpScriptTransform === 'function' &&
    typeof RTCRtpSender !== 'undefined' &&
    typeof RTCRtpReceiver !== 'undefined' &&
    'transform' in RTCRtpSender.prototype &&
    'transform' in RTCRtpReceiver.prototype
  );
}

async function deriveMediaMaterial(
  secretValue,
  groupId,
  callId,
  senderFingerprint,
  receiverFingerprint,
  kind,
  derive = globalThis.window?.gpq?.deriveGroupMediaMaterial,
) {
  if (typeof derive !== 'function') throw new Error('The native group media derivation service is unavailable');
  const result = await derive({
    mode: 'direct-transform',
    groupHandle: secretValue,
    groupId,
    callId,
    senderFingerprint: normalizeFingerprint(senderFingerprint),
    receiverFingerprint: normalizeFingerprint(receiverFingerprint),
    kind,
  });
  const keyBase64 = String(result?.keyBase64 || '');
  const noncePrefixBase64 = String(result?.noncePrefixBase64 || '');
  if (!/^[A-Za-z0-9_-]{43}$/.test(keyBase64) || !/^[A-Za-z0-9_-]{6}$/.test(noncePrefixBase64)) throw new Error('The native group media material is invalid');
  return { keyBase64, noncePrefixBase64 };
}

function waitForIceGathering(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', changed);
      resolve();
    };
    const changed = () => {
      if (pc.iceGatheringState === 'complete') finish();
    };
    const timer = setTimeout(finish, ICE_GATHER_TIMEOUT_MS);
    pc.addEventListener('icegatheringstatechange', changed);
  });
}

function stopStream(stream) {
  stream?.getTracks().forEach((track) => {
    try {
      track.stop();
    } catch {}
  });
}

function approvedMember(group, fingerprint) {
  return (group?.members || []).some(
    (member) =>
      member.approved &&
      normalizeFingerprint(member.fingerprint) ===
        normalizeFingerprint(fingerprint),
  );
}

function sanitizedState(state) {
  return {
    state: state.state,
    groupId: state.groupId,
    callId: state.callId,
    mode: state.mode,
    transport: DIRECT_GROUP_TRANSPORT,
    hostFingerprint: state.hostFingerprint,
    participants: [...state.participants],
    muted: state.muted,
    camera: state.camera,
    screen: state.screen,
    keyVersion: state.keyVersion,
  };
}

export function isGroupCallMailboxEvent(event) {
  return CALL_EVENT_KINDS.has(String(event?.kind || ''));
}

export class GroupMeshMediaController {
  constructor(options = {}) {
    this.options = options;
    this.state = {
      state: 'idle',
      groupId: '',
      callId: '',
      mode: 'voice',
      hostFingerprint: '',
      participants: [],
      muted: false,
      camera: false,
      screen: false,
      keyVersion: 0,
    };
    this.group = null;
    this.localStream = null;
    this.cameraStream = null;
    this.microphoneStream = null;
    this.screenStream = null;
    this.mixedAudioContext = null;
    this.mixedAudioStream = null;
    this.peers = new Map();
    this.remoteStreams = new Map();
    this.remoteStates = new Map();
    this.seen = new Set();
    this.presenceTimer = null;
    this.stopping = false;
    this.capacityWarned = false;
  }

  localFingerprint() {
    return normalizeFingerprint(this.options.getLocalFingerprint?.());
  }

  preferences() {
    return this.options.getPreferences?.() || {};
  }

  emitState() {
    this.options.onState?.(sanitizedState(this.state));
  }

  emitStreams() {
    const values = [...this.remoteStreams.entries()].map(
      ([fingerprint, stream]) => ({
        fingerprint,
        stream,
        ...(this.remoteStates.get(fingerprint) || {}),
      }),
    );
    this.options.onRemoteStreams?.(values);
  }

  fail(error) {
    this.options.onError?.(
      error instanceof Error
        ? error.message
        : String(error || 'Group media failed'),
    );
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
    this.cameraStream = new MediaStream(stream.getVideoTracks());
    this.microphoneStream = new MediaStream(stream.getAudioTracks());
    this.localStream = stream;
    this.options.onLocalStream?.(stream);
    return stream;
  }

  async start(group, mode = 'voice') {
    if (this.state.state !== 'idle')
      throw new Error('A group call is already active');
    if (!supportsTransforms())
      throw new Error(
        'This Electron runtime cannot provide mandatory application-layer encrypted group media transforms',
      );
    const local = this.localFingerprint();
    if (
      !local ||
      !group?.id ||
      !group.mailboxSecret ||
      !approvedMember(group, local)
    )
      throw new Error('An approved encrypted group identity is required');
    const networkMode =
      this.preferences().networkMode ||
      (this.preferences().torOnly ? 'tor' : 'direct');
    if (networkMode !== 'direct')
      throw new Error(
        'Direct WebRTC group mesh calls require direct or own-VPN networking',
      );
    this.group = group;
    await this.createLocalStream(mode === 'video' ? 'video' : 'voice');
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: crypto.randomUUID(),
      mode: mode === 'video' ? 'video' : 'voice',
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
      transport: DIRECT_GROUP_TRANSPORT,
      expiresSeconds: 900,
    });
    await this.publishPresence();
    this.startPresence();
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return sanitizedState(this.state);
  }

  async accept(group, invitation) {
    if (this.state.state !== 'idle')
      throw new Error('A group call is already active');
    if (!supportsTransforms())
      throw new Error(
        'This Electron runtime cannot provide mandatory application-layer encrypted group media transforms',
      );
    const local = this.localFingerprint();
    if (
      !local ||
      !group?.id ||
      !group.mailboxSecret ||
      !approvedMember(group, local)
    )
      throw new Error('An approved encrypted group identity is required');
    const networkMode =
      this.preferences().networkMode ||
      (this.preferences().torOnly ? 'tor' : 'direct');
    if (networkMode !== 'direct')
      throw new Error(
        'Direct WebRTC group mesh calls require direct or own-VPN networking',
      );
    if (
      !invitation?.callId ||
      invitation.groupId !== group.id ||
      invitation.keyVersion !== Number(group.mailboxKeyVersion || 1)
    )
      throw new Error(
        'The group call invitation is stale or uses a different group key version',
      );
    this.group = group;
    await this.createLocalStream(
      invitation.mode === 'video' ? 'video' : 'voice',
    );
    this.state = {
      state: 'connecting',
      groupId: group.id,
      callId: invitation.callId,
      mode: invitation.mode === 'video' ? 'video' : 'voice',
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
    this.startPresence();
    await this.ensurePeer(this.state.hostFingerprint);
    this.state = { ...this.state, state: 'connected' };
    this.emitState();
    return sanitizedState(this.state);
  }

  async decline(group, invitation) {
    if (!group?.id || !invitation?.callId) return;
    await this.options.publish?.(group, {
      kind: 'group_call_leave',
      callId: invitation.callId,
      transport: DIRECT_GROUP_TRANSPORT,
      expiresSeconds: 300,
    });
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
    await this.publish({
      kind: 'group_call_presence',
      callId: this.state.callId,
      mode: this.state.mode,
      keyVersion: this.state.keyVersion,
      transport: DIRECT_GROUP_TRANSPORT,
      expiresSeconds: 120,
    });
  }

  async publish(event) {
    if (!this.group) throw new Error('The group call has no active group');
    return await this.options.publish?.(this.group, event);
  }

  markSeen(id) {
    if (!id || this.seen.has(id)) return false;
    this.seen.add(id);
    if (this.seen.size > MAX_SEEN_EVENTS)
      this.seen.delete(this.seen.values().next().value);
    return true;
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
      this.fail('The group media key changed, so the active call was closed');
    }
    for (const event of events) {
      if (
        !isGroupCallMailboxEvent(event) ||
        event.transport === 'tor-onion-mesh-v1' ||
        !this.markSeen(event.id)
      )
        continue;
      const sender = normalizeFingerprint(event.senderFingerprint);
      if (!sender || sender === local || !approvedMember(group, sender))
        continue;
      if (event.kind === 'group_call_invite') {
        if (
          this.state.state === 'idle' &&
          event.keyVersion === Number(group.mailboxKeyVersion || 1)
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
      if (event.kind === 'group_call_presence') {
        if (event.keyVersion !== this.state.keyVersion) continue;
        await this.ensurePeer(sender);
        continue;
      }
      if (event.kind === 'group_call_signal') {
        if (normalizeFingerprint(event.targetFingerprint) !== local) continue;
        await this.handleSignal(sender, event);
        continue;
      }
      if (event.kind === 'group_call_state') {
        this.remoteStates.set(sender, {
          muted: Boolean(event.muted),
          camera: Boolean(event.camera),
          screen: Boolean(event.screen),
        });
        this.emitStreams();
        continue;
      }
      if (event.kind === 'group_call_leave') {
        this.closePeer(sender);
        continue;
      }
      if (
        event.kind === 'group_call_end' &&
        sender === this.state.hostFingerprint
      ) {
        await this.stop(false);
      }
    }
  }

  async installTransform(
    endpoint,
    operation,
    kind,
    senderFingerprint,
    receiverFingerprint,
    workers,
  ) {
    const material = await deriveMediaMaterial(
      this.group.mailboxSecret,
      this.group.id,
      this.state.callId,
      senderFingerprint,
      receiverFingerprint,
      kind,
      this.options.deriveGroupMediaMaterial,
    );
    const worker = new Worker(
      new URL('./mediaCryptoWorker.js', import.meta.url),
      { type: 'module', name: `gpq-group-${operation}-${kind}` },
    );
    worker.onmessage = (event) => {
      if (event.data?.type === 'media-crypto-error')
        this.fail(
          event.data.message || 'Encrypted group media transform failed',
        );
    };
    worker.onerror = (event) =>
      this.fail(event?.message || 'Encrypted group media worker failed');
    endpoint.transform = new RTCRtpScriptTransform(worker, {
      operation,
      kind,
      keyBase64: material.keyBase64,
      noncePrefixBase64: material.noncePrefixBase64,
      epoch: this.state.keyVersion,
    });
    workers.push(worker);
  }

  async ensurePeer(remoteFingerprint) {
    const remote = normalizeFingerprint(remoteFingerprint);
    const local = this.localFingerprint();
    if (
      !remote ||
      remote === local ||
      !this.group ||
      !approvedMember(this.group, remote)
    )
      return null;
    if (this.peers.has(remote)) return this.peers.get(remote);
    if (this.peers.size >= MAX_REMOTE_PEERS) {
      if (!this.capacityWarned)
        this.fail(
          `The encrypted full mesh is limited to ${MAX_REMOTE_PEERS + 1} active participants to bound CPU, memory, and upload use`,
        );
      this.capacityWarned = true;
      return null;
    }
    const pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun1.l.google.com:19302' },
      ],
      bundlePolicy: 'max-bundle',
      encodedInsertableStreams: true,
    });
    const entry = {
      pc,
      workers: [],
      offering: false,
      offered: false,
      remoteDescriptionSet: false,
    };
    this.peers.set(remote, entry);
    pc.ontrack = (event) => {
      const existing = this.remoteStreams.get(remote) || new MediaStream();
      if (!existing.getTracks().some((track) => track.id === event.track.id))
        existing.addTrack(event.track);
      this.remoteStreams.set(remote, existing);
      this.emitStreams();
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'connected') {
        if (!this.state.participants.includes(remote))
          this.state = {
            ...this.state,
            participants: [...this.state.participants, remote],
          };
        this.emitState();
      }
      if (['failed', 'closed'].includes(pc.connectionState))
        this.closePeer(remote);
    };
    if (local.localeCompare(remote) < 0) await this.createOffer(remote, entry);
    return entry;
  }

  async configurePeerMedia(remote, entry) {
    if (entry.mediaSetup) return await entry.mediaSetup;
    entry.mediaSetup = (async () => {
      const local = this.localFingerprint();
      const audio = entry.pc.getTransceivers().find(t => t.receiver.track.kind === 'audio') || entry.pc.addTransceiver('audio', { direction: 'sendrecv' });
      const video = entry.pc.getTransceivers().find(t => t.receiver.track.kind === 'video') || entry.pc.addTransceiver('video', { direction: 'sendrecv' });
      audio.direction = 'sendrecv';
      video.direction = 'sendrecv';
      setEncryptedVideoCodecPreferences(video);
      for (const [endpoint, operation, kind, sender, receiver] of [
        [audio.sender, 'encrypt', 'audio', local, remote],
        [audio.receiver, 'decrypt', 'audio', remote, local],
        [video.sender, 'encrypt', 'video', local, remote],
        [video.receiver, 'decrypt', 'video', remote, local],
      ]) await this.installTransform(endpoint, operation, kind, sender, receiver, entry.workers);
      await audio.sender.replaceTrack(this.localStream?.getAudioTracks()[0] || null);
      await video.sender.replaceTrack(this.localStream?.getVideoTracks()[0] || null);
    })();
    return await entry.mediaSetup;
  }

  async createOffer(remote, entry) {
    if (
      !entry ||
      entry.offering ||
      entry.offered ||
      entry.pc.signalingState !== 'stable'
    )
      return;
    entry.offering = true;
    try {
      await this.configurePeerMedia(remote, entry);
      const offer = await entry.pc.createOffer();
      await entry.pc.setLocalDescription(offer);
      await waitForIceGathering(entry.pc);
      if (!entry.pc.localDescription?.sdp)
        throw new Error(
          'The group call offer did not contain an SDP description',
        );
      await this.publish({
        kind: 'group_call_signal',
        callId: this.state.callId,
        targetFingerprint: remote,
        signalType: 'offer',
        transport: DIRECT_GROUP_TRANSPORT,
        sdp: entry.pc.localDescription.sdp,
        expiresSeconds: 300,
      });
      entry.offered = true;
    } finally {
      entry.offering = false;
    }
  }

  async handleSignal(sender, event) {
    const entry = await this.ensurePeer(sender);
    if (!entry) return;
    const description = { type: event.signalType, sdp: event.sdp };
    if (event.signalType === 'offer') {
      if (
        entry.pc.signalingState !== 'stable' &&
        entry.pc.signalingState !== 'have-local-offer'
      )
        return;
      if (entry.pc.signalingState === 'have-local-offer') {
        if (this.localFingerprint().localeCompare(sender) < 0) return;
        await entry.pc.setLocalDescription({ type: 'rollback' });
      }
      await entry.pc.setRemoteDescription(description);
      await this.configurePeerMedia(sender, entry);
      entry.remoteDescriptionSet = true;
      const answer = await entry.pc.createAnswer();
      await entry.pc.setLocalDescription(answer);
      await waitForIceGathering(entry.pc);
      if (!entry.pc.localDescription?.sdp)
        throw new Error(
          'The group call answer did not contain an SDP description',
        );
      await this.publish({
        kind: 'group_call_signal',
        callId: this.state.callId,
        targetFingerprint: sender,
        signalType: 'answer',
        transport: DIRECT_GROUP_TRANSPORT,
        sdp: entry.pc.localDescription.sdp,
        expiresSeconds: 300,
      });
      return;
    }
    if (
      event.signalType === 'answer' &&
      entry.pc.signalingState === 'have-local-offer'
    ) {
      await entry.pc.setRemoteDescription(description);
      entry.remoteDescriptionSet = true;
    }
  }

  closePeer(fingerprint) {
    const remote = normalizeFingerprint(fingerprint);
    const entry = this.peers.get(remote);
    if (entry) {
      this.peers.delete(remote);
      if (this.peers.size < MAX_REMOTE_PEERS) this.capacityWarned = false;
      for (const worker of entry.workers) {
        try {
          worker.postMessage({ type: 'wipe' });
        } catch {}
        try {
          worker.terminate();
        } catch {}
      }
      try {
        entry.pc.close();
      } catch {}
    }
    const stream = this.remoteStreams.get(remote);
    stopStream(stream);
    this.remoteStreams.delete(remote);
    this.remoteStates.delete(remote);
    this.state = {
      ...this.state,
      participants: this.state.participants.filter((value) => value !== remote),
    };
    this.emitStreams();
    this.emitState();
  }

  async publishState() {
    if (this.state.state === 'idle') return;
    await this.publish({
      kind: 'group_call_state',
      callId: this.state.callId,
      transport: DIRECT_GROUP_TRANSPORT,
      muted: this.state.muted,
      camera: this.state.camera,
      screen: this.state.screen,
      expiresSeconds: 180,
    });
  }

  async toggleMute() {
    if (this.state.state === 'idle') return;
    const next = !this.state.muted;
    this.localStream?.getAudioTracks().forEach((track) => {
      track.enabled = !next;
    });
    this.state = { ...this.state, muted: next };
    this.emitState();
    await this.publishState();
  }

  async toggleCamera() {
    if (this.state.state === 'idle' || this.state.screen) return;
    if (this.state.camera) {
      this.cameraStream?.getVideoTracks().forEach((track) => {
        track.enabled = false;
      });
      for (const entry of this.peers.values())
        await entry.pc
          .getSenders()
          .find(
            (sender) => sender.track?.kind === 'video' || sender.track === null,
          )
          ?.replaceTrack(null);
      this.state = { ...this.state, camera: false };
      this.localStream = new MediaStream(
        this.localStream?.getAudioTracks() || [],
      );
      this.options.onLocalStream?.(this.localStream);
      this.emitState();
      await this.publishState();
      return;
    }
    const preferences = this.preferences();
    const camera = await navigator.mediaDevices.getUserMedia({
      video: preferences.videoinput
        ? { deviceId: { exact: preferences.videoinput } }
        : true,
    });
    const track = camera.getVideoTracks()[0];
    if (!track)
      throw new Error('The selected camera did not provide a video track');
    track.contentHint = 'motion';
    stopStream(this.cameraStream);
    this.cameraStream = camera;
    for (const entry of this.peers.values())
      await entry.pc
        .getSenders()
        .find(
          (sender) => sender.track?.kind === 'video' || sender.track === null,
        )
        ?.replaceTrack(track);
    this.localStream = new MediaStream([
      ...(this.localStream?.getAudioTracks() || []),
      track,
    ]);
    this.options.onLocalStream?.(this.localStream);
    this.state = { ...this.state, camera: true };
    this.emitState();
    await this.publishState();
  }

  async mixScreenAudio(screenStream) {
    const mic = this.localStream?.getAudioTracks()[0];
    const system = screenStream?.getAudioTracks()[0];
    if (!mic || !system) return mic || system || null;
    this.mixedAudioContext = new AudioContext();
    const destination = this.mixedAudioContext.createMediaStreamDestination();
    this.mixedAudioContext
      .createMediaStreamSource(new MediaStream([mic]))
      .connect(destination);
    this.mixedAudioContext
      .createMediaStreamSource(new MediaStream([system]))
      .connect(destination);
    this.mixedAudioStream = destination.stream;
    return destination.stream.getAudioTracks()[0] || mic;
  }

  async shareScreenSource(sourceId) {
    if (this.state.state === 'idle')
      throw new Error('Start or join the group call before sharing a screen');
    const preferences = this.preferences();
    const preset =
      preferences.screenQuality === 'data-saver'
        ? [1280, 720]
        : preferences.screenQuality === 'high'
          ? [3840, 2160]
          : [1920, 1080];
    const stream = await captureDesktopSource(sourceId, {
      ...preferences,
      screenQuality: preferences.screenQuality,
      screenFrameRate: preferences.screenFrameRate || 30,
    });
    const videoTrack = stream.getVideoTracks()[0];
    if (!videoTrack) {
      stopStream(stream);
      throw new Error('The selected source did not provide a screen track');
    }
    videoTrack.contentHint =
      preferences.screenContentMode === 'motion' ? 'motion' : 'detail';
    await videoTrack
      .applyConstraints?.({ cursor: preferences.screenCursor || 'motion' })
      .catch(() => {});
    await releaseDesktopCapture(this.screenStream);
    stopStream(this.screenStream);
    this.screenStream = stream;
    const audioTrack = await this.mixScreenAudio(stream);
    for (const entry of this.peers.values()) {
      await entry.pc
        .getSenders()
        .find(
          (sender) => sender.track?.kind === 'video' || sender.track === null,
        )
        ?.replaceTrack(videoTrack);
      if (audioTrack)
        await entry.pc
          .getSenders()
          .find((sender) => sender.track?.kind === 'audio')
          ?.replaceTrack(audioTrack);
    }
    this.localStream = new MediaStream([
      ...(audioTrack ? [audioTrack] : []),
      videoTrack,
    ]);
    this.options.onLocalStream?.(this.localStream);
    this.state = { ...this.state, screen: true, camera: false };
    this.emitState();
    await this.publishState();
    videoTrack.onended = () =>
      void this.stopScreenShare().catch((error) => this.fail(error));
  }

  async stopScreenShare() {
    if (this.state.state === 'idle' || !this.state.screen) return;
    const screenStream = this.screenStream;
    this.screenStream = null;
    screenStream?.getVideoTracks().forEach((track) => {
      track.onended = null;
    });
    await releaseDesktopCapture(screenStream);
    stopStream(screenStream);
    const cameraTrack =
      this.cameraStream
        ?.getVideoTracks()
        .find((track) => track.readyState === 'live' && track.enabled) || null;
    const originalMic =
      this.microphoneStream
        ?.getAudioTracks()
        .find((track) => track.readyState === 'live') || null;
    for (const entry of this.peers.values()) {
      await entry.pc
        .getSenders()
        .find(
          (sender) => sender.track?.kind === 'video' || sender.track === null,
        )
        ?.replaceTrack(cameraTrack);
      if (originalMic)
        await entry.pc
          .getSenders()
          .find((sender) => sender.track?.kind === 'audio')
          ?.replaceTrack(originalMic);
    }
    try {
      await this.mixedAudioContext?.close();
    } catch {}
    this.mixedAudioContext = null;
    stopStream(this.mixedAudioStream);
    this.mixedAudioStream = null;
    this.localStream = new MediaStream([
      ...(originalMic ? [originalMic] : []),
      ...(cameraTrack ? [cameraTrack] : []),
    ]);
    this.options.onLocalStream?.(this.localStream);
    this.state = { ...this.state, screen: false, camera: Boolean(cameraTrack) };
    this.emitState();
    await this.publishState();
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
          transport: DIRECT_GROUP_TRANSPORT,
          expiresSeconds: 300,
        }).catch(() => {});
      }
      clearInterval(this.presenceTimer);
      this.presenceTimer = null;
      for (const fingerprint of [...this.peers.keys()])
        this.closePeer(fingerprint);
      stopStream(this.localStream);
      stopStream(this.microphoneStream);
      if (this.cameraStream !== this.localStream) stopStream(this.cameraStream);
      await releaseDesktopCapture(this.screenStream);
      stopStream(this.screenStream);
      stopStream(this.mixedAudioStream);
      try {
        await this.mixedAudioContext?.close();
      } catch {}
      this.localStream = null;
      this.cameraStream = null;
      this.microphoneStream = null;
      this.screenStream = null;
      this.mixedAudioStream = null;
      this.mixedAudioContext = null;
      this.group = null;
      this.capacityWarned = false;
      this.remoteStreams.clear();
      this.remoteStates.clear();
      this.options.onLocalStream?.(null);
      this.options.onRemoteStreams?.([]);
      this.options.onIncoming?.(null);
      this.state = {
        state: 'idle',
        groupId: '',
        callId: '',
        mode: 'voice',
        hostFingerprint: '',
        participants: [],
        muted: false,
        camera: false,
        screen: false,
        keyVersion: 0,
      };
      this.emitState();
    } finally {
      this.stopping = false;
    }
  }
}
