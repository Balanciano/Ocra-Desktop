import { useCallback, useRef, useState } from 'react'
import { queueMediaSignal } from './mediaSignalQueue.js';
import { mediaTransportForSession } from './sessionTransport.js';
import { queueCallActiveTransition } from './callActiveScheduler.js';
import { captureDesktopSource, releaseDesktopCapture } from '../../../desktopCapture.js';
import { createOnionFragmentSender } from '../onionFragmentSender.js';
import { clearCameraQuality } from '../../../callQuality.js';
import { applyMicrophoneGate } from '../../../callMicrophone.js';

function isCurrentCall(callRef, callId) {
  return callRef.current.callId === callId && callRef.current.state !== 'ending';
}

export function useMediaLifecycle(scope) {
  const {
    activeNativeSessionIdRef,
    base64ToBytes,
    bytesToBase64,
    callRef,
    callActiveTransitionRef,
    cameraStreamRef,
    createOnionMediaSink,
    diagnostics,
    localStreamRef,
    mediaFailureClosingRef,
    mediaFailureRef,
    mediaKeyFor,
    mediaKeysRef,
    mediaNonceFor,
    mediaWorkersRef,
    micContextRef,
    micGainRef,
    onionMediaFailureRef,
    onionRecorderMime,
    onionRecordersRef,
    onionScreenStreamRef,
    onionSinksRef,
    pcRef,
    pendingCandidatesRef,
    prefs,
    rawMicStreamRef,
    ready,
    remoteStream,
    request,
    setCall,
    setCameraEnabled,
    setDeafened,
    setIncomingCall,
    setLocalStream,
    setMediaCrypto,
    setMuted,
    setRemoteOnionMainKind,
    setRemoteOnionMainUrl,
    setRemoteOnionScreenUrl,
    setRemoteStream,
    setScreenPaused,
    setScreenSharing,
    setWebRtcStats,
    supportedOnionMediaTypes,
    supportsPqMediaTransforms,
    toast,
    uuid,
  } = scope
  const onionAudioRecoveryRef = useRef(null);
const stopStream = (stream) =>
    stream?.getTracks().forEach((track) => track.stop());

  const stopMediaCrypto = useCallback(() => {
    for (const entry of mediaWorkersRef.current.splice(0)) {
      try {
        entry.worker.postMessage({ type: 'wipe' });
      } catch {}
      try {
        entry.worker.terminate();
      } catch {}
    }
    mediaKeysRef.current = null;
    setMediaCrypto((previous) => ({ ...previous, active: false, epoch: '0' }));
  }, []);

  const updateMediaWorkers = useCallback((keys) => {
    if (
      !keys?.sendAudioKey ||
      !keys?.receiveAudioKey ||
      !keys?.sendVideoKey ||
      !keys?.receiveVideoKey ||
      !keys?.sendAudioNoncePrefix ||
      !keys?.receiveAudioNoncePrefix ||
      !keys?.sendVideoNoncePrefix ||
      !keys?.receiveVideoNoncePrefix
    )
      throw new Error(
        'The native backend returned incomplete GPQ-Media/2 key material',
      );
    mediaKeysRef.current = keys;
    for (const entry of mediaWorkersRef.current) {
      entry.worker.postMessage({
        type: 'update-key',
        keyBase64: mediaKeyFor(keys, entry.operation, entry.kind),
        noncePrefixBase64: mediaNonceFor(keys, entry.operation, entry.kind),
        epoch: keys.epoch,
      });
    }
    setMediaCrypto((previous) => ({
      ...previous,
      supported: true,
      active: mediaWorkersRef.current.length > 0,
      suite: keys.suite || 'GPQ-Media/2',
      epoch: String(keys.epoch || '0'),
    }));
  }, []);

  const installMediaTransform = useCallback(
    (endpoint, operation, kind, keys) => {
      if (!supportsPqMediaTransforms())
        throw new Error(
          'Mandatory GPQ-Media/2 encoded-frame encryption is unavailable in this Electron runtime; the call was blocked rather than sent without post-quantum media protection',
        );
      const worker = new Worker(
        new URL('../../../mediaCryptoWorker.js', import.meta.url),
        { type: 'module', name: `gpq-media-${operation}-${kind}` },
      );
      const entry = { worker, operation, kind };
      worker.onmessage = (event) => {
        if (event.data?.type === 'media-crypto-error') {
          setMediaCrypto((previous) => ({
            ...previous,
            errors: Number(previous.errors || 0) + 1,
          }));
          mediaFailureRef.current?.(
            event.data.message || 'GPQ-Media/2 transform failure',
          );
        }
      };
      worker.onerror = (event) => {
        setMediaCrypto((previous) => ({
          ...previous,
          errors: Number(previous.errors || 0) + 1,
        }));
        mediaFailureRef.current?.(
          event?.message || 'GPQ-Media/2 worker failure',
        );
      };
      endpoint.transform = new RTCRtpScriptTransform(worker, {
        operation,
        kind,
        keyBase64: mediaKeyFor(keys, operation, kind),
        noncePrefixBase64: mediaNonceFor(keys, operation, kind),
        epoch: keys.epoch,
      });
      mediaWorkersRef.current.push(entry);
      return entry;
    },
    [],
  );

  const refreshMediaKeysForCall = useCallback(
    async (callId) => {
      const pc = pcRef.current;
      if (!callId || !pc || callRef.current.callId !== callId || callRef.current.state === 'ending') return;
      let keys;
      try {
        keys = await request('getMediaKeys', { callId }, { nativeSessionId: callRef.current.nativeSessionId });
      } catch (error) {
        if (pcRef.current !== pc || callRef.current.state === 'ending') return;
        throw error;
      }
      if (pcRef.current !== pc || callRef.current.state === 'ending') return;
      if (BigInt(keys.epoch) <= BigInt(mediaKeysRef.current.epoch)) return;
      updateMediaWorkers(keys);
    },
    [request, updateMediaWorkers],
  );

  const destroyOnionSinkSlot = useCallback((slot) => {
    for (const [key, entry] of onionSinksRef.current.entries()) {
      if (entry.slot !== slot) continue;
      try {
        entry.sink.destroy();
      } catch {}
      onionSinksRef.current.delete(key);
    }
    if (slot === 'screen') setRemoteOnionScreenUrl('');
    else {
      setRemoteOnionMainUrl('');
      setRemoteOnionMainKind('');
    }
  }, []);

  const destroyOnionSinks = useCallback(() => {
    destroyOnionSinkSlot('main');
    destroyOnionSinkSlot('screen');
  }, [destroyOnionSinkSlot]);

  const stopOnionRecorder = useCallback(async (slot, finalize = true) => {
    const entry = onionRecordersRef.current.get(slot);
    if (!entry) return;
    onionRecordersRef.current.delete(slot);
    entry.retired = true;
    entry.abandoned = !finalize;
    try {
      if (entry.recorder.state !== 'inactive') entry.recorder.stop();
      else entry.close();
    } catch {
      entry.close();
    }
    if (!finalize) return;
    await Promise.race([
      entry.finished,
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
  }, []);

  const stopAllOnionRecorders = useCallback(async (finalize = true) => {
    await Promise.all(
      [...onionRecordersRef.current.keys()].map((slot) =>
        stopOnionRecorder(slot, finalize),
      ),
    );
  }, [stopOnionRecorder]);

  const startOnionRecorder = useCallback(
    async (callId, stream, kind) => {
      if (
        !callId ||
        !stream?.getTracks().some((track) => track.readyState === 'live')
      )
        throw new Error(
          'A live media stream is required for the Tor onion call',
        );
      const slot = kind === 'screen' ? 'screen' : 'main';
      const nativeSessionId = callRef.current.nativeSessionId ?? activeNativeSessionIdRef.current;
      const padded = prefs.trafficCamouflage === 'high-privacy' || prefs.trafficCamouflage === 'constant';
      const intensiveCover = prefs.trafficCamouflage === 'maximum';
      const mime = onionRecorderMime(
        kind === 'audio' ? 'audio' : 'video',
        stream.getAudioTracks().some((track) => track.readyState === 'live'),
        callRef.current.peerOnionMediaTypes,
      );
      const options = { mimeType: mime };
      if (prefs.trafficCamouflage === 'high-privacy')
        options.audioBitrateMode = 'constant';
      if (kind === 'audio')
        options.audioBitsPerSecond = padded || intensiveCover ? 32000 : 40000;
      else {
        options.audioBitsPerSecond = 32000;
        options.videoBitsPerSecond =
          kind === 'screen' ? 140000 : 160000;
      }
      const recorder = new MediaRecorder(stream, options);
      await stopOnionRecorder(slot);
      if (callRef.current.callId !== callId || callRef.current.state === 'ending') throw new Error('The call ended before the media change completed');
      const streamId = uuid();
      let sequence = 0;
      let failed = false;
      let finishedResolve;
      const finished = new Promise((resolve) => {
        finishedResolve = resolve;
      });
      const entry = {
        recorder,
        streamId,
        callId,
        kind,
        mime,
        sequence,
        chain: Promise.resolve(),
        finished,
        retired: false,
        committed: false,
        finish: () => finishedResolve?.(),
      };
      const fail = (error) => {
        if (failed || entry.retired) return;
        failed = true;
        if (callRef.current.callId !== callId || callRef.current.state === 'ending') return;
        // Starting a replacement is transactional: the camera toggle restores
        // audio if construction/start fails. A later video failure also falls
        // back to a fresh audio stream rather than terminating the voice call.
        if (!entry.committed) return;
        const lastRecovery = onionAudioRecoveryRef.current;
        const now = performance.now();
        const recoveryWindow = lastRecovery?.callId === callId && now - lastRecovery.at < 15000;
        if (!padded && kind === 'audio' && /congested|fell behind|bounded media queue/i.test(error?.message || '') &&
            (!recoveryWindow || lastRecovery.count < 2)) {
          onionAudioRecoveryRef.current = recoveryWindow
            ? { ...lastRecovery, count: lastRecovery.count + 1 }
            : { callId, at: now, count: 1 };
          void (async () => {
            await stopOnionRecorder('main', false);
            if (isCurrentCall(callRef, callId)) await startOnionRecorder(callId, stream, 'audio');
          })().catch(recovery => onionMediaFailureRef.current?.(recovery.message));
          return;
        }
        if (kind === 'video') {
          entry.retired = true;
          void (async () => {
            await stopOnionRecorder('main', false);
            if (callRef.current.callId !== callId || callRef.current.state === 'ending') return;
            const audio = localStreamRef.current?.getAudioTracks() || [];
            localStreamRef.current?.getVideoTracks().forEach(track => track.stop());
            const voice = new MediaStream(audio);
            localStreamRef.current = voice;
            setLocalStream(voice);
            setCameraEnabled(false);
            await startOnionRecorder(callId, voice, 'audio');
            await request('sendMediaSignal', { signal: { type: 'media-state', callId, transport: 'onion-media-v1', camera: false } });
            toast(`Camera stopped; voice call continues. ${error?.message || error}`, 'warning');
          })().catch(recovery => onionMediaFailureRef.current?.(recovery.message));
          return;
        }
        onionMediaFailureRef.current?.(
          error?.message || String(error || 'Tor onion media failure'),
        );
      };
      const sendFragment = (bytes, start = false, final = false) => {
        const data =
          bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
        entry.chain = entry.chain
          .then(async () => {
            // A replaced recorder may still finish reading a queued Blob. It
            // must not submit old raw fragments after the native slot changes.
            if (entry.abandoned || !isCurrentCall(callRef, callId) || (entry.retired && !start && !final)) return;
            const currentSequence = start ? 0 : ++sequence;
            const payload = {
              callId,
              streamId,
              kind,
              mime,
              sequence: String(currentSequence),
              start,
              final,
              dataBase64: bytesToBase64(data),
            };
            const deadline = Date.now() + (padded || intensiveCover ? 5000 : 3000);
            while (true) {
              if (entry.abandoned || !isCurrentCall(callRef, callId)) return;
              try { return await request('sendOnionMediaChunk', payload, { silent: true, nativeSessionId }); }
              catch (error) {
                // This native rejection occurs before encryption or sequence
                // advancement. Retrying the same fragment is safe; ciphertext
                // and ratchet counters are never dropped or replayed.
                if (!/media paused because.*congested/i.test(error.message || '') || Date.now() >= deadline || entry.retired || callRef.current.callId !== callId) throw error;
                await new Promise(resolve => setTimeout(resolve, 100));
              }
            }
          })
          .catch((error) => {
            fail(error);
            throw error;
          });
        return entry.chain;
      };
      await sendFragment(new Uint8Array(0), true, false);
      if (callRef.current.callId !== callId || callRef.current.state === 'ending') throw new Error('The call ended before the media change completed');
      const fragments = createOnionFragmentSender({
        send: (data, final) => sendFragment(data, false, final),
        onFailure: fail,
        ...(padded ? {} : { maximumQueuedBytes: 512 * 1024, maximumQueuedAgeMs: intensiveCover ? 6000 : 4000 }),
      });
      let closing;
      entry.close = () => {
        if (!closing) closing = (entry.abandoned ? Promise.resolve() : fragments.finish())
          .catch(fail).finally(() => finishedResolve?.());
        return closing;
      };
      recorder.ondataavailable = (event) => {
        if (!event.data?.size || failed || entry.retired) return;
        void fragments.enqueueBlob(event.data).catch(fail);
      };
      recorder.onerror = (event) =>
        fail(
          event.error ||
            new Error('MediaRecorder failed during the Tor onion call'),
        );
      recorder.onstop = () => {
        void entry.close();
      };
      onionRecordersRef.current.set(slot, entry);
      recorder.start(
        prefs.trafficCamouflage === 'high-privacy'
          ? Math.max(50, Number(prefs.highPrivacyIntervalMs || 100))
          : padded || kind !== 'audio' ? 250 : intensiveCover ? 200 : 150,
      );
      entry.committed = true;
      setMediaCrypto((previous) => ({
        ...previous,
        supported: true,
        active: true,
        suite: 'GPQ-AEAD/3 · onion-media-v1',
        epoch: String(diagnostics.keyRotation?.epoch || previous.epoch || '0'),
      }));
      setWebRtcStats((previous) => ({
        ...previous,
        route: 'Tor onion TCP · MediaRecorder/MSE',
        audioCodec: mime.includes('opus') ? 'Opus' : previous.audioCodec,
        videoCodec:
          kind === 'audio' ? '' : mime.includes('vp9') ? 'VP9' : 'VP8',
      }));
      return entry;
    },
    [
      diagnostics.keyRotation?.epoch,
      prefs.callQuality,
      prefs.highPrivacyIntervalMs,
      prefs.trafficCamouflage,
      stopOnionRecorder,
    ],
  );

  const handleOnionMediaChunk = useCallback(
    (payload) => {
      const current = callRef.current;
      if (
        !current.callId ||
        current.state === 'ending' ||
        current.transport !== 'onion-media-v1' ||
        payload.callId !== current.callId
      )
        return;
      const kind = payload.kind;
      if (
        !['audio', 'video', 'screen'].includes(kind) ||
        !payload.streamId ||
        !payload.mime
      )
        return;
      const key = `${payload.callId}:${payload.streamId}:${kind}`;
      let entry = onionSinksRef.current.get(key);
      if (payload.start) {
        if (!supportedOnionMediaTypes().includes(payload.mime) ||
            !current.peerOnionMediaTypes.includes(payload.mime)) {
          onionMediaFailureRef.current?.('The peer sent an onion media format that was not mutually negotiated');
          return;
        }
        const slot = kind === 'screen' ? 'screen' : 'main';
        destroyOnionSinkSlot(slot);
        try {
          const sink = createOnionMediaSink(
            payload.mime,
            (url) => {
              if (slot === 'screen') setRemoteOnionScreenUrl(url);
              else {
                setRemoteOnionMainKind(kind);
                setRemoteOnionMainUrl(url);
              }
            },
            (error) => onionMediaFailureRef.current?.(error.message),
          );
          entry = { sink, slot, mime: payload.mime };
          onionSinksRef.current.set(key, entry);
        } catch (error) {
          onionMediaFailureRef.current?.(error.message);
          return;
        }
      }
      if (!entry || entry.mime !== payload.mime) return;
      if (payload.final && entry.slot === 'screen') {
        // The authenticated end marker also closes the pane when separate
        // screen-state signaling is delayed behind other onion traffic.
        destroyOnionSinkSlot('screen');
        return;
      }
      try {
        const bytes = base64ToBytes(payload.dataBase64 || '');
        if (bytes.byteLength) entry.sink.append(bytes);
        if (payload.final) entry.sink.finish();
        if (current.state !== 'connected') {
          callRef.current = { ...current, state: 'connected', connectedAt: performance.now() };
          setCall(callRef.current);
        }
      } catch (error) {
        onionMediaFailureRef.current?.(error.message);
      }
    },
    [destroyOnionSinkSlot],
  );

  const endCall = useCallback(
    async (notify = true) => {
      const currentCall = callRef.current;
      const nativeSessionId = currentCall.nativeSessionId ?? activeNativeSessionIdRef.current;
      if (currentCall.state === 'ending' || currentCall.state === 'idle') return;
      const callId = currentCall.callId;
      callRef.current = { ...currentCall, state: 'ending' };
      setCall(previous => previous.callId === callId ? { ...previous, state: 'ending' } : previous);
      for (const stream of [localStreamRef.current, rawMicStreamRef.current, onionScreenStreamRef.current])
        stream?.getTracks().forEach(track => { track.enabled = false; });
      const pc = pcRef.current;
      pcRef.current = null;
      pc?.close();
      stopMediaCrypto();
      setWebRtcStats({});
      if (currentCall.transport === 'onion-media-v1') void stopAllOnionRecorders(false);
      destroyOnionSinks();
      if (notify && callId && currentCall.transport && (currentCall.state !== 'preparing' || currentCall.incoming)) {
        try {
          await request('sendMediaSignal', {
            signal: {
              type: 'call-end',
              callId,
              transport: currentCall.transport,
            },
          }, { silent: true, nativeSessionId });
        } catch {
          toast('Call ended locally. Ocra could not send the hangup to the other device.', 'warning');
        }
      }
      if (callId) await queueCallActiveTransition(
        callActiveTransitionRef,
        'inactive',
        () => request('setCallActive', { active: false }, { silent: true, nativeSessionId }),
      ).catch(() => {});
      await releaseDesktopCapture(localStreamRef.current);
      await releaseDesktopCapture(onionScreenStreamRef.current);
      stopStream(localStreamRef.current);
      if (cameraStreamRef.current !== localStreamRef.current)
        stopStream(cameraStreamRef.current);
      stopStream(rawMicStreamRef.current);
      stopStream(onionScreenStreamRef.current);
      stopStream(remoteStream);
      localStreamRef.current = null;
      cameraStreamRef.current = null;
      rawMicStreamRef.current = null;
      onionScreenStreamRef.current = null;
      pendingCandidatesRef.current = [];
      if (micContextRef.current)
        await micContextRef.current.close().catch(() => {});
      micContextRef.current = null;
      micGainRef.current = null;
      setLocalStream(null);
      setRemoteStream(null);
      const idleCall = {
        state: 'idle',
        connectedAt: null,
        callId: '',
        mode: 'voice',
        transport: '',
        peerOnionMediaTypes: [],
      };
      callRef.current = idleCall;
      setCall(idleCall);
      setIncomingCall(null);
      setMuted(false);
      setDeafened(false);
      setCameraEnabled(false);
      setScreenSharing(false);
      setScreenPaused(false);
    },
    [
      callActiveTransitionRef,
      destroyOnionSinks,
      remoteStream,
      request,
      stopAllOnionRecorders,
      stopMediaCrypto,
      toast,
    ],
  );

  const failMediaCrypto = useCallback(
    (message) => {
      if (mediaFailureClosingRef.current) return;
      mediaFailureClosingRef.current = true;
      toast(
        `The call was closed because mandatory GPQ-Media/2 protection failed: ${String(message || 'unknown transform error').slice(0, 240)}`,
        'danger',
      );
      void endCall(true).finally(() => {
        mediaFailureClosingRef.current = false;
      });
    },
    [endCall, toast],
  );
  return {
    stopStream,
    stopMediaCrypto,
    updateMediaWorkers,
    installMediaTransform,
    refreshMediaKeysForCall,
    destroyOnionSinkSlot,
    destroyOnionSinks,
    stopOnionRecorder,
    stopAllOnionRecorders,
    startOnionRecorder,
    handleOnionMediaChunk,
    endCall,
    failMediaCrypto,
  }
}

export function useMediaSession(scope) {
  const cameraBusyRef = useRef(false);
  const [cameraBusy, setCameraBusy] = useState(false);
  const {
    CURRENT_SECURITY_PROTOCOL_VERSION,
    activeNativeSessionIdRef,
    authorizeConversation,
    call,
    callRef,
    callActiveTransitionRef,
    cameraEnabled,
    cameraStreamRef,
    configureCodecPreferences,
    currentContact,
    destroyOnionSinkSlot,
    diagnostics,
    endCall,
    groupMediaControllerRef,
    incomingCall,
    installMediaTransform,
    localStreamRef,
    mediaKeysRef,
    microphoneGateRef,
    micContextRef,
    micGainRef,
    muted,
    onionScreenStreamRef,
    pcRef,
    peerProtocolVersion,
    pendingCandidatesRef,
    prefs,
    rawMicStreamRef,
    ready,
    request,
    screenDialogTarget,
    screenPaused,
    screenSharing,
    setCall,
    setCameraEnabled,
    setHardwareMedia,
    setIncomingCall,
    setLocalStream,
    setMediaCrypto,
    setMuted,
    setRemoteStream,
    setScreenDialog,
    setScreenDialogTarget,
    setScreenPaused,
    setScreenSharing,
    setScreenSources,
    startOnionRecorder,
    stopOnionRecorder,
    stopStream,
    supportedOnionMediaTypes,
    supportsPqMediaTransforms,
    toast,
    tuneSender,
    uuid,
  } = scope
const acquireMedia = useCallback(
    async (mode, callId) => {
      const quality = callRef.current.transport === 'onion-media-v1' ? 'data-saver' : prefs.callQuality;
      const videoPreset =
        quality === 'data-saver'
          ? {
              width: { ideal: 640 },
              height: { ideal: 360 },
              frameRate: { ideal: 15, max: 20 },
            }
          : quality === 'high'
            ? {
                width: { ideal: 1920 },
                height: { ideal: 1080 },
                frameRate: { ideal: 30, max: 60 },
              }
            : {
                width: { ideal: 1280 },
                height: { ideal: 720 },
                frameRate: { ideal: 30, max: 30 },
              };
      if (prefs.videoinput) videoPreset.deviceId = { exact: prefs.videoinput };
      const audio = {
        echoCancellation: true,
        noiseSuppression: false,
        autoGainControl: true,
        channelCount: 1,
      };
      if (prefs.audioinput) audio.deviceId = { exact: prefs.audioinput };
      const raw = await navigator.mediaDevices.getUserMedia({
        audio,
        video: mode === 'video' ? videoPreset : false,
      });
      if (!isCurrentCall(callRef, callId)) {
        stopStream(raw);
        return null;
      }
      rawMicStreamRef.current = raw;
      cameraStreamRef.current = raw;
      let audioTracks = raw.getAudioTracks();
      if (audioTracks[0]) {
        const context = new AudioContext({ latencyHint: 'interactive' });
        void context.resume().catch(() => {});
        const source = context.createMediaStreamSource(
          new MediaStream([audioTracks[0]]),
        );
        const gain = context.createGain();
        gain.gain.value = Math.max(
          0,
          Math.min(2, Number(prefs.microphoneVolume) / 100),
        );
        const destination = context.createMediaStreamDestination();
        source.connect(gain).connect(destination);
        micContextRef.current = context;
        micGainRef.current = gain;
        audioTracks = destination.stream.getAudioTracks();
      }
      raw.getVideoTracks().forEach((track) => {
        track.contentHint = 'motion';
      });
      const stream = new MediaStream([...audioTracks, ...raw.getVideoTracks()]);
      microphoneGateRef.current = !prefs.pushToTalk && !prefs.voiceActivation;
      applyMicrophoneGate(stream, micGainRef.current, {
        allowed: microphoneGateRef.current && !muted,
        padded: callRef.current.transport === 'onion-media-v1' && prefs.trafficCamouflage === 'high-privacy',
        volume: prefs.microphoneVolume,
      });
      localStreamRef.current = stream;
      setLocalStream(stream);
      setCameraEnabled(Boolean(stream.getVideoTracks().length));
      return stream;
    },
    [
      prefs.audioinput,
      prefs.callQuality,
      prefs.microphoneVolume,
      prefs.pushToTalk,
      prefs.trafficCamouflage,
      prefs.videoinput,
      prefs.voiceActivation,
      muted,
      diagnostics,
    ],
  );

  const mediaSignalQueue = useRef({ tail: Promise.resolve(), pending: 0 });
  const validatingInviteRef = useRef(null);
  const sendMedia = useCallback((signal) => {
    const nativeSessionId = signal.type === 'call-reject'
      ? activeNativeSessionIdRef.current : callRef.current.nativeSessionId ?? activeNativeSessionIdRef.current;
    return queueMediaSignal(mediaSignalQueue.current, value => {
      if (nativeSessionId !== activeNativeSessionIdRef.current) return;
      if (value.type !== 'call-reject' && !isCurrentCall(callRef, value.callId)) return;
      return request('sendMediaSignal', { signal: value }, { nativeSessionId, silent: true });
    }, signal);
  }, [request]);

  const ensurePeerConnection = useCallback(
    async (callId, stream, remoteDescription) => {
      if (pcRef.current) return pcRef.current;
      if (!supportsPqMediaTransforms())
        throw new Error(
          'This Electron runtime cannot provide mandatory GPQ-Media/2 encoded-frame encryption. Unwrapped calls are disabled.',
        );
      const keys = await request('getMediaKeys', { callId }, { nativeSessionId: callRef.current.nativeSessionId });
      if (!isCurrentCall(callRef, callId)) throw new Error('The call ended during route setup');
      const pc = new RTCPeerConnection({
        iceServers: [
          { urls: 'stun:stun.l.google.com:19302' },
          { urls: 'stun:stun1.l.google.com:19302' },
        ],
        bundlePolicy: 'max-bundle',
        encodedInsertableStreams: true,
      });
      pcRef.current = pc;
      mediaKeysRef.current = keys;
      const pendingTracks = new Set();
      let protectedReceivers = null;
      const publishRemoteTrack = (receiver) => {
        if (pcRef.current !== pc) return;
        if (!protectedReceivers) {
          pendingTracks.add(receiver);
          return;
        }
        if (!protectedReceivers.has(receiver)) return;
        const track = receiver.track;
        setRemoteStream((previous) => {
          const tracks = previous?.getTracks() || [];
          if (tracks.some(existing => existing.id === track.id)) return previous;
          return new MediaStream([...tracks, track]);
        });
      };
      pc.ontrack = (event) => publishRemoteTrack(event.receiver);
      // Apply an incoming offer before attaching media. Otherwise Chromium can
      // create new receivers for its m-lines, leaving transforms on unused ones.
      if (remoteDescription) await pc.setRemoteDescription(remoteDescription);
      const audio = pc.getTransceivers().find(item => item.receiver.track.kind === 'audio') || pc.addTransceiver('audio', { direction: 'sendrecv' });
      const video = pc.getTransceivers().find(item => item.receiver.track.kind === 'video') || pc.addTransceiver('video', { direction: 'sendrecv' });
      audio.direction = 'sendrecv';
      video.direction = 'sendrecv';
      const codecPlan = await configureCodecPreferences(audio, video, prefs);
      if (pcRef.current !== pc) throw new Error('The call ended during route setup');
      setHardwareMedia((previous) => ({ ...previous, ...codecPlan }));
      installMediaTransform(audio.sender, 'encrypt', 'audio', keys);
      installMediaTransform(audio.receiver, 'decrypt', 'audio', keys);
      installMediaTransform(video.sender, 'encrypt', 'video', keys);
      installMediaTransform(video.receiver, 'decrypt', 'video', keys);
      protectedReceivers = new Set([audio.receiver, video.receiver]);
      pendingTracks.forEach(publishRemoteTrack);
      pendingTracks.clear();
      setMediaCrypto((previous) => ({
        ...previous,
        supported: true,
        active: true,
        suite: keys.suite || 'GPQ-Media/2',
        epoch: String(keys.epoch || '0'),
      }));
      await Promise.all([
        audio.sender.replaceTrack(stream?.getAudioTracks()[0] || null),
        video.sender.replaceTrack(stream?.getVideoTracks()[0] || null),
      ]);
      await Promise.all([
        tuneSender(audio.sender, 'audio', 'speech'),
        tuneSender(video.sender, 'camera', 'motion'),
      ]);
      pc.onicecandidate = (event) => {
        if (event.candidate && pcRef.current === pc && callRef.current.callId === callId)
          void sendMedia({
            type: 'rtc-candidate',
            callId,
            transport: 'direct-webrtc',
            candidate: event.candidate.toJSON(),
          }).catch(error => {
            if (pcRef.current !== pc) return;
            toast(`Call route negotiation failed: ${error.message}`, 'danger');
            void endCall(true);
          });
      };
      pc.onconnectionstatechange = () => {
        if (pcRef.current !== pc) return;
        if (pc.connectionState === 'connected') {
          callRef.current = { ...callRef.current, state: 'connected', connectedAt: callRef.current.connectedAt ?? performance.now() };
          setCall(callRef.current);
        }
        if (pc.connectionState === 'disconnected' && callRef.current.state === 'connected') {
          callRef.current = { ...callRef.current, state: 'recovering' };
          setCall(callRef.current);
        }
        if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
          toast('The direct media connection dropped. Start a new call to try again.', 'danger');
          void endCall(true);
        }
      };
      return pc;
    },
    [endCall, installMediaTransform, prefs, request, sendMedia],
  );

  const handleMediaSignal = useCallback(
    async (signal) => {
      const transport =
        signal.transport === 'onion-media-v1'
          ? 'onion-media-v1'
          : 'direct-webrtc';
      if (signal.type === 'call-invite') {
        if (
          prefs.trafficCamouflage === 'high-privacy' &&
          transport !== 'onion-media-v1'
        ) {
          await sendMedia({
            type: 'call-reject',
            callId: signal.callId,
            transport,
            reason:
              'High-privacy metadata mode requires Tor onion media and blocks direct WebRTC calls',
          }).catch(() => {});
          return;
        }
        if (transport === 'onion-media-v1') {
          const nativeSessionId = activeNativeSessionIdRef.current;
          const invitation = { callId: signal.callId };
          validatingInviteRef.current = invitation;
          const state = await request('getState', {}, { silent: true, nativeSessionId }).catch(() => null);
          if (validatingInviteRef.current !== invitation) return;
          validatingInviteRef.current = null;
          if (nativeSessionId !== activeNativeSessionIdRef.current) return;
          const peerOnionMediaTypes = Array.isArray(signal.onionMediaTypes)
            ? signal.onionMediaTypes
            : [];
          const localTypes = supportedOnionMediaTypes();
          const requiredPrefix = signal.mode === 'video' ? 'video/' : 'audio/';
          let reason;
          if (!state?.secure || state.diagnostics?.transport !== 'tor-onion-tcp' ||
              mediaTransportForSession(state.diagnostics, prefs) !== 'onion-media-v1') {
            reason = 'The receiving device does not have an active secure Tor connection for this call';
          } else if (signal.mediaSuite !== 'GPQ-AEAD/3') {
            reason = 'The devices could not agree on authenticated Tor call encryption';
          } else if (!localTypes.some(
              (type) =>
                type.startsWith(requiredPrefix) &&
                peerOnionMediaTypes.includes(type),
            )) {
            reason = `The devices have no shared Tor ${signal.mode === 'video' ? 'video' : 'audio'} playback format`;
          }
          if (reason) {
            await sendMedia({
              type: 'call-reject',
              callId: signal.callId,
              transport,
              reason,
            }).catch(() => {});
            return;
          }
        } else {
          if (signal.mediaSuite !== 'GPQ-Media/2') {
            await sendMedia({
              type: 'call-reject',
              callId: signal.callId,
              transport,
              reason:
                'Peer does not support mandatory GPQ-Media/2 media encryption',
            });
            return;
          }
          if (!supportsPqMediaTransforms()) {
            await sendMedia({
              type: 'call-reject',
              callId: signal.callId,
              transport,
              reason:
                'This device cannot provide mandatory GPQ-Media/2 media encryption',
            });
            return;
          }
        }
        if (callRef.current.state !== 'idle' || incomingCall)
          await sendMedia({
            type: 'call-reject',
            callId: signal.callId,
            transport,
            reason: 'Already in a call',
          });
        else
          setIncomingCall({
            callId: signal.callId,
            nativeSessionId: activeNativeSessionIdRef.current,
            mode: signal.mode === 'video' ? 'video' : 'voice',
            transport,
            peerOnionMediaTypes:
              transport === 'onion-media-v1' ? signal.onionMediaTypes : [],
          });
        return;
      }
      if (signal.type === 'call-end') {
        if (validatingInviteRef.current?.callId === signal.callId) validatingInviteRef.current = null;
        setIncomingCall(previous => previous?.callId === signal.callId ? null : previous);
      }
      const currentCall = callRef.current;
      if (!isCurrentCall(callRef, signal.callId) || transport !== currentCall.transport) return;
      if (signal.type === 'call-reject') {
        toast(signal.reason || 'Call declined', 'danger');
        await endCall(false);
        return;
      }
      if (signal.type === 'call-end') {
        toast('Call ended');
        await endCall(false);
        return;
      }
      if (signal.type === 'call-accept') {
        if (currentCall.state !== 'calling') return;
        if (currentCall.transport === 'onion-media-v1') {
          const peerOnionMediaTypes = Array.isArray(signal.onionMediaTypes)
            ? signal.onionMediaTypes
            : [];
          const stream = localStreamRef.current;
          const requiredPrefix = stream?.getVideoTracks().length
            ? 'video/'
            : 'audio/';
          if (
            transport !== 'onion-media-v1' ||
            signal.mediaSuite !== 'GPQ-AEAD/3' ||
            !supportedOnionMediaTypes().some(
              (type) =>
                type.startsWith(requiredPrefix) &&
                peerOnionMediaTypes.includes(type),
            )
          ) {
            toast(
              'The peer did not confirm a mutually supported authenticated Tor onion media format',
              'danger',
            );
            await endCall(true);
            return;
          }
          callRef.current = {
            ...currentCall,
            state: 'connected',
            connectedAt: performance.now(),
            peerOnionMediaTypes,
          };
          setCall(callRef.current);
          await startOnionRecorder(
            signal.callId,
            stream,
            stream?.getVideoTracks().length ? 'video' : 'audio',
          );
          return;
        }
        if (signal.mediaSuite !== 'GPQ-Media/2') {
          toast(
            'The peer did not confirm GPQ-Media/2; the call was blocked',
            'danger',
          );
          await endCall(true);
          return;
        }
        callRef.current = { ...currentCall, state: 'connecting' };
        setCall(callRef.current);
        const pc = await ensurePeerConnection(
          signal.callId,
          localStreamRef.current,
        );
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await sendMedia({
          type: 'rtc-description',
          callId: signal.callId,
          transport: 'direct-webrtc',
          description: pc.localDescription.toJSON(),
        });
        return;
      }
      if (currentCall.transport === 'onion-media-v1') {
        if (signal.type === 'screen-state' && signal.sharing === false)
          destroyOnionSinkSlot('screen');
        return;
      }
      if (!['connecting', 'connected', 'recovering'].includes(currentCall.state)) return;
      if (signal.type === 'rtc-description') {
        const existing = pcRef.current;
        const isOffer = signal.description.type === 'offer';
        if (isOffer ? existing : existing?.signalingState !== 'have-local-offer') return;
        const pc = await ensurePeerConnection(
          signal.callId,
          localStreamRef.current,
          existing ? undefined : signal.description,
        );
        if (existing) await pc.setRemoteDescription(signal.description);
        for (const candidate of pendingCandidatesRef.current.splice(0))
          await pc.addIceCandidate(candidate);
        if (isOffer) {
          const answer = await pc.createAnswer();
          await pc.setLocalDescription(answer);
          await sendMedia({
            type: 'rtc-description',
            callId: signal.callId,
            transport: 'direct-webrtc',
            description: pc.localDescription.toJSON(),
          });
        }
        return;
      }
      if (signal.type === 'rtc-candidate' && signal.candidate) {
        if (pcRef.current?.remoteDescription)
          await pcRef.current.addIceCandidate(signal.candidate);
        else {
          if (pendingCandidatesRef.current.length >= 64)
            throw new Error('The peer sent too many ICE candidates before its description');
          pendingCandidatesRef.current.push(signal.candidate);
        }
      }
    },
    [
      destroyOnionSinkSlot,
      endCall,
      ensurePeerConnection,
      incomingCall,
      prefs,
      request,
      sendMedia,
      startOnionRecorder,
      toast,
    ],
  );

  const incomingMediaQueue = useRef({ tail: Promise.resolve(), pending: 0 });
  const handleQueuedMediaSignal = useCallback((signal) => {
    if (['rtc-description', 'rtc-candidate', 'call-accept'].includes(signal.type)) {
      if (!isCurrentCall(callRef, signal.callId)) return Promise.resolve();
      return queueMediaSignal(incomingMediaQueue.current, handleMediaSignal, signal);
    }
    return handleMediaSignal(signal);
  }, [handleMediaSignal]);

  const startCall = async (mode) => {
    if (!ready || incomingCall || callRef.current.state !== 'idle') return;
    const callId = uuid();
    const nativeSessionId = activeNativeSessionIdRef.current;
    const preparing = { state: 'preparing', callId, nativeSessionId, mode, transport: '', peerOnionMediaTypes: [] };
    callRef.current = preparing;
    setCall(preparing);
    try {
      const state = await request('getState', {}, { silent: true, nativeSessionId });
      if (!isCurrentCall(callRef, callId)) return;
      const transport = state?.secure && nativeSessionId === activeNativeSessionIdRef.current
        ? mediaTransportForSession(state.diagnostics, prefs) : '';
      if (!transport)
        throw new Error('No active secure-session transport is available for this call');
      callRef.current = { ...preparing, transport };
      setCall(callRef.current);
      if (
        prefs.trafficCamouflage === 'high-privacy' &&
        transport !== 'onion-media-v1'
      )
        throw new Error(
          'High-privacy metadata mode requires an active Tor onion connection for voice and video calls',
        );
      await authorizeConversation({
        contact: currentContact,
        action: 'call',
        transport:
          transport === 'onion-media-v1' ? 'onion-media-v1' : 'direct-webrtc',
        warnCapture: true,
      });
      if (transport === 'direct-webrtc' && !supportsPqMediaTransforms())
        throw new Error(
          'Mandatory GPQ-Media/2 media encryption is unsupported; the call was not started',
        );
      const onionMediaTypes =
        transport === 'onion-media-v1' ? supportedOnionMediaTypes() : [];
      const requiredPrefix = mode === 'video' ? 'video/' : 'audio/';
      if (
        transport === 'onion-media-v1' &&
        !onionMediaTypes.some((type) => type.startsWith(requiredPrefix))
      )
        throw new Error(
          'This device has no compatible MediaRecorder/MediaSource format for the requested Tor onion call',
        );
      if (!isCurrentCall(callRef, callId)) return;
      const stream = await acquireMedia(mode, callId);
      if (!stream || !isCurrentCall(callRef, callId)) return;
      await queueCallActiveTransition(
        callActiveTransitionRef,
        `active:${callId}`,
        () => request('setCallActive', {
          active: true,
          callId,
          securityContext: {
            contactId: currentContact?.id || '',
            action: 'call',
            transport: transport === 'onion-media-v1' ? 'onion-media-v1' : 'direct-webrtc',
            identityVerified: ready,
            protocolVersion: peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION,
          },
        }, { nativeSessionId }),
      );
      if (!isCurrentCall(callRef, callId)) return;
      const nextCall = {
        state: 'calling',
        callId,
        nativeSessionId,
        mode,
        transport,
        peerOnionMediaTypes: [],
      };
      callRef.current = nextCall;
      setCall(nextCall);
      await sendMedia({
        type: 'call-invite',
        callId,
        mode,
        transport,
        mediaSuite:
          transport === 'onion-media-v1' ? 'GPQ-AEAD/3' : 'GPQ-Media/2',
        ...(transport === 'onion-media-v1' ? { onionMediaTypes } : {}),
      });
    } catch (error) {
      if (!isCurrentCall(callRef, callId)) return;
      void endCall(true);
      toast(`Could not start call: ${describeCallSetupError(error)}`, 'danger');
    }
  };

  const acceptCall = async () => {
    if (!incomingCall || callRef.current.state !== 'idle') return;
    const { callId, nativeSessionId } = incomingCall;
    const preparing = { ...incomingCall, state: 'preparing', incoming: true };
    callRef.current = preparing;
    setCall(preparing);
    setIncomingCall(null);
    try {
      const state = await request('getState', {}, { silent: true, nativeSessionId });
      if (!isCurrentCall(callRef, callId)) return;
      if (!state?.secure || nativeSessionId !== activeNativeSessionIdRef.current ||
          mediaTransportForSession(state.diagnostics, prefs) !== incomingCall.transport)
        throw new Error('The secure conversation route changed. Ask the other person to call again.');
      if (
        prefs.trafficCamouflage === 'high-privacy' &&
        incomingCall.transport !== 'onion-media-v1'
      )
        throw new Error(
          'High-privacy metadata mode requires Tor onion media and blocks direct WebRTC calls',
        );
      await authorizeConversation({
        contact: currentContact,
        action: 'call',
        transport:
          incomingCall.transport === 'onion-media-v1'
            ? 'onion-media-v1'
            : 'direct-webrtc',
        warnCapture: true,
      });
      if (
        incomingCall.transport === 'direct-webrtc' &&
        !supportsPqMediaTransforms()
      )
        throw new Error(
          'Mandatory GPQ-Media/2 media encryption is unsupported; the call was not accepted',
        );
      if (!isCurrentCall(callRef, callId)) return;
      const stream = await acquireMedia(incomingCall.mode, callId);
      if (!stream || !isCurrentCall(callRef, callId)) return;
      await queueCallActiveTransition(
        callActiveTransitionRef,
        `active:${incomingCall.callId}`,
        () => request('setCallActive', {
          active: true,
          callId: incomingCall.callId,
          securityContext: {
            contactId: currentContact?.id || '',
            action: 'call',
            transport: incomingCall.transport === 'onion-media-v1' ? 'onion-media-v1' : 'direct-webrtc',
            identityVerified: ready,
            protocolVersion: peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION,
          },
        }, { nativeSessionId }),
      );
      if (!isCurrentCall(callRef, callId)) return;
      const onionMediaTypes =
        incomingCall.transport === 'onion-media-v1'
          ? supportedOnionMediaTypes()
          : [];
      const nextCall = {
        state:
          incomingCall.transport === 'onion-media-v1'
            ? 'connected'
            : 'connecting',
        callId: incomingCall.callId,
        nativeSessionId,
        connectedAt: incomingCall.transport === 'onion-media-v1' ? performance.now() : null,
        mode: incomingCall.mode,
        transport: incomingCall.transport,
        peerOnionMediaTypes: incomingCall.peerOnionMediaTypes || [],
      };
      callRef.current = nextCall;
      setCall(nextCall);
      await sendMedia({
        type: 'call-accept',
        callId: incomingCall.callId,
        mode: incomingCall.mode,
        transport: incomingCall.transport,
        mediaSuite:
          incomingCall.transport === 'onion-media-v1'
            ? 'GPQ-AEAD/3'
            : 'GPQ-Media/2',
        ...(incomingCall.transport === 'onion-media-v1'
          ? { onionMediaTypes }
          : {}),
      });
      if (isCurrentCall(callRef, callId) && incomingCall.transport === 'onion-media-v1')
        await startOnionRecorder(
          incomingCall.callId,
          stream,
          stream.getVideoTracks().length ? 'video' : 'audio',
        );
    } catch (error) {
      if (!isCurrentCall(callRef, callId)) return;
      toast(`Could not answer call: ${describeCallSetupError(error)}`, 'danger');
      await sendMedia({
        type: 'call-reject',
        callId: incomingCall.callId,
        transport: incomingCall.transport,
        reason: 'The other participant could not start call media.',
      }).catch(() => {});
      if (isCurrentCall(callRef, callId)) await endCall(false);
    }
  };

  const rejectCall = async () => {
    if (!incomingCall) return;
    await sendMedia({
      type: 'call-reject',
      callId: incomingCall.callId,
      transport: incomingCall.transport,
      reason: 'Declined',
    }).catch(() => {});
    setIncomingCall(null);
  };

  const toggleMute = useCallback(() => {
    const next = !muted;
    if (callRef.current.state === 'ending') return;
    if (prefs.pushToTalk) microphoneGateRef.current = false;
    applyMicrophoneGate(localStreamRef.current, micGainRef.current, {
      allowed: !next && microphoneGateRef.current,
      padded: prefs.trafficCamouflage === 'high-privacy' && callRef.current.transport === 'onion-media-v1',
      volume: prefs.microphoneVolume,
    });
    setMuted(next);
  }, [muted, prefs.microphoneVolume, prefs.pushToTalk, prefs.trafficCamouflage]);

  const changeCamera = async () => {
    const expectedCallId = callRef.current.callId;
    if (!expectedCallId || callRef.current.state === 'ending') return;
    if (callRef.current.transport === 'onion-media-v1') {
      if (cameraEnabled) {
        const audioTracks = localStreamRef.current?.getAudioTracks() || [];
        localStreamRef.current
          ?.getVideoTracks()
          .forEach((track) => track.stop());
        if (
          cameraStreamRef.current &&
          cameraStreamRef.current !== rawMicStreamRef.current
        )
          stopStream(cameraStreamRef.current);
        const next = new MediaStream(audioTracks);
        localStreamRef.current = next;
        cameraStreamRef.current = null;
        setLocalStream(next);
        setCameraEnabled(false);
        await startOnionRecorder(callRef.current.callId, next, 'audio');
        await sendMedia({
          type: 'media-state',
          callId: callRef.current.callId,
          transport: 'onion-media-v1',
          camera: false,
        });
        return;
      }
      const constraints = prefs.videoinput
        ? { video: { deviceId: { exact: prefs.videoinput }, width: { ideal: 640, max: 640 }, height: { ideal: 360, max: 360 }, frameRate: { ideal: 12, max: 15 } } }
        : { video: { width: { ideal: 640, max: 640 }, height: { ideal: 360, max: 360 }, frameRate: { ideal: 12, max: 15 } } };
      const camera = await navigator.mediaDevices.getUserMedia(constraints);
      if (callRef.current.callId !== expectedCallId || callRef.current.state === 'ending') { stopStream(camera); return; }
      const track = camera.getVideoTracks()[0];
      if (!track)
        throw new Error('The selected camera did not provide a video track');
      track.contentHint = 'motion';
      cameraStreamRef.current = camera;
      const next = new MediaStream([
        ...(localStreamRef.current?.getAudioTracks() || []),
        track,
      ]);
      localStreamRef.current = next;
      setLocalStream(next);
      setCameraEnabled(true);
      await startOnionRecorder(callRef.current.callId, next, 'video');
      await sendMedia({
        type: 'media-state',
        callId: callRef.current.callId,
        transport: 'onion-media-v1',
        camera: true,
      });
      return;
    }
    const sender = pcRef.current
      ?.getSenders()
      .find((item) => item.track?.kind === 'video' || item.track === null);
    if (cameraEnabled) {
      if (!screenSharing) await sender?.replaceTrack(null);
      cameraStreamRef.current?.getVideoTracks().forEach(track => track.stop());
      cameraStreamRef.current = null;
      if (!screenSharing) {
        const next = new MediaStream(localStreamRef.current?.getAudioTracks() || []);
        localStreamRef.current = next;
        setLocalStream(next);
      }
      setCameraEnabled(false);
      return;
    }
    const constraints = prefs.videoinput
      ? { video: { deviceId: { exact: prefs.videoinput } } }
      : { video: true };
    const stream = await navigator.mediaDevices.getUserMedia(constraints);
    if (callRef.current.callId !== expectedCallId || callRef.current.state === 'ending') { stopStream(stream); return; }
    const track = stream.getVideoTracks()[0];
    cameraStreamRef.current = stream;
    track.contentHint = 'motion';
    if (!screenSharing) {
      await sender?.replaceTrack(track);
      await tuneSender(sender, 'camera', 'motion');
      const next = new MediaStream([
        ...(localStreamRef.current?.getAudioTracks() || []),
        track,
      ]);
      localStreamRef.current = next;
      setLocalStream(next);
    }
    setCameraEnabled(true);
  };

  const toggleCamera = async () => {
    if (cameraBusyRef.current) return;
    cameraBusyRef.current = true;
    setCameraBusy(true);
    try {
      await changeCamera();
    } catch (error) {
      const current = callRef.current;
      if (current.callId && current.state !== 'ending' && current.transport === 'onion-media-v1') {
        localStreamRef.current?.getVideoTracks().forEach(track => track.stop());
        const voice = new MediaStream(localStreamRef.current?.getAudioTracks() || []);
        localStreamRef.current = voice;
        setLocalStream(voice);
        setCameraEnabled(false);
        try { await startOnionRecorder(current.callId, voice, 'audio'); }
        catch (recovery) { toast(`Could not restore microphone streaming: ${recovery.message}`, 'danger'); }
      }
      toast(`Camera could not start. ${error.message || error}`, 'danger');
    } finally {
      cameraBusyRef.current = false;
      setCameraBusy(false);
    }
  };

  const startScreenShare = async (sourceId) => {
    if (screenDialogTarget === 'group') {
      try {
        await groupMediaControllerRef.current?.shareScreenSource(sourceId);
        setScreenDialog(false);
        setScreenSources([]);
        setScreenDialogTarget('direct');
      } catch (error) {
        toast(error.message || 'Unable to start group screen sharing', 'danger');
      }
      return;
    }
    const expectedCallId = callRef.current.callId;
    if (!expectedCallId || callRef.current.state === 'ending') return;
    let stream;
    try {
      stream = await captureDesktopSource(sourceId, {
        ...prefs,
        screenQuality: prefs.screenQuality,
        screenFrameRate: prefs.screenFrameRate,
      });
    } catch (error) {
      toast(error.message || 'Unable to start screen sharing', 'danger');
      return;
    }
    if (callRef.current.callId !== expectedCallId || callRef.current.state === 'ending') {
      await releaseDesktopCapture(stream);
      stopStream(stream);
      return;
    }
    const track = stream.getVideoTracks()[0];
    await track
      ?.applyConstraints?.({ cursor: prefs.screenCursor })
      .catch(() => {});
    if (!isCurrentCall(callRef, expectedCallId)) {
      await releaseDesktopCapture(stream);
      stopStream(stream);
      return;
    }
    if (track)
      track.contentHint =
        prefs.screenContentMode === 'motion' ? 'motion' : 'detail';
    if (callRef.current.transport === 'onion-media-v1') {
      await releaseDesktopCapture(onionScreenStreamRef.current);
      stopStream(onionScreenStreamRef.current);
      onionScreenStreamRef.current = stream;
      await startOnionRecorder(callRef.current.callId, stream, 'screen');
      setScreenSharing(true);
      setScreenPaused(false);
      setScreenDialog(false);
      setScreenSources([]);
      track.onended = () => void stopScreenShare();
      await sendMedia({
        type: 'screen-state',
        callId: callRef.current.callId,
        transport: 'onion-media-v1',
        sharing: true,
        quality: prefs.screenQuality,
        frameRate: prefs.screenFrameRate,
      });
      return;
    }
    const sender = pcRef.current
      ?.getSenders()
      .find((item) => item.track?.kind === 'video' || item.track === null);
    await sender?.replaceTrack(track);
    if (sender) await clearCameraQuality(sender).catch(() => {});
    await tuneSender(sender, 'screen', track?.contentHint || 'detail');
    const next = new MediaStream([
      ...(localStreamRef.current?.getAudioTracks() || []),
      track,
    ]);
    localStreamRef.current = next;
    setLocalStream(next);
    setScreenSharing(true);
    setScreenPaused(false);
    setScreenDialog(false);
    setScreenSources([]);
    track.onended = () => void stopScreenShare();
    await sendMedia({
      type: 'screen-state',
      callId: call.callId,
      transport: 'direct-webrtc',
      sharing: true,
      quality: prefs.screenQuality,
      frameRate: prefs.screenFrameRate,
    });
  };

  const stopScreenShare = async () => {
    if (callRef.current.transport === 'onion-media-v1') {
      const { callId } = callRef.current;
      const stream = onionScreenStreamRef.current;
      if (!stream) return;
      onionScreenStreamRef.current = null;
      const stopped = stopOnionRecorder('screen');
      stopStream(stream);
      const notified = sendMedia({
        type: 'screen-state',
        callId,
        transport: 'onion-media-v1',
        sharing: false,
      }).catch(() => {});
      try {
        await Promise.all([stopped, releaseDesktopCapture(stream), notified]);
      } finally {
        if (callRef.current.callId === callId) {
          setScreenSharing(false);
          setScreenPaused(false);
        }
      }
      return;
    }
    await releaseDesktopCapture(localStreamRef.current);
    const cameraTrack =
      cameraStreamRef.current
        ?.getVideoTracks()
        .find((track) => track.readyState === 'live') || null;
    localStreamRef.current?.getVideoTracks().forEach(track => {
      if (track !== cameraTrack) track.stop();
    });
    const sender = pcRef.current
      ?.getSenders()
      .find((item) => item.track?.kind === 'video');
    await sender?.replaceTrack(cameraTrack);
    await tuneSender(sender, 'camera', 'motion');
    const next = new MediaStream([
      ...(localStreamRef.current?.getAudioTracks() || []),
      ...(cameraTrack ? [cameraTrack] : []),
    ]);
    localStreamRef.current = next;
    setLocalStream(next);
    setScreenSharing(false);
    setScreenPaused(false);
    setCameraEnabled(Boolean(cameraTrack));
    await sendMedia({
      type: 'screen-state',
      callId: call.callId,
      transport: 'direct-webrtc',
      sharing: false,
    }).catch(() => {});
  };

  const chooseScreen = async (target = 'direct') => {
    const sources = await window.gpq.getDesktopSources();
    setScreenSources(sources);
    setScreenDialogTarget(target === 'group' ? 'group' : 'direct');
    setScreenDialog(true);
  };

  const pauseScreen = async () => {
    const next = !screenPaused;
    const stream =
      callRef.current.transport === 'onion-media-v1'
        ? onionScreenStreamRef.current
        : localStreamRef.current;
    stream?.getVideoTracks().forEach((track) => {
      track.enabled = !next;
    });
    setScreenPaused(next);
    await sendMedia({
      type: 'screen-state',
      callId: callRef.current.callId,
      transport: callRef.current.transport || 'direct-webrtc',
      sharing: true,
      paused: next,
    }).catch(() => {});
  };
  return {
    acquireMedia,
    sendMedia,
    ensurePeerConnection,
    handleMediaSignal: handleQueuedMediaSignal,
    startCall,
    acceptCall,
    rejectCall,
    toggleMute,
    toggleCamera,
    cameraBusy,
    startScreenShare,
    stopScreenShare,
    chooseScreen,
    pauseScreen,
  }
}

function describeCallSetupError(error) {
  if (error.name === 'NotAllowedError') return 'Allow microphone and camera access in your operating system’s privacy settings.';
  if (error.name === 'NotFoundError' || error.name === 'OverconstrainedError')
    return 'The selected microphone or camera is unavailable. Choose another device in Settings.';
  if (error.name === 'NotReadableError') return 'The microphone or camera could not be opened. Check whether another app is using it.';
  return error.message;
}
