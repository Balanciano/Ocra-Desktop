import { useEffect, useRef, useState } from 'react';
import { applyMicrophoneGate } from '../../../callMicrophone.js';

export function useCallMicrophone({ call, localStream, muted, prefs, runtimeRefs, activePane }) {
  const [talking, setTalking] = useState(false);
  const controls = useRef(null);
  const track = localStream?.getAudioTracks()[0];
  const { microphoneVolume, pushToTalk, pushToTalkKey, voiceActivation, voiceActivationThreshold, voiceActivationHangoverMs, trafficCamouflage } = prefs;
  const { callId, transport } = call;
  const ending = call.state === 'ending';
  useEffect(() => {
    setTalking(false);
    if (!callId || ending || !track) return;
    const { callRef, microphoneGateRef, localStreamRef, micGainRef, micContextRef, rawMicStreamRef } = runtimeRefs;
    const padded = transport === 'onion-media-v1' && trafficCamouflage === 'high-privacy';
    const apply = open => {
      if (callRef.current.callId !== callId || callRef.current.state === 'ending') return;
      microphoneGateRef.current = open;
      applyMicrophoneGate(localStreamRef.current, micGainRef.current, { allowed: open && !muted, padded, volume: microphoneVolume });
    };
    apply(!pushToTalk && !voiceActivation);

    if (pushToTalk && activePane) {
      const matches = event => event.code === pushToTalkKey || event.key === pushToTalkKey ||
        (event.key === ' ' && pushToTalkKey === 'Space');
      const release = () => {
        apply(false);
        setTalking(false);
      };
      const press = () => {
        if (muted || callRef.current.state === 'ending') return;
        apply(true);
        setTalking(true);
      };
      controls.current = { press, release };
      const down = event => {
        if (!matches(event) || muted || event.repeat || event.defaultPrevented || event.isComposing ||
            event.ctrlKey || event.metaKey || event.altKey ||
            event.target?.closest?.('input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="textbox"]') ||
            (['Space', 'Enter'].includes(event.code) && event.target?.closest?.('button, summary, a[href]'))) return;
        event.preventDefault();
        press();
      };
      const up = event => { if (matches(event)) release(); };
      const onVisibility = () => { if (document.hidden) release(); };
      window.addEventListener('keydown', down);
      window.addEventListener('keyup', up);
      window.addEventListener('blur', release);
      document.addEventListener('visibilitychange', onVisibility);
      return () => {
        controls.current = null;
        window.removeEventListener('keydown', down);
        window.removeEventListener('keyup', up);
        window.removeEventListener('blur', release);
        document.removeEventListener('visibilitychange', onVisibility);
        apply(false);
      };
    }

    if (!pushToTalk && voiceActivation) {
      const context = micContextRef.current;
      const raw = rawMicStreamRef.current;
      if (!context || !raw) return;
      const analyser = context.createAnalyser();
      analyser.fftSize = 256;
      const source = context.createMediaStreamSource(raw);
      source.connect(analyser);
      const samples = new Uint8Array(analyser.frequencyBinCount);
      let activeUntil = 0;
      const timer = setInterval(() => {
        analyser.getByteFrequencyData(samples);
        const average = samples.reduce((sum, value) => sum + value, 0) / samples.length;
        const now = performance.now();
        if (average >= voiceActivationThreshold) activeUntil = now + voiceActivationHangoverMs;
        const open = now < activeUntil;
        if (open !== microphoneGateRef.current) apply(open);
      }, 70);
      return () => {
        clearInterval(timer);
        source.disconnect();
        apply(false);
      };
    }
  }, [activePane, callId, ending, microphoneVolume, muted, pushToTalk, pushToTalkKey, track, trafficCamouflage, transport, voiceActivation, voiceActivationHangoverMs, voiceActivationThreshold]);
  return { talking, press: () => controls.current?.press(), release: () => controls.current?.release() };
}
