import { useEffect, useRef } from 'react';
import { adaptCameraQuality, applyCameraQuality, clearCameraQuality, readCallQuality } from '../../../callQuality.js';

export function useDirectCallQuality({ call, quality, saveData, runtimeRefs, setWebRtcStats }) {
  const settings = useRef({ quality, saveData });
  useEffect(() => { settings.current = { quality, saveData }; }, [quality, saveData]);
  const active = call.transport === 'direct-webrtc' &&
    ['connected', 'recovering'].includes(call.state);
  const { pcRef, cameraStreamRef } = runtimeRefs;

  useEffect(() => {
    const pc = pcRef.current;
    if (!active || !pc) return;
    let stopped = false;
    let timer;
    let previous;
    let adaptive;
    let managedSender;
    async function sample() {
      try {
        const reports = await pc.getStats();
        if (stopped || pcRef.current !== pc) return;
        const { stats, counters } = readCallQuality(reports, previous);
        previous = counters;
        adaptive = adaptCameraQuality(adaptive, stats);
        const { quality, saveData } = settings.current;
        const camera = cameraStreamRef.current?.getVideoTracks()[0];
        const sender = camera && pc.getSenders().find(item => item.track === camera);
        const level = saveData || quality === 'data-saver' ? 'voice-first' :
          quality === 'auto' ? adaptive.level : null;
        let cameraQuality = null;
        if (sender && level) {
          const applied = await applyCameraQuality(sender, level).catch(() => false);
          if (applied) {
            managedSender = sender;
            cameraQuality = level;
          }
        } else if (managedSender && sender === managedSender) {
          await clearCameraQuality(sender).then(() => { managedSender = null; }).catch(() => {});
        }
        if (!stopped && pcRef.current === pc) setWebRtcStats({ ...stats, cameraQuality, sampled: true });
      } catch {
        // Stats can be unavailable while the encrypted route is recovering.
      } finally {
        if (!stopped && pcRef.current === pc) timer = setTimeout(sample, 2000);
      }
    }
    void sample();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [active, call.callId, cameraStreamRef, pcRef]);
}
