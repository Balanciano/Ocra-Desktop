export function applyMicrophoneGate(stream, gain, { allowed, padded, volume }) {
  if (gain) gain.gain.value = padded && !allowed ? 0 : Math.max(0, Math.min(2, Number(volume) / 100));
  stream?.getAudioTracks().forEach(track => { track.enabled = allowed || (padded && Boolean(gain)); });
}
