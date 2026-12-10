// Source attachment belongs to React/the stream binding. Reassigning srcObject
// on a MediaSource element reloads it, so playback controls must leave it alone.
export function keepCallNearLiveEdge(element, maximumLagSeconds = 0.95) {
  if (!element || element.srcObject || !element.buffered?.length) return;
  const end = element.buffered.end(element.buffered.length - 1);
  if (Number.isFinite(end) && end - element.currentTime > maximumLagSeconds)
    element.currentTime = Math.max(element.buffered.start(element.buffered.length - 1), end - 0.35);
}

export function setCallMediaVolume(element, volume) {
  const level = Number(volume);
  element.volume = Math.max(0, Math.min(1, (Number.isFinite(level) ? level : 100) / 100));
}

export function hasCallMediaSource(element) {
  return Boolean(element && (element.srcObject?.getAudioTracks?.().length || element.getAttribute('src')));
}

export async function playCallMedia(element, { volume = 100, muted = false, outputDevice } = {}) {
  setCallMediaVolume(element, volume);
  element.muted = Boolean(muted);
  let defaultOutput = false;
  if (typeof element.setSinkId === 'function' && outputDevice !== undefined && element.sinkId !== outputDevice) {
    try {
      await element.setSinkId(outputDevice);
    } catch (error) {
      if (!outputDevice) throw error;
      await element.setSinkId('');
      defaultOutput = true;
    }
  }
  await element.play();
  return { defaultOutput };
}
