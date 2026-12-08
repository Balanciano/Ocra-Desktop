let protectionLeaseCount = 0;
let restoreProtection = false;
const releaseByTrack = new WeakMap();

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function acquireProtectionLease() {
  if (protectionLeaseCount === 0) {
    const status = await window.gpq.getContentProtectionStatus().catch(() => null);
    restoreProtection = Boolean(status?.enabled);
    if (restoreProtection) {
      await window.gpq.setContentProtection(false);
      await sleep(140);
    }
  }
  protectionLeaseCount += 1;
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    protectionLeaseCount = Math.max(0, protectionLeaseCount - 1);
    if (protectionLeaseCount === 0 && restoreProtection) {
      restoreProtection = false;
      await window.gpq.setContentProtection(true).catch(() => {});
    }
  };
}

function screenPreset(preferences = {}) {
  if (preferences.screenQuality === 'data-saver') return [1280, 720];
  if (preferences.screenQuality === 'high') return [3840, 2160];
  return [1920, 1080];
}

function legacyConstraints(sourceId, preferences = {}) {
  const [maxWidth, maxHeight] = screenPreset(preferences);
  return {
    audio: preferences.shareSystemAudio
      ? {
          mandatory: {
            chromeMediaSource: 'desktop',
            chromeMediaSourceId: sourceId,
          },
        }
      : false,
    video: {
      mandatory: {
        chromeMediaSource: 'desktop',
        chromeMediaSourceId: sourceId,
        maxWidth,
        maxHeight,
        maxFrameRate: Math.max(1, Math.min(60, Number(preferences.screenFrameRate || 30))),
      },
    },
  };
}

function displayConstraints(preferences = {}) {
  const [width, height] = screenPreset(preferences);
  return {
    audio: Boolean(preferences.shareSystemAudio),
    video: {
      width: { ideal: width },
      height: { ideal: height },
      frameRate: { ideal: Math.max(1, Math.min(60, Number(preferences.screenFrameRate || 30))) },
      cursor: preferences.screenCursor || 'motion',
    },
  };
}

function bindRelease(stream, release) {
  const track = stream?.getVideoTracks?.()[0];
  if (!track) return;
  releaseByTrack.set(track, release);
  track.addEventListener('ended', () => {
    const current = releaseByTrack.get(track);
    if (!current) return;
    releaseByTrack.delete(track);
    void current();
  }, { once: true });
}

async function captureLegacy(sourceId, preferences) {
  return navigator.mediaDevices.getUserMedia(legacyConstraints(sourceId, preferences));
}

export async function captureDesktopSource(sourceId, preferences = {}) {
  let firstError = null;
  try {
    const stream = await captureLegacy(sourceId, preferences);
    const track = stream.getVideoTracks()[0];
    if (!track) throw new Error('The selected source did not provide a screen track');
    return stream;
  } catch (error) {
    firstError = error;
  }

  const release = await acquireProtectionLease();
  try {
    try {
      const stream = await captureLegacy(sourceId, preferences);
      const track = stream.getVideoTracks()[0];
      if (!track) throw new Error('The selected source did not provide a screen track');
      bindRelease(stream, release);
      return stream;
    } catch (retryError) {
      if (typeof navigator.mediaDevices.getDisplayMedia !== 'function') throw retryError;
      try {
        const stream = await navigator.mediaDevices.getDisplayMedia(displayConstraints(preferences));
        const track = stream.getVideoTracks()[0];
        if (!track) throw new Error('The selected source did not provide a screen track');
        bindRelease(stream, release);
        return stream;
      } catch (displayError) {
        const first = String(firstError?.message || firstError || '').trim();
        const retry = String(retryError?.message || retryError || '').trim();
        const display = String(displayError?.message || displayError || '').trim();
        throw new Error(`Screen capture failed. Initial capture: ${first || 'unknown error'}. Retry: ${retry || 'unknown error'}. System picker: ${display || 'unknown error'}.`);
      }
    }
  } catch (error) {
    await release();
    throw error;
  }
}

export async function releaseDesktopCapture(streamOrTrack) {
  const tracks = streamOrTrack?.kind === 'video'
    ? [streamOrTrack]
    : streamOrTrack?.getVideoTracks?.() || [];
  for (const track of tracks) {
    const release = releaseByTrack.get(track);
    if (!release) continue;
    releaseByTrack.delete(track);
    await release();
  }
}
