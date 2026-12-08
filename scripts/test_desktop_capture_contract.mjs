import assert from 'node:assert/strict';

const listeners = new WeakMap();
const makeStream = () => {
  const track = {
    kind: 'video',
    addEventListener(name, callback) {
      listeners.set(this, { name, callback });
    },
  };
  return {
    track,
    getVideoTracks: () => [track],
    getAudioTracks: () => [],
  };
};

const protectionCalls = [];
globalThis.window = {
  gpq: {
    getContentProtectionStatus: async () => ({ enabled: true, applied: true }),
    setContentProtection: async (enabled) => {
      protectionCalls.push(Boolean(enabled));
      return Boolean(enabled);
    },
  },
};

let legacyAttempts = 0;
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    mediaDevices: {
      getUserMedia: async () => {
        legacyAttempts += 1;
        if (legacyAttempts === 1) throw new Error('Source is not capturable');
        return makeStream();
      },
      getDisplayMedia: async () => makeStream(),
    },
  },
});

const { captureDesktopSource, releaseDesktopCapture } = await import('../ui/src/desktopCapture.js');
const retried = await captureDesktopSource('window:protected', { screenFrameRate: 30 });
assert.equal(legacyAttempts, 2);
assert.deepEqual(protectionCalls, [false]);
await releaseDesktopCapture(retried);
assert.deepEqual(protectionCalls, [false, true]);

protectionCalls.length = 0;
legacyAttempts = 0;
navigator.mediaDevices.getUserMedia = async () => {
  legacyAttempts += 1;
  return makeStream();
};
const normal = await captureDesktopSource('screen:normal', { screenFrameRate: 30 });
assert.equal(legacyAttempts, 1);
assert.deepEqual(protectionCalls, []);
await releaseDesktopCapture(normal);
assert.deepEqual(protectionCalls, []);

protectionCalls.length = 0;
legacyAttempts = 0;
navigator.mediaDevices.getUserMedia = async () => {
  legacyAttempts += 1;
  throw new Error('Legacy capture failed');
};
let pickerAttempts = 0;
navigator.mediaDevices.getDisplayMedia = async () => {
  pickerAttempts += 1;
  return makeStream();
};
const fallback = await captureDesktopSource('window:fallback', { screenFrameRate: 30 });
assert.equal(legacyAttempts, 2);
assert.equal(pickerAttempts, 1);
assert.deepEqual(protectionCalls, [false]);
await releaseDesktopCapture(fallback);
assert.deepEqual(protectionCalls, [false, true]);

console.log('Desktop capture retry, system-picker fallback, and capture-protection restoration contract passed');
