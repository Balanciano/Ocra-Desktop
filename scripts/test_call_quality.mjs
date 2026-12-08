import assert from 'node:assert/strict';
import { adaptCameraQuality, applyCameraQuality, clearCameraQuality, readCallQuality } from '../ui/src/callQuality.js';
import { applyMicrophoneGate } from '../ui/src/callMicrophone.js';

function reports(timestamp, received, lost, sent, sendLoss) {
  return new Map(Object.entries({
    transport: { type: 'transport', selectedCandidatePairId: 'selected' },
    selected: { id: 'selected', type: 'candidate-pair', currentRoundTripTime: 0.05, availableOutgoingBitrate: 1_500_000 },
    fallback: { type: 'candidate-pair', state: 'succeeded', nominated: true, currentRoundTripTime: 0.9 },
    opus: { mimeType: 'audio/opus' },
    audio: { id: 'audio', type: 'inbound-rtp', kind: 'audio', codecId: 'opus', timestamp, packetsReceived: received, packetsLost: lost, jitter: 0.03 },
    remoteAudio: { id: 'remoteAudio', type: 'remote-inbound-rtp', timestamp, fractionLost: sendLoss },
    video: { id: 'video', type: 'outbound-rtp', kind: 'video', timestamp, bytesSent: sent },
  }));
}
const first = readCallQuality(reports(1000, 1000, 100, 200000, 0.02));
assert.equal(first.stats.rttMs, 50);
assert.equal(first.stats.audioCodec, 'audio/opus');
assert.equal(first.stats.packetLoss, 0);
const second = readCallQuality(reports(3000, 1095, 105, 275000, 0.12), first.counters);
assert.equal(second.stats.bitrate, 300000);
assert.equal(second.stats.packetLoss, 5);
assert.equal(second.stats.sendLoss, 12);
const replaced = readCallQuality(reports(4000, 5, 1, 900, 0), second.counters);
assert.equal(replaced.stats.bitrate, 0);
assert.equal(replaced.stats.packetLoss, 0);

let adaptive = adaptCameraQuality(null, second.stats);
assert.equal(adaptive.level, 'voice-first');
adaptive = adaptCameraQuality(adaptive, first.stats);
adaptive = adaptCameraQuality(adaptive, first.stats);
assert.equal(adaptive.level, 'voice-first');
adaptive = adaptCameraQuality(adaptive, first.stats);
assert.equal(adaptive.level, 'normal');
assert.equal(adaptCameraQuality(adaptive, { ...first.stats, availableOutgoingBitrate: 700000 }).level, 'reduced');

let parameters = { encodings: [{ priority: 'medium' }] };
let writes = 0;
const sender = {
  getParameters: () => structuredClone(parameters),
  setParameters: async next => { parameters = next; writes++; },
};
await applyCameraQuality(sender, 'voice-first');
assert.deepEqual(parameters.encodings[0], { priority: 'medium', maxBitrate: 120000, scaleResolutionDownBy: 3 });
await applyCameraQuality(sender, 'voice-first');
assert.equal(writes, 1, 'An unchanged cap needs no sender update');
await clearCameraQuality(sender);
assert.deepEqual(parameters.encodings[0], { priority: 'medium' });

const track = { enabled: true };
const stream = { getAudioTracks: () => [track] };
const gain = { gain: { value: 1 } };
applyMicrophoneGate(stream, gain, { allowed: false, padded: false, volume: 75 });
assert.equal(track.enabled, false);
applyMicrophoneGate(stream, gain, { allowed: false, padded: true, volume: 75 });
assert.equal(track.enabled, true, 'Padded calls keep the silent audio track active');
assert.equal(gain.gain.value, 0);
applyMicrophoneGate(stream, gain, { allowed: true, padded: true, volume: 75 });
assert.equal(gain.gain.value, 0.75);
applyMicrophoneGate(stream, null, { allowed: false, padded: true, volume: 75 });
assert.equal(track.enabled, false, 'Without a gain node, mute must still stop microphone audio');
console.log('Call quality and microphone gates passed.');
