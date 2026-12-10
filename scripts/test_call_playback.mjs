import assert from 'node:assert/strict';
import { hasCallMediaSource, playCallMedia, keepCallNearLiveEdge, setCallMediaVolume } from '../ui/src/callPlayback.js';

assert.equal(hasCallMediaSource(null), false);
assert.equal(hasCallMediaSource({ getAttribute: () => null }), false, 'A mounted audio placeholder has no playable source');
assert.equal(hasCallMediaSource({ srcObject: { getAudioTracks: () => [] }, getAttribute: () => null }), false);
assert.equal(hasCallMediaSource({ srcObject: { getAudioTracks: () => [{}] } }), true);
assert.equal(hasCallMediaSource({ getAttribute: name => name === 'src' ? 'blob:call' : null }), true);

const calls = [];
const media = {
  sinkId: 'old',
  set srcObject(_value) { throw new Error('Playback controls must not reload the source'); },
  async setSinkId(id) { calls.push(id); if (id === 'missing') throw new Error('Device unplugged'); this.sinkId = id; },
  async play() { calls.push('play'); },
};
assert.deepEqual(await playCallMedia(media, { volume: 75, muted: false, outputDevice: 'missing' }), { defaultOutput: true });
assert.deepEqual(calls, ['missing', '', 'play']);
assert.equal(media.volume, 0.75);
assert.equal(media.muted, false);
calls.length = 0;
await playCallMedia(media, { volume: 250, muted: true, outputDevice: '' });
assert.deepEqual(calls, ['play'], 'changing mute/volume must preserve an already selected device and source');
assert.equal(media.volume, 1);
assert.equal(media.muted, true);
calls.length = 0;
setCallMediaVolume(media, 0);
assert.equal(media.volume, 0);
assert.equal(media.muted, true);
assert.equal(media.sinkId, '');
assert.deepEqual(calls, [], 'The in-call slider adjusts volume without restarting media or switching devices');
await playCallMedia(media, { volume: Number.NaN });
assert.equal(media.volume, 1);
await assert.rejects(playCallMedia({async play(){throw new Error('Autoplay blocked');}}), /Autoplay blocked/, 'playback failures must reach the retry UI');
await assert.rejects(playCallMedia({sinkId:'old',async setSinkId(){throw new Error('No output device');},async play(){throw new Error('must not play');}}, {outputDevice:''}), /No output device/);
console.log('Call playback passed: source preserved, device fallback, volume bounds, deafen state, and explicit playback failure.');
const live = { currentTime: 3, buffered: { length: 1, start: () => 0, end: () => 12 } };
keepCallNearLiveEdge(live); assert.equal(live.currentTime, 11.65);
live.currentTime=11.2; keepCallNearLiveEdge(live); assert.equal(live.currentTime,11.2);
keepCallNearLiveEdge(live, 0.6); assert.equal(live.currentTime,11.65);
live.srcObject={}; live.currentTime=1; keepCallNearLiveEdge(live); assert.equal(live.currentTime,1,'Never seek a direct MediaStream');
