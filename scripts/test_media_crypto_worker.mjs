import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import { webcrypto, randomBytes } from 'node:crypto';
import { setEncryptedVideoCodecPreferences } from '../ui/src/encryptedVideoCodecs.js';

const messages = [];
let holdKeyImport;
let notifyImportStarted;
const crypto = {
  subtle: {
    encrypt: webcrypto.subtle.encrypt.bind(webcrypto.subtle),
    decrypt: webcrypto.subtle.decrypt.bind(webcrypto.subtle),
    async importKey(...args) {
      if (holdKeyImport) {
        notifyImportStarted();
        await holdKeyImport;
      }
      return webcrypto.subtle.importKey(...args);
    },
  },
};
const context = vm.createContext({ crypto, Uint8Array, DataView, ArrayBuffer, BigInt, Date, Number, Promise, Error, atob, setTimeout, clearTimeout, TransformStream, self: { postMessage: value => messages.push(value) } });
vm.runInContext(await fs.readFile(new URL('../ui/src/mediaCryptoWorker.js', import.meta.url), 'utf8'), context);
await context.installKey(randomBytes(32).toString('base64url'), randomBytes(4).toString('base64url'), '1');
vm.runInContext('state.kindCode = 2', context);
const clear = Uint8Array.from([1,2,3,4,5,6]);
const first = await context.encryptFrame({ data: clear.buffer.slice(0) });
const second = await context.encryptFrame({ data: clear.buffer.slice(0) });
const firstWire = first.data.slice(0), secondWire = second.data.slice(0);
assert.notDeepEqual(new Uint8Array(firstWire), clear);
assert.notDeepEqual(new Uint8Array(firstWire), new Uint8Array(secondWire));
assert.deepEqual(new Uint8Array((await context.decryptFrame(second)).data), clear);
assert.deepEqual(new Uint8Array((await context.decryptFrame(first)).data), clear, 'out-of-order valid frame is accepted within the replay window');
assert.equal(await context.decryptFrame({data: firstWire}), null, 'duplicate is dropped without a call-fatal error');
assert.equal(await context.decryptFrame({data: secondWire}), null);
const next = await context.encryptFrame({data: clear.buffer.slice(0)});
const tampered = new Uint8Array(next.data.slice(0)); tampered[tampered.length-1] ^= 1;
await assert.rejects(context.decryptFrame({data:tampered.buffer}), /operation|decrypt/i);
assert.deepEqual(new Uint8Array((await context.decryptFrame(next)).data), clear, 'failed authentication cannot commit replay state');
await assert.rejects(context.decryptFrame({data:clear.buffer.slice(0)}), /Invalid/);
const delayedFrame = await context.encryptFrame({data:clear.buffer.slice(0)});
const rotate = epoch => context.installKey(randomBytes(32).toString('base64url'), randomBytes(4).toString('base64url'), epoch);
await Promise.all([rotate('2'), rotate('2'), rotate('1')]);
assert.deepEqual(messages.filter(m => m.type === 'media-crypto-key-ready').map(m => m.epoch), ['1', '2']);
assert.deepEqual(new Uint8Array((await context.decryptFrame(delayedFrame)).data), clear, 'The previous receive key remains available during rotation');
assert.equal(await context.decryptFrame({data:firstWire}), null, 'Rotation preserves the previous replay window');
const afterRotation = await context.encryptFrame({data:clear.buffer.slice(0)});
const header = new DataView(afterRotation.data);
assert.equal(header.getBigUint64(6), 2n);
assert.equal(header.getBigUint64(14), 1n);
await rotate('2');
assert.equal(new DataView((await context.encryptFrame({data:clear.buffer.slice(0)})).data).getBigUint64(14), 2n, 'A duplicate update leaves the nonce counter intact');

let releaseKeyImport;
holdKeyImport = new Promise(resolve => { releaseKeyImport = resolve; });
const importStarted = new Promise(resolve => { notifyImportStarted = resolve; });
const pendingRotation = rotate('3');
await importStarted;
context.self.onmessage({data:{type:'wipe'}});
releaseKeyImport();
await pendingRotation;
await assert.rejects(context.encryptFrame({data:clear.buffer.slice(0)}), /unavailable/);
assert.equal(messages.some(m => m.epoch === '3'), false, 'An in-flight import cannot restore keys after wipe');
assert.equal(messages.filter(m=>m.type==='media-crypto-error').length, 0);

const caps = [{mimeType:'video/H264'},{mimeType:'video/VP9'},{mimeType:'video/VP8'},{mimeType:'video/rtx'}];
globalThis.RTCRtpSender = {getCapabilities:()=>({codecs:caps})};
let negotiated;
setEncryptedVideoCodecPreferences({setCodecPreferences:codecs=>{negotiated=codecs;}});
assert.deepEqual(negotiated.map(c=>c.mimeType), ['video/VP9','video/rtx']);
globalThis.RTCRtpSender = {getCapabilities:()=>({codecs:[{mimeType:'video/H264'}]})};
assert.throws(()=>setEncryptedVideoCodecPreferences({setCodecPreferences(){}}), /VP9/);
delete globalThis.RTCRtpSender;
console.log('Encoded media crypto passed: authenticated round trip, nonce uniqueness, out-of-order delivery, replay drop, tamper rejection, wipe, and codec restrictions.');
