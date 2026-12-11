import { sameDeviceFingerprint } from '../electron/deviceFingerprint.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import WebSocket from 'ws';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';

// Real production renderer, native signaling, WebRTC, and encoded-frame workers.
// Only camera/microphone input is synthetic; no call handlers or packets are mocked.
const require = createRequire(import.meta.url);
const root = path.resolve(import.meta.dirname, '..');
const onionDirectMode = process.argv.includes('--tor-direct-policy');
const onionMode = process.argv.includes('--tor') || onionDirectMode;
const networkMode = onionMode && !onionDirectMode ? 'tor' : 'direct';
const torFilesOnly = process.argv.includes('--tor-files-only') || process.argv.includes('--files-only');
const reconnectOnly = process.argv.includes('--reconnect-only') || torFilesOnly;
const automaticHost = process.argv.includes('--automatic-host');
const testBasePort = Number(process.argv.find(value=>value.startsWith('--base-port='))?.split('=')[1] || (onionMode ? 34000 : 30000));
if (!Number.isSafeInteger(testBasePort) || testBasePort < 10000 || testBasePort > 63000) throw new Error('Invalid media fixture port range');
const output = await fs.mkdtemp(path.join(await fs.mkdir(path.join(root, 'test-results', 'media-live'), { recursive: true }).then(() => path.join(root, 'test-results', 'media-live')), 'run-'));
const clients = [];
const tone = path.join(output, 'synthetic-microphone.wav');
const samples = 48000 * 4;
const wav = Buffer.alloc(44 + samples * 2);
wav.write('RIFF',0); wav.writeUInt32LE(wav.length-8,4); wav.write('WAVEfmt ',8); wav.writeUInt32LE(16,16); wav.writeUInt16LE(1,20); wav.writeUInt16LE(1,22); wav.writeUInt32LE(48000,24); wav.writeUInt32LE(96000,28); wav.writeUInt16LE(2,32); wav.writeUInt16LE(16,34); wav.write('data',36); wav.writeUInt32LE(samples*2,40);
const microphoneAmplitude = process.argv.includes('--quiet-mic') ? 500 : 8000;
for(let index=0;index<samples;index++) wav.writeInt16LE(Math.round(microphoneAmplitude*Math.sin(2*Math.PI*440*index/48000)),44+index*2);
await fs.writeFile(tone,wav);
const report = { passed: false, microphoneAmplitude, stages: [], limitations: ['Synthetic microphone/camera on one computer; physical devices and remote networks remain separate tests. Production microphone DSP constraints are used unchanged.'] };
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function wait(check, name, timeout = 45000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) { const result = await check(); if (result) return result; await delay(150); }
  throw new Error(`Timed out: ${name}`);
}
const instrument = `(() => {
  window.__mediaTest = { pcs: [], streams: [], contexts: [], events: [], workerErrors: [], toasts: [], sources: [] };
  const OriginalSource = window.MediaSource;
  window.MediaSource = class extends OriginalSource { constructor(...args) { super(...args); __mediaTest.sources.push(this); } };
  const OriginalWorker = window.Worker;
  window.Worker = class extends OriginalWorker { constructor(...args) { super(...args); this.addEventListener('message', e => { if(e.data?.type === 'media-crypto-error') __mediaTest.workerErrors.push(e.data); }); } };
  document.addEventListener('DOMContentLoaded',()=>new MutationObserver(()=>{ for(const t of document.querySelectorAll('.toast')) if(!__mediaTest.toasts.includes(t.textContent)) __mediaTest.toasts.push(t.textContent); }).observe(document.body,{childList:true,subtree:true}));
  const Original = window.RTCPeerConnection;
  window.RTCPeerConnection = class extends Original { constructor(...args) { super(...args); window.__mediaTest.pcs.push(this); } };
  const OriginalAudio = window.AudioContext;
  window.__mediaTest.probeContext = OriginalAudio;
  window.__mediaTest.probes = [];
  window.AudioContext = class extends OriginalAudio { constructor(...args) { super(...args); window.__mediaTest.contexts.push(this); } };
  const acquire = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  navigator.mediaDevices.getUserMedia = async (constraints) => {
    if (constraints.audio && __mediaTest.holdCallCapture) {
      await new Promise(resolve => { __mediaTest.releaseCallCapture = resolve; });
    }
    if (constraints.video && !constraints.audio && __mediaTest.delayCameraMs) await new Promise(resolve=>setTimeout(resolve,__mediaTest.delayCameraMs));
    if (constraints.video && !constraints.audio && __mediaTest.rejectCameraOnce) { __mediaTest.rejectCameraOnce=false; throw new DOMException('Fixture camera unavailable','NotReadableError'); }
    const stream = await acquire(constraints); window.__mediaTest.streams.push(stream); return stream;
  };
  const OriginalRecorder = window.MediaRecorder;
  window.MediaRecorder = class extends OriginalRecorder {
    start(...args) { super.start(...args); if (__mediaTest.failCameraRecorder && this.stream.getVideoTracks().length) { __mediaTest.failCameraRecorder=false; setTimeout(()=>this.dispatchEvent(new ErrorEvent('error',{error:new DOMException('Fixture camera encoder failed','UnknownError')})),800); } }
  };
})()`;
async function client(label, index) {
  const reserve = net.createServer();
  await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
  const port = reserve.address().port; await new Promise(resolve => reserve.close(resolve));
  const basePort = testBasePort + index * 40;
  const env = { ...process.env, GPQ_TEST_SANDBOX_ROOT: path.join(output, label), GPQ_TEST_CLIENT_LABEL: `MEDIA${label}`, GPQ_TEST_BASE_PORT: String(basePort) };
  if (automaticHost) env.GPQ_TEST_SAVED_LISTENERS='1';
  delete env.ELECTRON_RUN_AS_NODE; delete env.OCRA_DEV_URL;
  const child = spawn(require('electron'), ['.', '--disable-gpu', '--use-fake-device-for-media-stream', `--use-file-for-fake-audio-capture=${tone}`, '--use-fake-ui-for-media-stream', '--mute-audio', `--remote-debugging-port=${port}`], { cwd: root, env, windowsHide: true, stdio: ['ignore','pipe','pipe'] });
  let log = '', socket, sequence = 0; const pending = new Map(), errors = [];
  child.stdout.on('data', b => { log += b; }); child.stderr.on('data', b => { log += b; });
  const result = { label, child, errors, async close() { await result.evaluate?.('setTimeout(()=>window.gpq.close(),0);true').catch(()=>{}); await Promise.race([new Promise(resolve=>child.once('exit',resolve)),delay(4000)]); socket?.close(); if (child.exitCode === null) child.kill(); }, async snapshot() { return { label, errors, log: log.slice(-6000), state: await result.evaluate(`({body:document.body.innerText.slice(-9000), renderedMessages:[...document.querySelectorAll('.message-list .message')].map(element=>({text:element.textContent.slice(0,1024),bounds:element.getBoundingClientRect().toJSON()})),media:window.__mediaTest && {pcs:__mediaTest.pcs.map(p=>({state:p.connectionState,ice:p.iceConnectionState,signaling:p.signalingState})), tracks:__mediaTest.streams.flatMap(s=>s.getTracks().map(t=>({kind:t.kind,state:t.readyState,enabled:t.enabled}))),contexts:__mediaTest.contexts.map(c=>c.state)}})`).catch(e => String(e)) }; } };
  clients.push(result);
  const target = await wait(async () => { try { return (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(p => p.url.includes('dist-ui')); } catch { return false; } }, `${label} renderer`);
  socket = new WebSocket(target.webSocketDebuggerUrl); await new Promise((resolve,reject) => { socket.once('open',resolve); socket.once('error',reject); });
  socket.on('message', bytes => {
    const data = JSON.parse(bytes);
    if (data.method === 'Runtime.exceptionThrown') errors.push(data.params.exceptionDetails.exception?.description || data.params.exceptionDetails.text);
    const entry = pending.get(data.id); if (entry) { pending.delete(data.id); clearTimeout(entry.timer); data.error ? entry.reject(new Error(data.error.message)) : entry.resolve(data.result); }
  });
  result.command = (method, params = {}) => new Promise((resolve,reject) => { const id = ++sequence; const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${label}: ${method} timed out`)); }, onionMode?360000:35000); pending.set(id,{resolve,reject,timer}); socket.send(JSON.stringify({id,method,params})); });
  result.evaluate = async (expression, userGesture = false) => { const r = await result.command('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,userGesture}); if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails)); return r.result?.value; };
  result.api = (method, payload) => result.evaluate(`window.gpq[${JSON.stringify(method)}](${payload === undefined ? '' : JSON.stringify(payload)})`);
  await result.command('Runtime.enable');
  await result.command('Page.enable');
  await result.command('Page.addScriptToEvaluateOnNewDocument',{source:instrument});
  await wait(() => result.evaluate('!!window.gpq'), `${label} preload`);
  await result.evaluate(`(async()=>{ const p = await window.gpq.loadUiPreferences(); await window.gpq.saveUiPreferences({...p,onboardingComplete:true,username:'Media${label}',networkMode:'${networkMode}',directNetworkConsent:${networkMode === 'direct'},torOnly:${networkMode === 'tor'},torSocksPort:${basePort},torControlPort:${basePort+1},onionLocalPort:${basePort+4},trafficCamouflage:'${onionMode?'maximum':'off'}',callQuality:'auto',screenCaptureProtection:false}); ${onionMode ? "await window.gpq.installTor({forceDownload:false});" : ''} await window.gpq.setNetworkMode('${networkMode}'); await window.gpq.nativeSaveSettings({displayName:'Media ${label}',trafficCamouflage:'${onionMode?'maximum':'off'}'}); })()`);
  await result.command('Page.reload');
  await wait(() => result.evaluate('!!window.__mediaTest && !!document.querySelector(".connection-hero")'), `${label} instrumented workspace`);
  await result.evaluate('window.gpq.onEvent(e => { __mediaTest.events.push(e.event==="onionMediaChunk"?{event:e.event,payload:{callId:e.payload.callId,kind:e.payload.kind}}:e); if (__mediaTest.events.length>2000) __mediaTest.events.shift(); }); true');
  return result;
}
async function click(peer, selector) {
  await wait(()=>peer.evaluate(`!!document.querySelector(${JSON.stringify(selector)}) && !document.querySelector(${JSON.stringify(selector)}).disabled`), `enabled control ${selector}`);
  await peer.evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`, true);
}
async function screenshot(peer, name) {
  const capture = await peer.command('Page.captureScreenshot', { format: 'png' });
  await fs.writeFile(path.join(output, `${name}.png`), Buffer.from(capture.data, 'base64'));
}
async function stats(peer) {
  if (onionMode) return peer.evaluate(`({onion:true,chunks:__mediaTest.events.filter(e=>e.event==='onionMediaChunk').length,sources:__mediaTest.sources.map(s=>({state:s.readyState,buffers:s.sourceBuffers.length})),videos:[...document.querySelectorAll('.call-stage video')].map(v=>({width:v.videoWidth,height:v.videoHeight,time:v.currentTime,ready:v.readyState,frames:v.getVideoPlaybackQuality?.().totalVideoFrames || 0})),audio:[...document.querySelectorAll('.call-stage [data-call-audio]')].map(a=>({time:a.currentTime,ready:a.readyState,paused:a.paused,muted:a.muted,src:a.src,currentSrc:a.currentSrc,error:a.error?.message,network:a.networkState,lag:a.buffered.length?a.buffered.end(a.buffered.length-1)-a.currentTime:0})),crypto:document.querySelector('.quality-badge')?.textContent})`);
  return peer.evaluate(`(async()=>{ const pc=__mediaTest.pcs.at(-1); if(!pc)return null; const s=[...((await pc.getStats()).values())]; return {state:pc.connectionState,inbound:s.filter(s=>s.type==='inbound-rtp').map(s=>({kind:s.kind,bytes:s.bytesReceived,packets:s.packetsReceived,frames:s.framesDecoded,energy:s.totalAudioEnergy,samples:s.totalSamplesReceived})),outbound:s.filter(s=>s.type==='outbound-rtp').map(s=>({kind:s.kind,bytes:s.bytesSent,frames:s.framesEncoded})),videos:[...document.querySelectorAll('.call-stage video')].map(v=>({width:v.videoWidth,height:v.videoHeight,time:v.currentTime,ready:v.readyState})),audio:[...document.querySelectorAll('.call-stage audio')].map(a=>({time:a.currentTime,ready:a.readyState,paused:a.paused,muted:a.muted})),crypto:document.querySelector('.quality-badge')?.textContent};})()`);
}
async function step(name, operation) { console.log(`Media live: ${name}`); const start=performance.now(); const result=await operation(); report.stages.push({name,passed:true,durationMs:Math.round(performance.now()-start),...(result ? {observations:result} : {})}); }
async function decodedTone(peer) {
  return peer.evaluate(`(async()=>{
    const element=document.querySelector('[data-call-audio="main"]');
    if(!element)return null;
    let probe=__mediaTest.probes.find(p=>p.element===element);
    if(!probe){
      if (element.readyState < 2 || element.paused) return null;
      const context=new __mediaTest.probeContext();
      // Chromium's captureStream tap can stay silent after muting a WebRTC
      // element. Inspect a clone of its decoded track and verify the playback
      // element separately. MSE has no srcObject and uses the element tap.
      const sourceKind=element.srcObject?'decoded-live-stream':'media-element-capture';
      const stream=element.srcObject ? new MediaStream(element.srcObject.getAudioTracks().map(t=>t.clone())) : element.captureStream();
      if (!stream.getAudioTracks().length) { stream.getTracks().forEach(track=>track.stop()); await context.close(); return null; }
      const source=context.createMediaStreamSource(stream), analyser=context.createAnalyser(), silent=context.createGain(); analyser.fftSize=4096; silent.gain.value=0;
      source.connect(analyser).connect(silent).connect(context.destination); await context.resume();
      probe={element,context,analyser,stream,sourceKind};__mediaTest.probes.push(probe);
    }
    const wave=new Float32Array(probe.analyser.fftSize), spectrum=new Float32Array(probe.analyser.frequencyBinCount);
    probe.analyser.getFloatTimeDomainData(wave);probe.analyser.getFloatFrequencyData(spectrum);
    let sum=0, peak=0;for(const value of wave)sum+=value*value;
    for(let i=1;i<spectrum.length;i++)if(spectrum[i]>spectrum[peak])peak=i;
    return {rms:Math.sqrt(sum/wave.length),peakHz:peak*probe.context.sampleRate/probe.analyser.fftSize,volume:element.volume,muted:element.muted,paused:element.paused,playbackTime:element.currentTime,source:probe.sourceKind,context:probe.context.state,contextTime:probe.context.currentTime};
  })()`);
}
async function closeProbes() {
  await Promise.allSettled(clients.map(async p => p.evaluate?.('Promise.all(__mediaTest.probes.splice(0).map(p=>{p.stream?.getTracks().forEach(t=>t.stop());return p.context.close();}))')));
}
async function hangup(sender) {
  await click(sender,'.call-toolbar .hangup');
  await wait(async()=> (await Promise.all(clients.map(p=>p.evaluate('!document.querySelector(".call-stage,.incoming-call") && __mediaTest.pcs.every(p=>p.connectionState==="closed") && __mediaTest.streams.every(s=>s.getTracks().every(t=>t.readyState==="ended")) && __mediaTest.contexts.every(c=>c.state==="closed")')))).every(Boolean), 'both sides hang up and release media');
  await closeProbes();
}
try {
  const a=await client('A',0), b=await client('B',1);
  await step('real native secure connection and mutual verification',async()=>{
    if (onionMode) {
      const preferences=await a.api('loadUiPreferences');
      const restored=await a.api('createManagedOnion',{host:preferences.torControlHost,port:preferences.torControlPort,localPort:testBasePort+4,virtualPort:443});
      assert.equal(restored.active,true,'The public Tor Settings action must resolve its stored cookie without a raw renderer path');
      const offer=await a.api('nativeCreateOnionOffer',{localPort:testBasePort+4,virtualPort:443});
      await b.api('nativeJoinOnion',{inviteCode:offer.inviteCode});
    } else {
    await a.api('nativeCreateOffer',{});
    const offer=await wait(()=>a.evaluate('__mediaTest.events.find(e=>e.event==="connectionCode" && e.payload.kind==="offer")?.payload.code'),'offer');
    await b.api('nativeCreateAnswer',{code:offer});
    const answer=await wait(()=>b.evaluate('__mediaTest.events.find(e=>e.event==="connectionCode" && e.payload.kind==="answer")?.payload.code'),'answer');
    await a.api('nativeApplyAnswer',{code:answer});
    }
    await wait(async()=> (await Promise.all(clients.map(p=>p.evaluate('__mediaTest.events.some(e=>e.event==="secureEstablished")')))).every(Boolean),'secure state',onionMode?330000:45000);
    const states=await Promise.all(clients.map(p=>p.api('nativeGetState'))); assert.equal(states[0].safetyCode,states[1].safetyCode);
    await Promise.all(clients.map(p=>p.api('nativeVerifySafety',{verified:true})));
    await wait(async()=> (await Promise.all(clients.map(p=>p.evaluate(`!!document.querySelector('button[aria-label="Voice call"]:not(:disabled)')`)))).every(Boolean),'enabled call buttons');
  });
  await step('declined call releases caller devices without capturing at receiver',async()=>{
    const before=await b.evaluate('__mediaTest.streams.length');
    await click(a,'button[aria-label="Voice call"]');
    await wait(()=>b.evaluate('!!document.querySelector(".incoming-call")'),'incoming decline');
    await click(b,'.incoming-call .danger');
    await wait(()=>a.evaluate('!document.querySelector(".call-stage") && __mediaTest.streams.every(s=>s.getTracks().every(t=>t.readyState==="ended"))'),'decline cleanup');
    assert.equal(await b.evaluate('__mediaTest.streams.length'),before);
  });
  await step('caller hangup clears a ringing invite on the receiver', async () => {
    await click(a, 'button[aria-label="Voice call"]');
    await wait(() => b.evaluate('!!document.querySelector(".incoming-call")'), 'ringing on receiver');
    await hangup(a);
  });
  await step('verified peers automatically exchange and persist reconnect capabilities',async()=>{
    let lastRead=0;
    const contacts=await wait(async()=>{if(Date.now()-lastRead<1500)return false;lastRead=Date.now();const result=await Promise.all(clients.map(p=>p.api('loadContacts')));return result.every(list=>list.some(c=>c.permanent && c.mutualConsent && c.endpoints.nostrRelays.length && c.endpoints.nostrPubkey && c.endpoints.rendezvousSecret && c.endpoints.magnetDht)) && result;},'saved pairwise reconnect routes',onionMode?180000:45000);
    report.automaticReconnectContacts=contacts.map(list=>list.map(c=>({fingerprint:c.fingerprint,permanent:c.permanent,relays:c.endpoints.nostrRelays,hasNostr:!!c.endpoints.nostrPubkey,hasDht:!!c.endpoints.magnetDht})));
  });
  await step('saved group round trip preserves canonical bootstrap protection fields',async()=>{
    const group=await a.api('saveGroup',{id:randomUUID(),name:'Media verification group',permanent:false});
    assert.equal(group.bootstrapAbusePolicy.version,1);
    assert.equal(group.bootstrapAbusePolicy.singleUse,true);
    assert.equal(group.bootstrapAbuseStats.version,1);
    const saved=await a.api('loadGroups');
    assert.ok(saved.some(item=>item.id===group.id));
  });
  if (!reconnectOnly && !onionMode) await step('find text in the live conversation and jump between matches', async () => {
    const term = `search-${randomUUID().slice(0, 8)}`;
    const send = async suffix => {
      await a.evaluate('document.querySelector(\'textarea[aria-label^="Message "]\').focus()', true);
      await a.command('Input.insertText', { text: `${term} ${suffix}` });
      await click(a,'button[aria-label="Send message"]');
      await wait(()=>a.evaluate(`document.querySelector('textarea[aria-label^="Message "]')?.value === '' && !!document.querySelector('button[aria-label="Send message"]')`),'message sent and composer ready');
    };
    const formatted = '__underlined__ ~~removed~~ ||hidden||';
    await send(formatted);
    await wait(()=>b.evaluate("document.querySelector('.markdown-lite u')?.textContent === 'underlined' && document.querySelector('.markdown-lite s')?.textContent === 'removed'"), 'received underline and strikethrough');
    const spoiler = '.markdown-lite button.spoiler';
    assert.equal(await b.evaluate(`document.querySelector('${spoiler}').getAttribute('aria-pressed')`),'false');
    for (const expected of ['true', 'false']) {
      await click(b, spoiler);
      await wait(()=>b.evaluate(`document.querySelector('${spoiler}')?.getAttribute('aria-pressed') === '${expected}'`), 'spoiler toggle');
    }
    const composerKey = key => a.evaluate(`(() => { const input = document.querySelector('.composer textarea'); input.focus(); input.dispatchEvent(new KeyboardEvent('keydown', {key:${JSON.stringify(key)}, bubbles:true, cancelable:true})); })()`);
    await composerKey('ArrowUp');
    assert.equal(await a.evaluate("document.querySelector('.composer textarea').value"), `${term} ${formatted}`);
    await composerKey('Escape');
    assert.equal(await a.evaluate("document.querySelector('.composer textarea').value"), '');
    await send('first');
    await send('second');
    await a.evaluate("document.querySelector('.message.outgoing [aria-label=\"Pin for this view\"]').click()", true);
    assert.equal(await a.evaluate("document.querySelectorAll('.message-actions [aria-pressed=true]').length"), 1);
    assert.equal(await b.evaluate("document.querySelectorAll('.message-actions [aria-pressed=true]').length"), 0);
    await wait(()=>b.evaluate(`[...document.querySelectorAll('.message-list article')].filter(e=>e.textContent.includes(${JSON.stringify(term)})).length === 3`),'all searchable messages received');
    await b.evaluate(`window.dispatchEvent(new KeyboardEvent('keydown',{key:'f',ctrlKey:true,cancelable:true}))`);
    await wait(()=>b.evaluate('document.activeElement?.matches(".conversation-find input")'),'message search has focus');
    await b.command('Input.insertText', { text: term.toUpperCase() });
    await wait(()=>b.evaluate('document.querySelector(".conversation-find-match")?.textContent.includes("second")'),'newest search match');
    await click(b,'.conversation-find button[aria-label="Previous result"]');
    await wait(()=>b.evaluate('document.querySelector(".conversation-find-match")?.textContent.includes("first")'),'previous search match');
    await b.evaluate(`[...document.querySelectorAll('.conversation-find button')].find(button=>button.textContent==='Copy result').click()`, true);
    await wait(()=>b.evaluate('document.querySelector(".conversation-find")?.textContent.includes("Copied result")'),'search result copied');
    await b.evaluate(`(() => { const select = document.querySelector('.conversation-find select'); select.value='files'; select.dispatchEvent(new Event('change',{bubbles:true})); })()`);
    await wait(()=>b.evaluate('document.querySelector(".conversation-find [role=status]")?.textContent === "No matches"'),'text hidden by file filter');
    await b.evaluate('document.querySelector(".conversation-find input").dispatchEvent(new KeyboardEvent("keydown",{key:"Escape",bubbles:true,cancelable:true}))');
    assert.equal(await b.evaluate('!!document.querySelector(".conversation-find,.conversation-find-match")'),false);

    await b.evaluate(`(() => { const list=document.querySelector('.message-list'); list.style.flex='none'; list.style.height='64px'; list.scrollTop=0; list.dispatchEvent(new Event('scroll')); })()`);
    await wait(()=>b.evaluate('document.querySelector(".conversation-jump")?.textContent === "Jump to latest"'),'jump control while reading older messages');
    await send('third');
    await wait(()=>b.evaluate('document.querySelector(".conversation-jump")?.textContent.startsWith("1 new")'),'incoming message counted without jumping');
    assert.equal(await b.evaluate('document.querySelector(".message-list").scrollTop'),0);
    await click(b,'.conversation-jump');
    await wait(()=>b.evaluate('!document.querySelector(".conversation-jump") && document.activeElement?.matches(".message-list")'),'jump resets count and focuses chat');
    await b.evaluate(`document.querySelector('.message-list').removeAttribute('style')`);
  });
  if (!reconnectOnly && !onionMode) await step('format and preview a reply, jump to its source, copy text, and open private pins', async () => {
    const original = '.message-list article:last-child';
    const byText = (peer, selector, value) => peer.evaluate(`[...document.querySelectorAll(${JSON.stringify(selector)})].find(el=>el.textContent===${JSON.stringify(value)}).click()`, true);
    await click(b, original + ' button[aria-label="Reply"]');
    await wait(() => b.evaluate('document.activeElement?.matches(".composer textarea")'), 'reply focuses composer');
    await b.command('Input.insertText', { text: 'First line\nSecond line' });
    await b.evaluate('document.querySelector(".composer textarea").select()');
    await click(b, '.composer-formatting summary');
    await byText(b, '.composer-format-actions button', 'Underline');
    assert.equal(await b.evaluate('document.querySelector(".composer textarea").value'), '__First line__\n__Second line__');
    await b.evaluate('document.querySelector(".composer textarea").select()');
    await b.command('Input.insertText', { text: 'Formatted reply' });
    await b.evaluate(`(() => {
      const input = document.querySelector('.composer textarea');
      input.select();
      input.dispatchEvent(new KeyboardEvent('keydown', {key:'b',ctrlKey:true,bubbles:true,cancelable:true}));
    })()`);
    assert.equal(await b.evaluate('document.querySelector(".composer textarea").value'), '**Formatted reply**');
    await byText(b, '.composer-formatting button', 'Preview message');
    await wait(() => b.evaluate('document.querySelector(".composer-preview strong")?.textContent === "Formatted reply"'), 'local draft preview');
    await click(b, 'button[aria-label="Send message"]');
    await wait(() => a.evaluate('document.querySelector(".message-list article:last-child .markdown-lite strong")?.textContent === "Formatted reply"'), 'formatted reply arrives');
    await click(a, '.message-list article:last-child .reply-preview');
    await wait(() => a.evaluate('document.activeElement?.matches(".message") && document.activeElement.textContent.includes("third")'), 'reply source is focused');
    await click(a, original + ' button[aria-label="Copy message text"]');
    await wait(() => a.evaluate('document.querySelector(\'.message-list article:last-child [aria-label="Copy message text"]\').textContent === "Copied"'), 'copy confirms success');
    await byText(a, '.chat-management button', 'Private pins (1)');
    assert.equal(await a.evaluate('document.querySelector(".conversation-find select").value'), 'pinned');
    await byText(a, '.conversation-find button', 'Clear filters');
    assert.equal(await a.evaluate('document.querySelector(".conversation-find select").value'), 'all');
    const category = value => a.evaluate(`(() => { const select=document.querySelector('.conversation-find select'); select.value=${JSON.stringify(value)}; select.dispatchEvent(new Event('change',{bubbles:true})); })()`);
    await category('replies');
    await wait(() => a.evaluate('document.querySelector(".conversation-find-match .markdown-lite").textContent === "Formatted reply"'), 'reply filter');
    await category('messages');
    await byText(a, '.conversation-find button', 'Result list');
    await wait(() => a.evaluate('document.querySelector(".conversation-results")?.textContent.includes("Message with spoiler") && !document.querySelector(".conversation-results").textContent.includes("hidden")'), 'result previews conceal spoilers');
    await click(a, 'button[aria-label="Close message search"]');
  });
  if (!reconnectOnly && !torFilesOnly) await step('the peer applies and acknowledges a durable deletion over typed IPC', async () => {
    const text = 'Delete this fixture message';
    const message = await a.api('nativeSendChat', { text });
    const contains = `document.querySelector('.message-list')?.textContent.includes(${JSON.stringify(text)})`;
    await wait(async () => (await Promise.all([a.evaluate(contains), b.evaluate(contains)])).every(Boolean), 'fixture message on both clients');
    const operation = { id: randomUUID(), kind: 'delete_message', createdAt: new Date().toISOString(), targetId: message.id };
    await a.api('nativeSendCollaborationEvent', { event: { kind: 'deletion_batch', operations: [operation] } });
    const received = await wait(() => b.evaluate(`__mediaTest.events.find(event => event.event === 'chatEvent' && event.payload.kind === 'deletion_batch' && event.payload.direction === 'incoming' && event.payload.operations.some(item => item.targetId === ${JSON.stringify(message.id)}))?.payload.operations[0]`), 'peer received a typed deletion');
    assert.deepEqual(Object.keys(received).sort(), ['createdAt', 'id', 'kind', 'targetId']);
    await wait(() => a.evaluate(`__mediaTest.events.some(event => event.event === 'chatEvent' && event.payload.kind === 'deletion_ack' && event.payload.direction === 'incoming' && event.payload.ids.includes(${JSON.stringify(received.id)}))`), 'sender received peer acknowledgement');
    await wait(async () => (await b.evaluate(contains)) === false, 'deleted message absent on the receiving client');
  });
  if (torFilesOnly) await step(`desktop UI drop, retry, acceptance and bidirectional 8 MiB ${onionMode?'Tor':'direct'} files with SHA-256 verification`,async()=>{
    const proofs=[];
    for(const [sender,receiver] of [[a,b],[b,a]]) {
      const name=`tor-file-${sender.label}-${randomUUID()}.bin`;
      const bytes=randomBytes(8*1024*1024), source=path.join(output,name);
      await fs.writeFile(source,bytes);
      await sender.evaluate(`(()=>{const input=document.createElement('input');input.type='file';input.id='tor-file-fixture';document.body.append(input);})()`);
      const document=await sender.command('DOM.getDocument');
      const node=await sender.command('DOM.querySelector',{nodeId:document.root.nodeId,selector:'#tor-file-fixture'});
      await sender.command('DOM.setFileInputFiles',{nodeId:node.nodeId,files:[source]});
      await sender.evaluate(`(()=>{const input=document.getElementById('tor-file-fixture'),data=new DataTransfer();data.items.add(input.files[0]);window.dispatchEvent(new DragEvent('drop',{dataTransfer:data,bubbles:true,cancelable:true}));input.remove();})()`);
      const offered=await wait(()=>receiver.evaluate(`__mediaTest.events.find(event=>event.event==='incomingFile' && event.payload.fileName===${JSON.stringify(name)})?.payload`),'desktop queued file offer',60000);
      await click(receiver,'.modern-nav button[aria-label="Files"]');
      await wait(()=>receiver.evaluate('!!document.querySelector(".incoming-file-offer")'),'incoming offer card');
      if(sender===a) {
        for(const [width,scale] of [[1380,1],[720,1.6],[480,1.6]]) {
          await receiver.command('Emulation.setDeviceMetricsOverride',{width,height:900,deviceScaleFactor:1,mobile:false});
          await receiver.evaluate(`document.documentElement.style.setProperty('--font-scale','${scale}')`);
          const layout=await receiver.evaluate(`(()=>{const card=document.querySelector('.incoming-file-offer'),buttons=[...card.querySelectorAll('button')];return {overflow:document.documentElement.scrollWidth>innerWidth+1,buttons:buttons.map(button=>{const range=document.createRange();range.selectNodeContents(button);const text=range.getBoundingClientRect(),box=button.getBoundingClientRect();return {width:box.width,height:box.height,clipped:text.left<box.left || text.right>box.right || text.top<box.top || text.bottom>box.bottom};})};})()`);
          assert.equal(layout.overflow,false,JSON.stringify(layout));assert.ok(layout.buttons.every(button=>button.width>=80 && button.height>=34 && !button.clipped),JSON.stringify(layout));
          await screenshot(receiver,`file-offer-${width}-${scale}`);
        }
        await receiver.command('Emulation.setDeviceMetricsOverride',{width:1380,height:900,deviceScaleFactor:1,mobile:false});
        await receiver.evaluate(`document.documentElement.style.setProperty('--font-scale','1')`);
        await click(receiver,'.incoming-offer-actions button:not(.primary)');
        await click(sender,'.modern-nav button[aria-label="Files"]');
        await click(sender,'button[aria-label="Retry transfer"]');
        await wait(()=>receiver.evaluate('!!document.querySelector(".incoming-file-offer")'),'retried file offer');
        report.failedFileRetryPassed=true;
      }
      const eventOffsets=await Promise.all([sender,receiver].map(peer=>peer.evaluate('__mediaTest.events.length')));
      await click(receiver,'.incoming-offer-actions button.primary');
      await wait(async()=> (await Promise.all([sender,receiver].map((peer,index)=>peer.evaluate(`(()=>{const event=__mediaTest.events.slice(${eventOffsets[index]}).find(event=>event.event==='transferFinished' && event.payload.transferId===${JSON.stringify(offered.transferId)});if(event && !event.payload.verified)throw new Error(event.payload.detail);return !!event;})()`)))).every(Boolean),'desktop verified file completion',600000);
      const receiverRoot=path.join(output,receiver.label);
      const destination=(await fs.readdir(receiverRoot,{recursive:true})).find(file=>path.basename(file)===name);
      assert.ok(destination,'The receiver must materialize its verified file');
      const digest=value=>createHash('sha256').update(value).digest('hex');
      const received=await fs.readFile(path.join(receiverRoot,destination));
      assert.equal(digest(received),digest(bytes));
      proofs.push({sender:sender.label,receiver:receiver.label,bytes:received.length,sha256:digest(received)});
    }
    report.torFiles=proofs;
  });
  if (!reconnectOnly) await step('hangup during microphone setup cancels the invite and releases late capture', async () => {
    await a.evaluate('__mediaTest.holdCallCapture=true');
    await click(a,'button[aria-label="Voice call"]');
    await wait(()=>a.evaluate('typeof __mediaTest.releaseCallCapture==="function"'),'pending microphone capture');
    await click(a,'.call-toolbar .hangup');
    await wait(()=>a.evaluate('!document.querySelector(".call-stage")'),'cancelled call stage');
    const before = await a.evaluate('__mediaTest.streams.length');
    await a.evaluate('__mediaTest.holdCallCapture=false; __mediaTest.releaseCallCapture();');
    await wait(()=>a.evaluate(`__mediaTest.streams.length > ${before} && __mediaTest.streams.at(-1).getTracks().every(t=>t.readyState==="ended")`),'late microphone released');
    assert.equal((await a.api('nativeGetState')).diagnostics.callActive, false);
    assert.equal(await b.evaluate('!!document.querySelector(".incoming-call")'), false);
  });
  for(const [mode,sender,receiver] of reconnectOnly ? [] : [['voice',a,b],['video',b,a]]) {
    await step(`${mode} call through production UI and encrypted media workers`,async()=>{
      const inviteStarted = performance.now();
      await click(sender,`button[aria-label="${mode==='voice'?'Voice':'Video'} call"]`);
      await wait(()=>receiver.evaluate('!!document.querySelector(".incoming-call")'),'incoming call');
      const capturesBeforeAccept = await receiver.evaluate('__mediaTest.streams.length');
      const acceptedAt = performance.now();
      await receiver.evaluate(`(() => { const accept = document.querySelector('.incoming-call .primary'); accept.click(); accept.click(); })()`,true);
      const observations=await wait(async()=>{
        const failures=await Promise.all(clients.map(p=>p.evaluate('__mediaTest.workerErrors')));
        if(failures.some(a=>a.length)) throw new Error(`Media worker failure: ${JSON.stringify(failures)}`);
        const observations=await Promise.all(clients.map(stats));
        return observations.every(s=>(onionMode ? s.chunks>0 : s?.state==='connected' && s.inbound.some(i=>i.kind==='audio' && i.bytes>0 && i.energy>0)) && s.audio.some(a=>a.ready>=2 && a.time>0 && !a.paused) && (mode!=='video' || ((onionMode || s.inbound.some(i=>i.kind==='video' && i.frames>5)) && s.videos.length===2 && s.videos.every(v=>v.width>0 && v.time>0)))) && observations;
      },`${mode} decoded audio${mode==='video'?' and video':''}`,60000);
      assert.equal(await receiver.evaluate('__mediaTest.streams.length'), capturesBeforeAccept + 1, 'Repeated accept starts one capture');
      assert.ok(observations.every(s=>s.crypto?.includes(onionMode?'GPQ-AEAD/3':'GPQ-Media/2')));
      const tones=await wait(async()=>{ const current=await Promise.all(clients.map(decodedTone)); report.lastPlaybackTones=current; return current.every(t=>t && t.rms>0.001 && Math.abs(t.peakHz-440)<35 && !t.muted && t.volume>0 && !t.paused && t.playbackTime>0) && current; },'440 Hz microphone signal and active playback on both clients');
      report.stages.push({name:`${mode} decoded microphone signal and active playback on both clients`,passed:true,observations:tones});
      report.callTimings ||= {};
      report.callTimings[mode] = { invitationMs: Math.round(acceptedAt - inviteStarted), acceptanceToAudibleBothMs: Math.round(performance.now() - acceptedAt) };
      await screenshot(receiver, `${mode}-call`);
      return observations;
    });
    if (mode === 'voice') await step('call status, duration and local diagnostics are available', async () => {
      await wait(()=>receiver.evaluate('document.querySelector(".call-status time")?.textContent !== "00:00" && !!document.querySelector(".call-status time")'),'running call timer');
      await click(receiver,'.call-details summary');
      if (!onionMode) await wait(()=>receiver.evaluate('document.querySelector(".call-details-panel dl")?.textContent.includes("Round-trip time")'),'WebRTC quality metrics');
      await receiver.evaluate(`[...document.querySelectorAll('.call-details-panel button')].find(b=>b.textContent.includes('Copy call diagnostics')).click()`,true);
      await wait(()=>receiver.evaluate('__mediaTest.toasts.some(t=>t.includes("Call diagnostics copied"))'),'local diagnostics copied');
      const originalVolume = await receiver.evaluate('document.querySelector(\'[data-call-audio="main"]\').volume');
      await receiver.evaluate('document.querySelector(\'.call-details-panel input[type="range"]\').focus()',true);
      await receiver.command('Input.dispatchKeyEvent',{type:'keyDown',key:'Home',code:'Home',windowsVirtualKeyCode:36});
      await receiver.command('Input.dispatchKeyEvent',{type:'keyUp',key:'Home',code:'Home',windowsVirtualKeyCode:36});
      await wait(()=>receiver.evaluate('document.querySelector(\'[data-call-audio="main"]\').volume === 0'),'per-call volume reaches audio output');
      await receiver.evaluate(`[...document.querySelectorAll('.call-volume-presets button')].find(button=>button.textContent==='25%').click()`,true);
      await wait(()=>receiver.evaluate('document.querySelector(\'[data-call-audio="main"]\').volume === 0.25 && document.querySelector(".call-volume-presets button").getAttribute("aria-pressed") === "true"'),'25% preset reaches audio output');
      await receiver.evaluate(`[...document.querySelectorAll('.call-details-panel button')].find(b=>b.textContent==='Use saved volume').click()`,true);
      await wait(()=>receiver.evaluate(`document.querySelector('[data-call-audio="main"]').volume === ${originalVolume}`),'saved call volume restored');
      if (onionMode) {
        await receiver.evaluate(`document.querySelector('[data-call-audio="main"]').pause(); [...document.querySelectorAll('.call-details-panel button')].find(b=>b.textContent==='Catch up to live').click()`,true);
        await wait(()=>receiver.evaluate(`!document.querySelector('[data-call-audio="main"]').paused`),'catch up resumes Tor playback');
      }
      await click(receiver,'.call-details summary');
    });
    if (mode === 'voice' && !onionMode) await step('connection recovery updates status on the same encrypted peer connection', async () => {
      await sender.evaluate(`(() => { const pc=__mediaTest.pcs.at(-1); Object.defineProperty(pc,'connectionState',{configurable:true,get:()=> 'disconnected'}); pc.dispatchEvent(new Event('connectionstatechange')); })()`);
      await wait(()=>sender.evaluate('document.querySelector(".call-status [role=status]")?.textContent === "Reconnecting media"'),'recovery status');
      await sender.evaluate(`(() => { const pc=__mediaTest.pcs.at(-1); delete pc.connectionState; pc.dispatchEvent(new Event('connectionstatechange')); })()`);
      await wait(()=>sender.evaluate('document.querySelector(".call-status [role=status]")?.textContent === "Connected"'),'connected status after recovery');
    });
    if (mode === 'voice' && !onionMode) await step('push-to-talk closes the microphone gate on key release and window blur', async () => {
      const selectNav = name => click(sender, `.modern-nav button[aria-label="${name}"]`);
      const changePushToTalk = async () => {
        await selectNav('Settings');
        await click(sender,'[role=tab][aria-controls$=panel-media]');
        await click(sender,'input[aria-label="Push-to-talk"]');
        await click(sender,'.settings-save button');
        await wait(()=>sender.evaluate('document.querySelector(".settings-save button")?.disabled'),'saved push-to-talk setting');
        await selectNav('Messages');
      };
      const micEnabled = () => sender.evaluate('__mediaTest.pcs.at(-1).getSenders().find(s=>s.track?.kind==="audio").track.enabled');
      await changePushToTalk();
      await wait(()=>sender.evaluate(`!!document.querySelector('button[aria-label="Hold to talk"]')`),'hold-to-talk control');
      assert.equal(await micEnabled(),false);
      await sender.evaluate(`window.dispatchEvent(new KeyboardEvent('keydown',{key:' ',code:'Space',cancelable:true}))`);
      assert.equal(await micEnabled(),true);
      await sender.evaluate(`window.dispatchEvent(new KeyboardEvent('keyup',{key:' ',code:'Space'}))`);
      assert.equal(await micEnabled(),false);
      await sender.evaluate(`window.dispatchEvent(new KeyboardEvent('keydown',{key:' ',code:'Space',cancelable:true})); window.dispatchEvent(new Event('blur'))`);
      assert.equal(await micEnabled(),false);
      await changePushToTalk();
      await wait(micEnabled,'open mic restored after disabling push-to-talk');
    });
    if (mode === 'video') await step('hide self-view locally and reduce direct camera data', async () => {
      await click(sender,'.call-details summary');
      await sender.evaluate(`[...document.querySelectorAll('.call-details-panel button')].find(b=>b.textContent.includes('Hide self-view')).click()`);
      await wait(()=>sender.evaluate('!!document.querySelector(".call-self-view-hidden") && document.querySelector(".call-self-view-hidden").srcObject.getVideoTracks()[0].enabled'),'local preview hidden with camera enabled');
      if (!onionMode) {
        await click(sender,'.call-details-panel input[type="checkbox"]');
        await wait(()=>sender.evaluate('__mediaTest.pcs.at(-1).getSenders().find(s=>s.track?.kind==="video").getParameters().encodings[0].maxBitrate===120000'),'direct camera capped while audio remains enabled');
        assert.equal(await sender.evaluate('__mediaTest.pcs.at(-1).getSenders().find(s=>s.track?.kind==="audio").track.enabled'),true);
        await click(sender,'.call-details-panel input[type="checkbox"]');
      }
      await sender.evaluate(`[...document.querySelectorAll('.call-details-panel button')].find(b=>b.textContent.includes('Show self-view')).click()`);
      await wait(()=>sender.evaluate('!document.querySelector(".call-self-view-hidden")'),'restored self-view');
      await click(sender,'.call-details summary');
    });
    if (mode === 'video') await step('focus, fit, and compact call layouts preserve media playback', async () => {
      const press = (selector, label) => receiver.evaluate(`[...document.querySelectorAll(${JSON.stringify(selector)})].find(button => button.textContent.trim() === ${JSON.stringify(label)}).click()`, true);
      await receiver.evaluate(`window.__layoutFixtureVideo=document.querySelector('.call-remote-tile video'); window.__layoutFixtureAudio=document.querySelector('[data-call-audio="main"]'); true`);
      await click(receiver,'.call-details summary');
      await press('.call-details-panel button','Focus remote video');
      assert.equal(await receiver.evaluate('getComputedStyle(document.querySelector(".call-local-tile")).visibility'),'hidden');
      await receiver.evaluate(`[...document.querySelectorAll('.call-details-panel label')].find(label=>label.textContent.includes('Fit remote video')).querySelector('input').click()`);
      assert.equal(await receiver.evaluate('getComputedStyle(__layoutFixtureVideo).objectFit'),'contain');
      await click(receiver,'.call-details summary');
      const startTime = await receiver.evaluate('__layoutFixtureAudio.currentTime');
      await press('.call-status button','Compact call');
      await wait(() => receiver.evaluate(`document.querySelector('.call-stage-compact') && __layoutFixtureAudio === document.querySelector('[data-call-audio="main"]') && !__layoutFixtureAudio.paused && __layoutFixtureAudio.currentTime > ${startTime}`),'playback keeps advancing in compact layout');
      await press('.call-status button','Expand call');
      assert.equal(await receiver.evaluate('__layoutFixtureVideo === document.querySelector(".call-remote-tile video") && !!document.querySelector(".call-stage-remote-focus:not(.call-stage-compact)")'),true);
      await click(receiver,'.call-details summary');
      await press('.call-details-panel button','Show both participants');
      await click(receiver,'.call-details summary');
    });
    await step(`${mode} mute, deafen, and resume controls`,async()=>{
      await click(sender,'.call-toolbar button:nth-child(1)');
      assert.ok(await sender.evaluate(onionMode ? 'document.querySelector(".call-toolbar button:first-child").classList.contains("off")' : '__mediaTest.pcs.at(-1).getSenders().find(s=>s.track?.kind==="audio").track.enabled===false'));
      await click(sender,'.call-toolbar button:nth-child(1)');
      assert.ok(await sender.evaluate(onionMode ? '!document.querySelector(".call-toolbar button:first-child").classList.contains("off")' : '__mediaTest.pcs.at(-1).getSenders().find(s=>s.track?.kind==="audio").track.enabled===true'));
      await click(receiver,'.call-toolbar button:nth-child(2)');
      assert.ok(await receiver.evaluate('document.querySelector("[data-call-audio]").muted'));
      await click(receiver,'.call-toolbar button:nth-child(2)');
      assert.ok(await receiver.evaluate('!document.querySelector("[data-call-audio]").muted'));
    });
    if (mode === 'voice') await step('workspace navigation preserves the playing call source', async () => {
      const before = await receiver.evaluate(`(() => {
        const element = document.querySelector('[data-call-audio="main"]');
        window.__navigationAudio = element;
        return element.currentTime;
      })()`);
      await click(receiver, '.modern-nav button[aria-label="Files"]');
      await wait(() => receiver.evaluate(`window.__navigationAudio === document.querySelector('[data-call-audio="main"]') && !window.__navigationAudio.paused && window.__navigationAudio.currentTime > ${before}`), 'call keeps playing on the Files tab');
      await click(receiver, '.modern-nav button[aria-label="Messages"]');
      assert.equal(await receiver.evaluate('window.__navigationAudio === document.querySelector(\'[data-call-audio="main"]\')'), true);
      await receiver.evaluate('delete window.__navigationAudio');
    });
    if (mode==='voice') await step('blocked playback exposes an explicit recovery action',async()=>{
      await receiver.evaluate(`(() => {
        const prototype = HTMLMediaElement.prototype;
        const original = prototype.play;
        window.__restoreFixturePlayback = () => { prototype.play = original; };
        prototype.play = function () {
          if (this.matches('[data-call-audio="main"]')) return Promise.reject(new DOMException('Fixture autoplay block','NotAllowedError'));
          return original.call(this);
        };
      })()`);
      try {
        await click(receiver,'.call-toolbar button:nth-child(2)');
        await wait(()=>receiver.evaluate('!!document.querySelector(".call-playback-alert button")'),'playback recovery action');
        await screenshot(receiver, 'playback-recovery');
        await receiver.evaluate(`window.__restoreFixturePlayback(); document.querySelector('.call-playback-alert button').click();`, true);
      } finally {
        await receiver.evaluate('window.__restoreFixturePlayback(); delete window.__restoreFixturePlayback;');
      }
      await wait(()=>receiver.evaluate('!document.querySelector(".call-playback-alert")'),'playback recovery');
      await click(receiver,'.call-toolbar button:nth-child(2)');
      // captureStream may retire its captured track across a mute transition.
      // Tap the resumed element afresh rather than reusing the earlier tap.
      await closeProbes();
      await wait(async()=>{ const tone=await decodedTone(receiver); report.recoveredPlaybackTone=tone; return tone?.rms>0.001 && !tone.muted; },'audible signal after playback recovery');
    });
    if (onionMode && mode==='voice') await step('turn camera on during a Tor voice call, then return to audio-only playback',async()=>{
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(()=>receiver.evaluate(`(() => { const v=document.querySelector('.video-tile:nth-child(2) video[data-call-audio]'); return v && v.videoWidth>0 && v.currentTime>1 && !v.paused && v.getVideoPlaybackQuality().totalVideoFrames>8; })()`),'continuously decoded video upgrade during voice call',60000);
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(()=>receiver.evaluate(`(() => { const a=document.querySelector('audio[data-call-audio]'); return a && a.currentTime>1 && !a.paused; })()`),'audio after camera off',60000);
    });
    if (mode==='voice') await step('camera acquisition failure preserves the active microphone call',async()=>{
      await sender.evaluate('__mediaTest.rejectCameraOnce=true');
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(()=>sender.evaluate('__mediaTest.toasts.some(t=>t.includes("Fixture camera unavailable")) && !!document.querySelector(".call-stage")'),'camera failure reported without hanging up');
      await closeProbes();
      await wait(async()=>{const tone=await decodedTone(receiver);return tone?.rms>0.001 && !tone.paused;},'microphone after camera acquisition failure');
    });
    if (onionMode && mode==='voice') await step('camera encoder failure falls back to decoded voice instead of ending the call',async()=>{
      await sender.evaluate('__mediaTest.failCameraRecorder=true');
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(()=>sender.evaluate('__mediaTest.toasts.some(t=>t.includes("Camera stopped; voice call continues")) && !!document.querySelector(".call-stage")'),'camera encoder recovery',60000);
      await closeProbes();
      await wait(async()=>{const tone=await decodedTone(receiver);return tone?.rms>0.001 && !tone.paused;},'decoded microphone after encoder failure',60000);
    });
    if(mode==='video') await step('camera off and on resumes decoded remote frames',async()=>{
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(()=>sender.evaluate(onionMode ? '!document.querySelector(".call-stage .video-tile:first-child video")' : '__mediaTest.pcs.at(-1).getSenders().filter(s=>s.track?.kind==="video").length===0'),'camera off');
      const baseline=onionMode ? 0 : (await stats(receiver)).inbound.find(s=>s.kind==='video')?.frames || 0;
      await click(sender,'.call-toolbar button:nth-child(3)');
      await wait(async()=> { const s=await stats(receiver); return onionMode ? s.videos.some(v=>v.width>0 && v.time>1) : s.inbound.some(s=>s.kind==='video' && s.frames>baseline+5); },'camera resume');
    });
    if(mode==='video') await step('share the fixture app window, pause/resume, stop capture, and restore camera',async()=>{
      await click(sender,'.call-toolbar button:nth-child(4)');
      await wait(()=>sender.evaluate('!!document.querySelector(".source-grid button")'),'screen source picker');
      await sender.evaluate(`(() => { const b=[...document.querySelectorAll('.source-grid button')].find(b=>/Ocra/i.test(b.textContent)); if(!b)throw new Error('No fixture app window is available for capture'); b.click(); })()`,true);
      await wait(()=>sender.evaluate('document.querySelector(".call-toolbar button:nth-child(4)")?.classList.contains("active")'),'screen share active');
      await click(sender,'.call-toolbar button:nth-child(5)');
      assert.ok(await sender.evaluate('__mediaTest.streams.at(-1).getVideoTracks().every(t=>!t.enabled)'));
      await click(sender,'.call-toolbar button:nth-child(5)');
      const baseline=onionMode ? 0 : (await stats(receiver)).inbound.find(s=>s.kind==='video')?.frames || 0;
      await wait(async()=> onionMode ? receiver.evaluate(`(() => { const v=document.querySelector('video[data-call-audio="screen"]'); return v && v.videoWidth>0 && v.currentTime>1; })()`) : (await stats(receiver)).inbound.some(s=>s.kind==='video' && s.frames>baseline+5),'decoded shared screen',60000);
      await click(sender,'.call-toolbar button:nth-child(4)');
      await wait(()=>sender.evaluate('__mediaTest.streams.at(-1).getVideoTracks().every(t=>t.readyState==="ended")'),'screen capture released');
      if (onionMode) await wait(()=>receiver.evaluate(`!document.querySelector('video[data-call-audio="screen"]') && document.querySelector('video[data-call-audio="main"]')?.currentTime>1`),'main playback survives screen sharing');
    });
    await step(`${mode} hangup releases both peers, tracks, and audio contexts`,async()=>{
      if(mode==='voice') {
        await sender.evaluate('__mediaTest.delayCameraMs=800');
        await click(sender,'.call-toolbar button:nth-child(3)');
      }
      await hangup(sender);
      if(mode==='voice') {
        await delay(1100);
        assert.ok(await sender.evaluate('__mediaTest.streams.every(s=>s.getTracks().every(t=>t.readyState==="ended"))'),'Late camera acquisition survived hangup');
        await sender.evaluate('__mediaTest.delayCameraMs=0');
      }
    });
  }
  if (onionMode && !torFilesOnly) await step('saved peer reconnects into an isolated listener and the UI routes chat and voice to it',async()=>{
    const states=await Promise.all(clients.map(peer=>peer.api('nativeGetState')));
    await Promise.all(clients.map(peer=>peer.api('nativeDisconnect')));
    await wait(async()=> (await Promise.all(clients.map(peer=>peer.evaluate('!document.querySelector(\'button[aria-label="Voice call"]:not(:disabled)\')')))).every(Boolean),'previous connection closes');
    let session, offer;
    if (automaticHost) {
      let lastSessionRead=0;
      session=await wait(async()=> { if(Date.now()-lastSessionRead<1500)return false;lastSessionRead=Date.now();return (await a.api('listNativeSessions')).find(item=>item.label==='Saved connection listener' && sameDeviceFingerprint(item.expectedFingerprint,states[1].identity.fingerprint));},'background saved listener',90000);
      const contact=(await b.api('loadContacts')).find(item=>sameDeviceFingerprint(item.fingerprint,states[0].identity.fingerprint));
      const end=Date.now()+120000;
      while(Date.now()<end) {
        try { offer=await b.api('lookupNostrRendezvous',{relays:contact.endpoints.nostrRelays,nostrPubkey:contact.endpoints.nostrPubkey,rendezvousSecret:contact.endpoints.rendezvousSecret,expectedFingerprint:contact.fingerprint,localFingerprint:states[1].identity.fingerprint}); break; }
        catch(error) { report.lastReconnectLookup=String(error); await delay(5000); }
      }
      assert.ok(offer?.inviteCode,'The background listener must publish a usable invitation on the actual Nostr relays');
    } else {
      session=await a.api('createNativeSession',{label:'Saved connection listener',expectedFingerprint:states[1].identity.fingerprint});
      offer=await a.api('nativeCreateOnionOffer',{nativeSessionId:session.nativeSessionId,localPort:testBasePort+4,virtualPort:443});
    }
    await b.api('nativeJoinOnion',{inviteCode:offer.inviteCode});
    await wait(async()=> (await Promise.all(clients.map(peer=>peer.evaluate('!!document.querySelector(\'button[aria-label="Voice call"]:not(:disabled)\')')))).every(Boolean),'pinned saved peers automatically verify and open the reconnect session',330000);
    assert.equal((await a.api('nativeGetState')).secure,false,'The original primary session must remain untouched');
    assert.equal((await a.api('nativeGetState',{nativeSessionId:session.nativeSessionId})).readyToContinue,true);
    const text='Reconnect UI message '+randomUUID();
    await a.evaluate('document.querySelector(\'textarea[aria-label^="Message "]\').focus()',true);
    await a.command('Input.insertText',{text});
    await click(a,'button[aria-label="Send message"]');
    await wait(()=>b.evaluate(`[...document.querySelectorAll('.message-list .message')].some(element=>element.textContent.includes(${JSON.stringify(text)}))`),'chat rendered through selected reconnect listener',60000);
    await click(a,'button[aria-label="Voice call"]');
    await wait(()=>b.evaluate('!!document.querySelector(".incoming-call")'),'reconnected voice invitation',60000);
    await click(b,'.incoming-call .primary');
    await wait(async()=>{const tones=await Promise.all(clients.map(decodedTone));report.reconnectedTones=tones;return tones.every(tone=>tone?.rms>0.001 && !tone.paused);},'decoded voice on reconnected auxiliary session',60000);
    await hangup(a);
    assert.equal((await a.api('nativeGetState',{nativeSessionId:session.nativeSessionId})).diagnostics.callActive,false,'Hangup must clear the selected listener call, not the idle primary backend');
    await a.api('closeNativeSession',session.nativeSessionId);
  });
  if (!onionMode) await step('group mesh decodes encrypted audio/video with a fixture mailbox and key service',async()=>{
    const built=await build({entryPoints:[path.join(root,'ui/src/groupMeshMedia.js')],bundle:true,format:'esm',write:false,target:'chrome130'});
    const bundle=path.join(output,'groupMeshFixture.mjs');
    await fs.writeFile(bundle,built.outputFiles[0].text);
    await fs.copyFile(path.join(root,'ui/src/mediaCryptoWorker.js'),path.join(output,'mediaCryptoWorker.js'));
    const group={id:crypto.randomUUID(),name:'Media fixture',mailboxSecret:'fixture',mailboxKeyVersion:1,members:['A','B'].map(value=>({fingerprint:value.repeat(64),approved:true}))};
    for(const peer of clients) await peer.evaluate(`(async()=>{
      const {GroupMeshMediaController}=await import(${JSON.stringify(pathToFileURL(bundle).href)});
      window.__groupFixture=${JSON.stringify(group)};
      window.__groupTest={outbox:[],errors:[],incoming:null};
      window.__groupController=new GroupMeshMediaController({
        getLocalFingerprint:()=>${JSON.stringify(peer.label.repeat(64))},getPreferences:()=>({networkMode:'direct'}),
        publish:async(_group,event)=>{__groupTest.outbox.push({...event,id:crypto.randomUUID(),senderFingerprint:${JSON.stringify(peer.label.repeat(64))}});},
        deriveGroupMediaMaterial:async value=>{
          const raw=await crypto.subtle.importKey('raw',new TextEncoder().encode('isolated-test-group-secret'),'HKDF',false,['deriveBits']);
          const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'HKDF',hash:'SHA-256',salt:new TextEncoder().encode(value.callId),info:new TextEncoder().encode(value.senderFingerprint+value.receiverFingerprint+value.kind)},raw,288));
          const enc=b=>btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
          return {keyBase64:enc(bits.slice(0,32)),noncePrefixBase64:enc(bits.slice(32))};
        },
        onError:error=>__groupTest.errors.push(error),onIncoming:invitation=>{__groupTest.incoming=invitation;},
        onRemoteStreams:streams=>{for(const item of streams){for(const tag of ['video','audio']){let v=document.getElementById('fixture-'+tag+item.fingerprint);if(!v){v=document.createElement(tag);v.id='fixture-'+tag+item.fingerprint;v.autoplay=true;v.muted=tag==='video';document.body.append(v);}if(v.srcObject!==item.stream)v.srcObject=item.stream;void v.play().catch(()=>{});}}}
      });
    })()`);
    const pump=async()=>{for(const [sender,receiver] of [[a,b],[b,a]]){const events=await sender.evaluate('__groupTest.outbox.splice(0)');if(events.length) await receiver.evaluate(`__groupController.handleEvents(__groupFixture,${JSON.stringify(events)})`);}};
    await a.evaluate('__groupController.start(__groupFixture,"video")');
    await pump();
    await b.evaluate('__groupController.accept(__groupFixture,__groupTest.incoming)');
    const observations=await wait(async()=>{
      await pump();
      const failures=await Promise.all(clients.map(p=>p.evaluate('__groupTest.errors')));
      assert.ok(failures.every(values=>!values.length),JSON.stringify(failures));
      const current=await Promise.all(clients.map(stats));
      return current.every(s=>s?.state==='connected' && s.inbound.some(i=>i.kind==='audio' && i.energy>0) && s.inbound.some(i=>i.kind==='video' && i.frames>5)) && current;
    },'decoded group media',60000);
    await Promise.all(clients.map(p=>p.evaluate('__groupController.stop(false)')));
    return {scope:'Production group mesh and crypto workers; fixture mailbox delivery and key derivation, not a live Nostr/DHT group',peers:observations};
  });
  if (!onionMode && !reconnectOnly) await step('saved conversation searches loaded text and files across Unicode spellings', async () => {
    const built = await build({
      stdin: { resolveDir:root, loader:'jsx', contents:`
        import React from 'react';
        import { createRoot } from 'react-dom/client';
        import SavedConversation from './ui/src/features/app/views/SavedConversation.jsx';
        import { FileMessage } from './ui/src/features/app/appSupport.jsx';
        export function mount(host) {
          const root=createRoot(host);
          root.render(<><div className="file-card-fixture" style={{position:'absolute',width:'230px',visibility:'hidden'}}>
            <FileMessage message={{name:'Example screenshot attachment.png',size:1800000,mime:'image/png',direction:'incoming',status:'complete'}} transfer={{path:'fixture',status:'complete'}} defenderAvailable />
          </div><SavedConversation contact={{id:'saved-fixture',username:'Saved test contact'}}
            messages={[
              {id:'one',kind:'message',text:'Cafe\\u0301 notes',sentAt:new Date(2025,0,1,23,59).getTime()},
              {id:'two',kind:'file',name:'Café.pdf',direction:'outgoing',sentAt:Date.now()},
              {id:'three',kind:'receipt',text:'Café receipt',sentAt:Date.now()},
              {id:'audio',kind:'file',name:'Voice.ogg'},
              ...Array.from({length:22}, (_, index) => ({id:'history-'+index,kind:'message',text:'History item '+index+(index===0?' https://example.invalid':'')})),
            ]} draft="" networkPaused /></>);
          return () => root.unmount();
        }` },
      bundle:true, format:'esm', write:false, target:'chrome130', define:{'process.env.NODE_ENV':'"production"'},
    });
    const bundle=path.join(output,'savedConversationFixture.mjs');
    await fs.writeFile(bundle,built.outputFiles[0].text);
    await a.evaluate(`(async()=>{
      const {mount}=await import(${JSON.stringify(pathToFileURL(bundle).href)});
      const host=document.createElement('section');
      host.id='saved-search-fixture';
      host.style.cssText='position:fixed;inset:45px;z-index:1000;display:flex;background:var(--bg0)';
      document.body.append(host);
      const unmount=mount(host);
      window.__removeSavedSearchFixture=()=>{unmount();host.remove();};
    })()`);
    try {
      await wait(() => a.evaluate(`(() => {
        const card = document.querySelector('.file-card-fixture .chat-file-card');
        const button = card?.querySelector('button[title="View on Files page"]');
        if (!button) return false;
        const range = document.createRange();
        range.selectNodeContents(button);
        const text = range.getBoundingClientRect();
        const control = button.getBoundingClientRect();
        return text.left >= control.left && text.right <= control.right &&
          control.right <= card.getBoundingClientRect().right;
      })()`), 'Files label and button fit in a narrow chat attachment');
      await click(a,'#saved-search-fixture .conversation-find-toggle button');
      assert.equal(await a.evaluate('document.querySelectorAll("#saved-search-fixture .message-day-divider").length'),2);
      assert.equal(await a.evaluate('document.querySelectorAll("#saved-search-fixture time[datetime][title]").length'),2);
      const setDate = value => a.evaluate(`(() => { const input=document.querySelector('#saved-search-fixture input[type=date]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,${JSON.stringify(value)}); input.dispatchEvent(new Event('input',{bubbles:true})); input.dispatchEvent(new Event('change',{bubbles:true})); })()`);
      await setDate('2025-01-01');
      await wait(()=>a.evaluate('document.querySelector("#saved-search-fixture .conversation-find-match")?.textContent.includes("notes")'),'local calendar date matches the late evening message');
      await setDate('');
      await wait(()=>a.evaluate('document.activeElement?.matches("#saved-search-fixture .conversation-find input")'),'saved message search focus');
      await a.command('Input.insertText',{text:'CAFÉ'});
      await wait(()=>a.evaluate('document.querySelector("#saved-search-fixture .conversation-find [role=status]")?.textContent === "2 of 2"'),'Unicode matches and receipt excluded');
      assert.match(await a.evaluate('document.querySelector("#saved-search-fixture .conversation-find-match")?.textContent'),/Café\.pdf/);
      await a.evaluate(`(() => { const select=document.querySelector('#saved-search-fixture .conversation-find select'); select.value='messages'; select.dispatchEvent(new Event('change',{bubbles:true})); })()`);
      await wait(()=>a.evaluate('document.querySelector("#saved-search-fixture .conversation-find-match")?.textContent.includes("notes")'),'saved message-only results');
      await click(a,'#saved-search-fixture .outgoing [aria-label="Pin for this view"]');
      const filter = (label, value) => a.evaluate(`(() => { const select = document.querySelector('#saved-search-fixture select[aria-label="${label}"]'); select.value='${value}'; select.dispatchEvent(new Event('change',{bubbles:true})); })()`);
      const status = () => a.evaluate('document.querySelector("#saved-search-fixture .conversation-find [role=status]").textContent');
      await filter('Search category','pinned');
      assert.match(await a.evaluate('document.querySelector("#saved-search-fixture .conversation-find-match").textContent'),/Café\.pdf/);
      await filter('Filter by sender','incoming');
      assert.equal(await status(),'No matches');
      await filter('Filter by sender','outgoing');
      assert.equal(await status(),'1 of 1');
      await click(a,'#saved-search-fixture .outgoing [aria-label="Pin for this view"]');
      assert.equal(await status(),'No matches');
      const press = (selector, label) => a.evaluate(`[...document.querySelectorAll('#saved-search-fixture '+${JSON.stringify(selector)})].find(button => button.textContent.trim() === ${JSON.stringify(label)}).click()`, true);
      await press('.conversation-find-toggle button','Attachments');
      await filter('Attachment type','media');
      assert.match(await a.evaluate('document.querySelector("#saved-search-fixture .conversation-results").textContent'),/Voice\.ogg/);
      await filter('Attachment type','documents');
      assert.match(await a.evaluate('document.querySelector("#saved-search-fixture .conversation-results").textContent'),/Café\.pdf/);
      await filter('Search category','links');
      assert.equal(await status(),'1 of 1');
      await filter('Search category','messages');
      await a.command('Input.insertText',{text:'History item'});
      await wait(()=>a.evaluate('document.querySelector("#saved-search-fixture .conversation-result-pages").textContent.includes("21–22 of 22")'),'results are paged');
      await press('.conversation-result-pages button','Previous page');
      await click(a,'#saved-search-fixture .conversation-results li:nth-child(4) button');
      assert.match(await a.evaluate('document.querySelector("#saved-search-fixture .conversation-find-match").textContent'),/History item 3/);
    } finally {
      await a.evaluate('__removeSavedSearchFixture()');
    }
    return { scope:'Production saved-conversation component with fixture mailbox messages' };
  });
  assert.ok(clients.every(p=>p.errors.length===0),'Renderer exceptions');
  report.passed=true;
} catch(error) { report.error=error.stack || String(error); process.exitCode=1; console.error(report.error); }
finally {
  const collect = async read => Promise.all(clients.map(async peer => {
    try { return await read(peer); }
    catch (error) { return { error: String(error) }; }
  }));
  try {
    await closeProbes();
    report.mediaStats=await collect(stats);
    report.nativeStates=await collect(p=>p.api('nativeGetState'));
    report.recentEvents=await collect(p=>p.evaluate('__mediaTest.events.slice(-100)'));
    report.mediaErrors=await collect(p=>p.evaluate('({workers:__mediaTest.workerErrors,toasts:__mediaTest.toasts})'));
    report.clients=await collect(p=>p.snapshot());
    report.transport=onionMode?'tor-onion-tcp':'direct-webrtc';
    await fs.writeFile(path.join(output,'report.json'),JSON.stringify(report,null,2));
    await fs.writeFile(path.join(root,`test-results/media-live/latest${onionMode?'-tor':''}.json`),JSON.stringify({passed:report.passed,report:path.join(output,'report.json')},null,2));
  } finally {
    await Promise.allSettled(clients.map(p=>p.close()));
  }
}
console.log(`Media live ${report.passed?'PASS':'FAIL'}: ${path.join(output,'report.json')}`);
