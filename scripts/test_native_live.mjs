import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import net from 'node:net';
import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline';
import { nativeEnvironment } from '../electron/nativeEnvironment.mjs';

const root = path.resolve(import.meta.dirname, '..');
const output = path.join(root, 'test-results', 'native-live');
await fs.mkdir(output, { recursive: true });
const run = await fs.mkdtemp(path.join(output, 'run-'));
const executable = path.join(root, 'backend-runtime', process.platform === 'win32' ? 'OcraBackend.exe' : 'OcraBackend');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function client(label) {
  const directory = path.join(run, label);
  await fs.mkdir(directory, { recursive: true });
  const child = spawn(executable, [], { cwd: directory, env: nativeEnvironment(executable, process.platform, { ...process.env, GPQ_TEST_SANDBOX_ROOT: directory }), windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  const events = []; const pending = new Map(); let stderr = ''; let exited = false;
  child.stderr.on('data', bytes => { stderr = (stderr + bytes).slice(-4000); });
  const abort = error => { exited = true; for (const request of pending.values()) { clearTimeout(request.timer); request.reject(error); } pending.clear(); };
  child.on('error', abort);
  child.on('exit', code => abort(new Error(`Native ${label} exited ${code}: ${stderr}`)));
  readline.createInterface({ input: child.stdout }).on('line', line => {
    const item = JSON.parse(line);
    if (item.type === 'event') { events.push(item); if (events.length > 5000) events.shift(); }
    else if (item.type === 'response' && pending.has(item.id)) {
      const request = pending.get(item.id); pending.delete(item.id); clearTimeout(request.timer);
      if (item.ok) request.resolve(item.data || {}); else request.reject(new Error(`${item.error || 'Native request failed'}`));
    }
  });
  const request = (command, payload = {}) => new Promise((resolve, reject) => {
    if (exited) { reject(new Error(`Native ${label} is offline: ${stderr}`)); return; }
    const id = randomUUID(); const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${label}: ${command} timed out`)); }, 30000);
    pending.set(id, { resolve, reject, timer });
    child.stdin.write(JSON.stringify({ id, command, payload }) + '\n');
  });
  const wait = async (event, predicate = () => true, timeout = 45000) => {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      const found = events.find(item => item.event === event && predicate(item.payload));
      if (found) return found.payload;
      if (exited) throw new Error(`Native ${label} exited while waiting for ${event}: ${stderr}`);
      await delay(30);
    }
    throw new Error(`${label}: ${event} timed out. Recent events: ${events.slice(-10).map(item => item.event + ': ' + (item.payload?.detail || item.payload?.message || '')).join('; ')}`);
  };
  return { request, wait, directory, async close() { if (!exited) await request('shutdown').catch(() => {}); if (!exited) child.kill(); } };
}
const clients = []; const report = { passed: false, stages: [], limits: 'Two local native processes; not a two-machine or Tor/media-device test.' };
const step = async (name, operation) => { console.log(`Native live: ${name}`); await operation(); report.stages.push(name); };
try {
  const a = await client('A'); clients.push(a);
  const b = await client('B'); clients.push(b);
  await step('backend and isolated vault startup', async () => { await Promise.all([a.wait('ready'), b.wait('ready')]); await Promise.all([a.request('getState'), b.request('getState')]); });
  await step('direct transport setup', async () => {
    for (const peer of clients) await peer.request('saveSettings', { displayName: 'Native test', torOnly: false, trafficCamouflage: 'off', receiveDirectory: path.join(peer.directory, 'received') });
    await a.request('createOffer');
    const offer = await a.wait('connectionCode', value => value.kind === 'offer');
    await b.request('createAnswer', { code: offer.code });
    const answer = await b.wait('connectionCode', value => value.kind === 'answer');
    await a.request('applyAnswer', { code: answer.code });
    const [first, second] = await Promise.all([a.wait('secureEstablished'), b.wait('secureEstablished')]);
    assert.equal(first.safetyCode, second.safetyCode);
    assert.ok(first.safetyCode);
  });
  await step('unverified sends rejected and mutual safety verification', async () => {
    await assert.rejects(a.request('sendChat', { text: 'must be rejected' }));
    await Promise.all(clients.map(peer => peer.request('verifySafety', { verified: true })));
    await Promise.all(clients.map(peer => peer.wait('peerSafetyVerification', value => value.peerVerified === true || value.verified === true)));
  });
  await step('bidirectional encrypted chat and delivery receipts', async () => {
    const sent = await a.request('sendChat', { text: 'Native A → B ✓' });
    await b.wait('chatEvent', value => value.kind === 'message' && value.text === 'Native A → B ✓' && value.direction === 'incoming');
    await a.wait('chatEvent', value => value.kind === 'receipt' && value.targetId === sent.id);
    await b.request('sendChat', { text: 'Native B → A ✓' });
    await a.wait('chatEvent', value => value.kind === 'message' && value.text === 'Native B → A ✓' && value.direction === 'incoming');
  });
  await step('bidirectional SHA-256 verified file delivery', async () => {
    report.fileSamples = [];
    for (const [sender, receiver] of [[a, b], [b, a]]) {
      const size = 8 * 1024 * 1024;
      const compressible = sender === a;
      const bytes = compressible ? Buffer.alloc(size) : randomBytes(size);
      if (compressible) {
        for (let i = 0; i < size; i++) bytes[i] = (i * 37 + (i >> 8)) % 256;
      }
      const file = path.join(sender.directory, 'payload.bin'); await fs.writeFile(file, bytes);
      const sha256 = createHash('sha256').update(bytes).digest('hex');
      const offer = await sender.request('sendFile', { path: file, kind: 'file', sha256 });
      await receiver.wait('incomingFile', value => value.transferId === offer.transferId);
      const started = performance.now();
      await receiver.request('acceptIncoming', { transferId: offer.transferId });
      const delivered = await receiver.wait('transferFinished', value => value.transferId === offer.transferId);
      const completed = await sender.wait('transferFinished', value => value.transferId === offer.transferId);
      assert.equal(delivered.verified, true, delivered.detail); assert.equal(completed.verified, true, completed.detail);
      assert.equal(createHash('sha256').update(await fs.readFile(delivered.path)).digest('hex'), sha256);
      report.fileSamples.push({ compressible, bytes: size, verifiedMs: Math.round(performance.now() - started) });
    }
  });
  await step('matching directional media keys', async () => {
    const callId = randomUUID();
    await assert.rejects(a.request('getMediaKeys', { callId }));
    await Promise.all(clients.map(peer => peer.request('setCallActive', { active: true, callId })));
    const [left, right] = await Promise.all(clients.map(peer => peer.request('getMediaKeys', { callId })));
    assert.equal(left.sendAudioKey, right.receiveAudioKey); assert.equal(right.sendAudioKey, left.receiveAudioKey);
    assert.equal(left.sendVideoKey, right.receiveVideoKey); assert.notEqual(left.sendAudioKey, left.receiveAudioKey);
    await Promise.all(clients.map(peer => peer.request('setCallActive', { active: false, callId })));
  });
  await step('approved Local Link TCP round trip and revocation', async () => {
    const target = net.createServer(socket => socket.pipe(socket));
    const sockets = new Set();
    target.on('connection', socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
    await new Promise(resolve => target.listen(0, '127.0.0.1', resolve));
    const reserve = net.createServer(); await new Promise(resolve => reserve.listen(0, '127.0.0.1', resolve));
    const mountPort = reserve.address().port; await new Promise(resolve => reserve.close(resolve));
    let tunnel;
    try {
      const state = await a.request('getState');
      const { shareId } = await a.request('shareLocalPort', { profile: { label: 'Native echo test', protocol: 'tcp', targetAddress: '127.0.0.1', targetPort: target.address().port, allowedAddresses: ['127.0.0.1'], maxConnections: 2, bandwidthKbps: 0, idleTimeoutSeconds: 60, minutes: 5, oneUse: false, requireUserPresence: false, sourceKind: 'contact', sourceFingerprint: state.identity.peerFingerprint, capabilityToken: randomBytes(32).toString('base64url') } });
      await b.wait('localLinkOffered', value => value.shareId === shareId);
      await b.request('acceptLocalLink', { shareId, mountOptions: { localPort: mountPort } });
      const echo = await new Promise((resolve, reject) => {
        let result = ''; tunnel = net.connect(mountPort, '127.0.0.1');
        tunnel.setTimeout(10000, () => reject(new Error('Local Link echo timed out')));
        tunnel.on('error', reject); tunnel.on('connect', () => tunnel.write('encrypted proxy echo'));
        tunnel.on('data', bytes => { result += bytes; if (result.length >= 20) resolve(result); });
      });
      assert.equal(echo, 'encrypted proxy echo'); tunnel.destroy();
      await a.request('revokeLocalLink', { shareId });
      await b.wait('localLinkRemoved', value => value.shareId === shareId);
    } finally { tunnel?.destroy(); for (const socket of sockets) socket.destroy(); await new Promise(resolve => target.close(resolve)); }
  });
  await step('disconnect updates the native state and notifies the UI', async () => {
    await a.request('disconnect');
    await a.wait('disconnected');
    assert.equal((await a.request('getState')).secure, false);
  });
  report.passed = true;
} catch (error) { report.error = error.message; process.exitCode = 1; console.error(error.message); }
finally { await Promise.all(clients.map(peer => peer.close())); await fs.writeFile(path.join(run, 'report.json'), JSON.stringify(report, null, 2)); }
console.log(`Native live result: ${report.passed ? 'PASS' : 'FAIL'} — ${path.join(run, 'report.json')}`);
