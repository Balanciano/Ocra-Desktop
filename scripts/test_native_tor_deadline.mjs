import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHmac, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { deflateSync } from 'node:zlib';
import { nativeEnvironment } from '../electron/nativeEnvironment.mjs';

const root = path.resolve(import.meta.dirname, '..');
const output = path.join(root, 'test-results', 'tor-deadline');
await fs.mkdir(output, { recursive: true });
const run = await fs.mkdtemp(path.join(output, 'run-'));
const executable = process.env.GPQ_BACKEND_PATH || path.join(root, 'backend-runtime', process.platform === 'win32' ? 'OcraBackend.exe' : 'OcraBackend');
const sockets = new Set();
let attempts = 0;
const socks = net.createServer(socket => {
  attempts++;
  sockets.add(socket);
  socket.on('data', () => {}); // Deliberately never answer SOCKS negotiation.
  socket.on('error', () => {});
  socket.once('close', () => sockets.delete(socket));
});
await new Promise(resolve => socks.listen(0, '127.0.0.1', resolve));
const child = spawn(executable, [], { cwd: run, env: nativeEnvironment(executable, process.platform, { ...process.env, GPQ_TEST_SANDBOX_ROOT: run }), windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
const pending = new Map();
const events = [];
let stderr = '';
let failure = null;
child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4000); });
child.on('error', error => { failure = error; });
child.on('exit', code => { failure = new Error(`Backend exited ${code}: ${stderr}`); });
readline.createInterface({ input: child.stdout }).on('line', line => {
  const item = JSON.parse(line);
  if (item.type === 'event') events.push(item);
  const request = item.type === 'response' ? pending.get(item.id) : null;
  if (!request) return;
  pending.delete(item.id);
  clearTimeout(request.timer);
  if (item.ok) request.resolve(item.data || {});
  else request.reject(new Error(item.error || 'Native request failed'));
});
const request = (command, payload = {}) => new Promise((resolve, reject) => {
  const id = randomUUID();
  const timer = setTimeout(() => { pending.delete(id); reject(new Error(`${command} timed out`)); }, 20000);
  pending.set(id, { resolve, reject, timer });
  child.stdin.write(JSON.stringify({ id, command, payload }) + '\n');
});
const wait = async (predicate, timeout) => {
  const end = performance.now() + timeout;
  while (performance.now() < end) {
    if (failure) throw failure;
    const event = events.find(predicate);
    if (event) return event;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error('The stalled SOCKS connection did not reach its bounded deadline');
};
const report = { passed: false, fixture: 'Loopback SOCKS server that never responds; production five-minute deadline, no clock override.' };
try {
  await wait(item => item.event === 'ready', 20000);
  await request('saveSettings', { torOnly: true, torSocksHost: '127.0.0.1', torSocksPort: socks.address().port, trafficCamouflage: 'off' });
  const invite = { onion: `${'a'.repeat(56)}.onion`, port: 443, secret: 'A'.repeat(52), session: 'B'.repeat(20), transport: 'onion', version: 1 };
  invite.auth = createHmac('sha256', invite.secret).update('GPQ-ONION-INVITE/1|').update(JSON.stringify(invite)).digest('hex');
  const clear = Buffer.from(JSON.stringify(invite));
  const size = Buffer.alloc(4); size.writeUInt32BE(clear.length);
  const inviteCode = `GPQO1:${Buffer.concat([size, deflateSync(clear)]).toString('base64url')}`;
  const started = performance.now();
  await request('joinOnion', { inviteCode });
  await wait(item => item.event === 'disconnected', 315000);
  report.elapsedMs = Math.round(performance.now() - started);
  report.attempts = attempts;
  assert.ok(attempts >= 3, 'A stalled SOCKS attempt must retry inside the overall deadline');
  assert.ok(report.elapsedMs >= 299000 && report.elapsedMs < 315000, `Unexpected deadline: ${report.elapsedMs} ms`);
  assert.ok(events.some(item => item.event === 'status' && /within five minutes/.test(item.payload?.status || '')));
  const state = await request('getState');
  assert.equal(state.secure, false);
  assert.equal(state.diagnostics.dataChannelOpen, false);
  report.passed = true;
} catch (error) { report.failure = error.stack; process.exitCode = 1; }
finally {
  child.kill();
  for (const socket of sockets) socket.destroy();
  await new Promise(resolve => socks.close(resolve));
  await fs.writeFile(path.join(run, 'report.json'), JSON.stringify(report, null, 2));
}
console.log(`Tor deadline ${report.passed ? 'PASS' : 'FAIL'}: ${path.join(run, 'report.json')}`);
if (report.failure) console.error(report.failure);
