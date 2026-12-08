import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { releaseFingerprint } from './release_fingerprint.mjs';

const root = path.resolve(import.meta.dirname, '..');
const npmCli = process.env.npm_execpath;
if (!npmCli) throw new Error('Run this gate with npm run verify:release');
const directory = path.join(root, 'test-results', 'release-readiness');
await fs.mkdir(directory, { recursive: true });
const report = { passed: false, createdAt: new Date().toISOString(), checks: [], limitations: ['Native backend and vault were rebuilt with cached dependencies and passed eight native CTests; this gate does not independently reproduce the native build.', 'Tests run on one computer; two-machine NAT traversal remains unverified. Tor network coverage is recorded separately in the communication matrix.', 'Media uses synthetic microphone/camera input. Physical devices, arbitrary desktop sources, system audio, remote-device playback, and live group mailbox services are not verified by this gate.', 'The portable Windows candidate is unsigned. Independent security review has not been performed.'] };
const run = (args, timeout = 180000, capture = false) => new Promise((resolve, reject) => {
  const env = { ...process.env }; delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(process.execPath, args, { cwd: root, env, windowsHide: true, stdio: capture ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'inherit', 'inherit'] });
  let output = ''; let error = '';
  if (capture) { child.stdout.on('data', chunk => { output += chunk; }); child.stderr.on('data', chunk => { error += chunk; }); }
  const timer = setTimeout(() => { child.kill(); reject(new Error(`Release check timed out: ${args[0]}`)); }, timeout);
  child.once('error', failure => { clearTimeout(timer); reject(failure); });
  child.once('exit', code => { clearTimeout(timer); if (code === 0) resolve(output); else reject(new Error(`Release check failed (${code}): ${args.join(' ')} ${error}\n${output.slice(-3000)}`)); });
});
try {
  const sourceBefore = await releaseFingerprint(false);
  for (const [name, args] of [
    ['Source, security boundary, and protocol regressions', ['scripts/check.mjs']],
    ['Production renderer build', ['node_modules/vite/bin/vite.js', 'build']],
    ['Electron sandbox and preload isolation', ['scripts/test_electron_renderer_preload.mjs']],
    ['Desktop onboarding, navigation, and responsive layouts', ['scripts/test_redesign_desktop.mjs']],
    ['Live native messaging, files, media keys, and Local Links', ['scripts/test_native_live.mjs']],
    ['Decoded encrypted voice, video, call controls, cleanup, and group mesh fixture', ['scripts/test_media_live.mjs']],
  ]) {
    console.log(`\nRelease gate: ${name}`); await run(args); report.checks.push({ name, passed: true });
  }
  console.log('\nRelease gate: dependency advisory audit');
  const accessibility = JSON.parse(await fs.readFile(path.join(root, 'test-results/redesign/accessibility.json'), 'utf8'));
  report.accessibility = { states: accessibility.length, violations: accessibility.reduce((count, state) => count + state.violations.length, 0), incompleteChecksForManualReview: accessibility.reduce((count, state) => count + state.incomplete.length, 0), standard: 'axe-core WCAG 2.2 A/AA tagged checks; scoped evidence, not certification' };
  const audit = JSON.parse(await run([npmCli, 'audit', '--json'], 60000, true));
  report.audit = audit.metadata.vulnerabilities;
  if (report.audit.total !== 0) throw new Error('Known dependency advisories remain');
  report.checks.push({ name: 'No known npm advisories', passed: true });
  report.artifacts = {};
  for (const file of ['package.json', 'package-lock.json', 'dist-ui/index.html', `backend-runtime/OcraBackend${process.platform === 'win32' ? '.exe' : ''}`, `backend-runtime/OcraVault${process.platform === 'win32' ? '.exe' : ''}`]) {
    report.artifacts[file] = createHash('sha256').update(await fs.readFile(path.join(root, file))).digest('hex');
  }
  if (sourceBefore !== await releaseFingerprint(false)) throw new Error('Release inputs changed during verification. Rerun the gate on a stable source tree.');
  report.fingerprint = await releaseFingerprint();
  report.passed = true;
} catch (error) { report.failure = error.message; process.exitCode = 1; console.error(error.message); }
finally { await fs.writeFile(path.join(directory, 'report.json'), JSON.stringify(report, null, 2)); }
console.log(`\nRelease gate ${report.passed ? 'PASSED' : 'FAILED'}: ${path.join(directory, 'report.json')}`);
