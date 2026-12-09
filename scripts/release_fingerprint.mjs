import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const root = path.resolve(import.meta.dirname, '..');
export async function releaseFingerprint(includeBuild = true) {
  const files = [];
  async function walk(directory) {
    for (const entry of await fs.readdir(path.join(root, directory), { withFileTypes: true })) {
      const relative = path.join(directory, entry.name);
      if (entry.isDirectory()) await walk(relative); else if (entry.isFile()) files.push(relative);
    }
  }
  for (const directory of ['electron', 'ui/src', 'ui/public', 'protocol', 'backend/src', 'backend/launcher', 'launcher-runtime', 'sdk', 'scripts', ...(includeBuild ? ['dist-ui'] : [])]) await walk(directory);
  for (const file of ['build/icon.ico', 'build/icon.png', 'build/startup.html', 'build/package_windows_exe.nsi', 'LOCAL_API.md', 'ACCESSIBILITY.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md']) files.push(file);
  files.push('package.json', 'package-lock.json', 'vite.config.mjs', 'node_modules/electron/dist/version');
  for (const binary of ['OcraBackend', 'OcraVault']) files.push(`backend-runtime/${binary}${process.platform === 'win32' ? '.exe' : ''}`);
  const hash = createHash('sha256');
  for (const file of files.sort()) { hash.update(file.replaceAll('\\', '/') + '\0'); hash.update(await fs.readFile(path.join(root, file))); hash.update('\0'); }
  return hash.digest('hex');
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const report = JSON.parse(await fs.readFile(path.join(root, 'test-results/release-readiness/report.json'), 'utf8'));
  if (!report.passed || report.fingerprint !== await releaseFingerprint()) throw new Error('Release verification is missing, failed, or stale. Run npm run verify:release before packaging.');
  console.log('Release inputs match the verified candidate.');
}
