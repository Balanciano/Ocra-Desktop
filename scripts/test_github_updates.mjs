import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { Readable } from 'node:stream'
import { findWindowsUpdate, writeVerifiedInstaller } from '../electron/githubUpdates.mjs'

const version = '1.0.100'
const name = `Ocra-Setup-Windows-x64-${version}.exe`
const payload = Buffer.from('synthetic installer contents')
const sha256 = createHash('sha256').update(payload).digest('hex')
const asset = {
  name, state: 'uploaded', size: payload.length, digest: `sha256:${sha256}`,
  browser_download_url: `https://github.com/Balanciano/Ocra-Desktop/releases/download/v${version}/${name}`
}
const release = { tag_name: `v${version}`, draft: false, prerelease: false, assets: [asset] }
const update = findWindowsUpdate(release, '1.0.67')
assert.equal(update.version, version)
assert.equal(update.sha256, sha256)
assert.equal(findWindowsUpdate(release, version), null)
assert.equal(findWindowsUpdate(release, '1.1.0'), null)
assert.throws(() => findWindowsUpdate({ ...release, prerelease: true }, '1.0.67'), /stable/)
assert.throws(() => findWindowsUpdate({ ...release, assets: [asset, asset] }, '1.0.67'), /SHA-256/)
for (const override of [{ browser_download_url: 'https://example.invalid/setup.exe' }, { digest: '' }, { size: 600 * 1024 * 1024 }]) {
  assert.throws(() => findWindowsUpdate({ ...release, assets: [{ ...asset, ...override }] }, '1.0.67'), /SHA-256/)
}

const directory = await mkdtemp(path.join(os.tmpdir(), 'ocra-update-test-'))
try {
  const target = path.join(directory, 'verified.exe')
  await writeVerifiedInstaller(Readable.from([payload.subarray(0, 5), payload.subarray(5)]), target, update)
  assert.deepEqual(await readFile(target), payload)
  const tampered = Buffer.from(payload)
  tampered[0] ^= 1
  await assert.rejects(writeVerifiedInstaller(Readable.from([tampered]), path.join(directory, 'tampered.exe'), update), /SHA-256/)
  await assert.rejects(writeVerifiedInstaller(Readable.from([payload.subarray(0, 4)]), path.join(directory, 'partial.exe'), update), /SHA-256/)
  await assert.rejects(writeVerifiedInstaller(Readable.from([payload, Buffer.from([0])]), path.join(directory, 'oversize.exe'), update), /larger/)
} finally {
  await rm(directory, { recursive: true, force: true })
}
console.log('GitHub updates passed: stable version ordering, repository pin, required digest, and verified streaming.')
