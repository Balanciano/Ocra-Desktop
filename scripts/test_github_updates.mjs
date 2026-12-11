import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { Readable } from 'node:stream'
import { createGithubUpdater, findWindowsUpdate, resolveWindowsUpdate, writeVerifiedInstaller } from '../electron/githubUpdates.mjs'
import { ipcEndpointByChannel } from '../electron/ipc/registry.mjs'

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

const repo = '/Balanciano/Ocra-Desktop'
const tagLocation = `${repo}/releases/tag/v${version}`
const assetRow = `<li class="Box-row"><a href="${new URL(asset.browser_download_url).pathname}">${name}</a>
  <clipboard-copy aria-label="Copy to clipboard digest for ${name}" type="button" value="sha256:${sha256}"></clipboard-copy></li>`
const reply = (statusCode, headers = {}, body = '') => Object.assign(Readable.from(body ? [Buffer.from(body)] : []), { statusCode, headers })
const route = async (url, options) => {
  assert.equal(options.agent, proxyFixture)
  if (url.startsWith('https://api.github.com/')) return reply(403, { 'retry-after': '120' })
  if (url.endsWith('/releases/latest')) return reply(302, { location: tagLocation })
  if (url.endsWith(`/releases/expanded_assets/v${version}`)) return reply(200, {}, assetRow)
  assert.fail(`Unexpected metadata URL ${url}`)
}
const proxyFixture = Object.freeze({})
let retryAt
const fallbackOptions = { agent: proxyFixture, onApiLimit: until => { retryAt = until } }
const fallback = await resolveWindowsUpdate('1.0.67', fallbackOptions, route)
assert.deepEqual(fallback, { version, name, url: asset.browser_download_url, sha256 })
assert.ok(retryAt >= Date.now() + 110_000)
assert.equal(await resolveWindowsUpdate(version, { ...fallbackOptions, skipApi: true }, url => {
  assert.ok(url.endsWith('/releases/latest') && !url.startsWith('https://api.github.com/'))
  return reply(302, { location: tagLocation })
}), null)
const servePage = (location, html) => async url => url.endsWith('/releases/latest') ? reply(302, { location }) : reply(200, {}, html)
await assert.rejects(resolveWindowsUpdate('1.0.67', { skipApi: true }, servePage('https://example.invalid' + tagLocation, assetRow)), /stable Ocra release/)
await assert.rejects(resolveWindowsUpdate('1.0.67', { skipApi: true }, servePage(tagLocation, assetRow.repeat(2))), /exactly one/)
await assert.rejects(resolveWindowsUpdate('1.0.67', { skipApi: true }, servePage(tagLocation, assetRow.replace(sha256, '0'))), /SHA-256/)

const startupPolicy = ipcEndpointByChannel.get('system:updateStartupCheck').authorizationPolicy
assert.deepEqual(startupPolicy.allowedNetworkModes, ['tor', 'direct'])
assert.equal(startupPolicy.requiredLocalAuthentication, true)
assert.equal(startupPolicy.requiredRecentUserGesture, false)
assert.equal(ipcEndpointByChannel.get('system:updateInstall').authorizationPolicy.requiredRecentUserGesture, true)
let policyReads = 0
const offline = createGithubUpdater({
  app: { isPackaged: true, getVersion: () => '1.0.67' },
  canUseNetwork: () => false,
  networkPolicy: async () => { policyReads += 1 }
})
assert.equal(await offline.startupCheck(), null)
assert.equal(policyReads, 0)

if (process.platform === 'win32' && process.arch === 'x64') {
  const updater = createGithubUpdater({
    app: { isPackaged: true, getVersion: () => '1.0.67' },
    canUseNetwork: () => true,
    networkPolicy: async () => { policyReads += 1; throw new Error('Synthetic policy failure') }
  })
  const startup = updater.startupCheck()
  assert.equal(updater.startupCheck(), startup)
  await assert.rejects(updater.check(), /Synthetic policy failure/)
  assert.equal(await startup, null)
  assert.equal(await updater.startupCheck(), null)
  assert.equal(policyReads, 1)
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
