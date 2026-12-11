import { createHash, randomUUID } from 'node:crypto'
import { createWriteStream } from 'node:fs'
import { realpath, rename, rm, writeFile } from 'node:fs/promises'
import { request } from 'node:https'
import path from 'node:path'
import { Transform } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { SocksProxyAgent } from 'socks-proxy-agent'

const repository = 'Balanciano/Ocra-Desktop'
const latestRelease = `https://api.github.com/repos/${repository}/releases/latest`
const releasePage = `https://github.com/${repository}/releases`
const versionPattern = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/
const downloadLimit = 512 * 1024 * 1024
const releaseAssetHosts = new Set(['release-assets.githubusercontent.com', 'objects.githubusercontent.com'])

function windowsUpdateForVersion(version, installedVersion) {
  if (!versionPattern.test(version) || !versionPattern.test(installedVersion)) {
    throw new Error('GitHub did not return a stable Ocra release.')
  }
  const current = installedVersion.split('.').map(Number)
  const difference = version.split('.').map((part, index) => Number(part) - current[index]).find(Boolean)
  if (!difference || difference < 0) return null

  const name = `Ocra-Setup-Windows-x64-${version}.exe`
  const url = `${releasePage}/download/v${version}/${name}`
  return { version, name, url }
}

export function findWindowsUpdate(release, installedVersion) {
  const version = typeof release?.tag_name === 'string' && release.tag_name.startsWith('v') ? release.tag_name.slice(1) : ''
  if (release?.draft !== false || release?.prerelease !== false) throw new Error('GitHub did not return a stable Ocra release.')
  const candidate = windowsUpdateForVersion(version, installedVersion)
  if (!candidate) return null
  const { name, url } = candidate
  const matches = Array.isArray(release.assets) ? release.assets.filter(asset => asset?.name === name) : []
  const [asset] = matches
  if (matches.length !== 1 || asset.state !== 'uploaded' || asset.browser_download_url !== url ||
      !Number.isSafeInteger(asset.size) || asset.size <= 0 || asset.size > downloadLimit ||
      typeof asset.digest !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(asset.digest)) {
    throw new Error('This release has no Windows installer with a GitHub SHA-256 digest.')
  }
  return { ...candidate, size: asset.size, sha256: asset.digest.slice(7) }
}

function requestGithub(url, { agent, signal }, accept = 'application/vnd.github+json, application/octet-stream') {
  return new Promise((resolve, reject) => {
    const outgoing = request(url, {
      agent, signal,
      headers: { 'User-Agent': 'Ocra-Desktop', Accept: accept, 'Cache-Control': 'no-cache' }
    }, resolve)
    outgoing.once('error', reject)
    outgoing.setTimeout(60_000, () => outgoing.destroy(new Error('GitHub stopped responding.')))
    outgoing.end()
  })
}

function refuseGithub(response, action) {
  response.destroy()
  return new Error(`GitHub returned HTTP ${response.statusCode} while ${action}. You can also download Windows setup from the Ocra GitHub release page.`)
}

async function releaseMetadata(response) {
  const chunks = []
  let size = 0
  for await (const chunk of response) {
    size += chunk.length
    if (size > 1024 * 1024) throw new Error('The GitHub release response is too large.')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks).toString('utf8')
}

function versionFromReleasePage(location) {
  const tagRoot = `${releasePage}/tag/v`
  const tagUrl = new URL(location, releasePage)
  if (!tagUrl.href.startsWith(tagRoot)) throw new Error('GitHub did not redirect to a stable Ocra release.')
  return tagUrl.href.slice(tagRoot.length)
}

function withReleasePageDigest(candidate, installerList) {
  const href = new URL(candidate.url).pathname
  const linkedRows = [...installerList.matchAll(/<li\b[^>]*>[\s\S]*?<\/li>/gi)]
    .filter(([row]) => [...row.matchAll(/<a\s[^>]*>/gi)].some(([tag]) => tag.includes(` href="${href}"`)))
  if (linkedRows.length !== 1) throw new Error('The GitHub release page does not list exactly one Ocra installer.')
  const digests = [...linkedRows[0][0].matchAll(/<clipboard-copy\s[^>]*>/gi)]
    .filter(([tag]) => tag.includes(` aria-label="Copy to clipboard digest for ${candidate.name}"`))
    .map(([tag]) => tag.match(/\svalue="sha256:([a-f0-9]{64})"/)?.[1])
  if (digests.length !== 1 || !digests[0]) throw new Error('The GitHub release page does not provide an Ocra installer SHA-256 digest.')
  return { ...candidate, sha256: digests[0] }
}

export async function resolveWindowsUpdate(installedVersion, options, send = requestGithub) {
  if (!options.skipApi) {
    const apiResponse = await send(latestRelease, options)
    if (apiResponse.statusCode === 200) return findWindowsUpdate(JSON.parse(await releaseMetadata(apiResponse)), installedVersion)
    if (![403, 429].includes(apiResponse.statusCode)) throw refuseGithub(apiResponse, 'checking for an update')
    const now = Date.now()
    const retryAfter = Number(apiResponse.headers['retry-after']) * 1000
    const reset = apiResponse.headers['x-ratelimit-remaining'] === '0' ? Number(apiResponse.headers['x-ratelimit-reset']) * 1000 : 0
    options.onApiLimit?.(Math.max(now + 60_000, now + (retryAfter || 0), reset || 0))
    apiResponse.destroy()
  }
  const latest = await send(`${releasePage}/latest`, options, 'text/html')
  const location = latest.headers.location
  if (![301, 302, 303, 307, 308].includes(latest.statusCode) || !location) throw refuseGithub(latest, 'checking the public release page')
  latest.destroy()
  const candidate = windowsUpdateForVersion(versionFromReleasePage(location), installedVersion)
  if (!candidate) return null
  const list = await send(`${releasePage}/expanded_assets/v${candidate.version}`, options, 'text/html')
  if (list.statusCode !== 200) throw refuseGithub(list, 'reading the public installer checksum')
  return withReleasePageDigest(candidate, await releaseMetadata(list))
}

async function installerResponse(url, options, { redirects = 0, retryUrl = url } = {}) {
  const response = await requestGithub(url, options, 'application/octet-stream')
  if (response.statusCode === 200) return response
  if ([301, 302, 303, 307, 308].includes(response.statusCode) && response.headers.location && redirects < 3) {
    response.destroy()
    const next = new URL(response.headers.location, url)
    if (next.protocol === 'https:' && !next.port && !next.username && !next.password && releaseAssetHosts.has(next.hostname)) {
      return installerResponse(next.href, options, { redirects: redirects + 1, retryUrl })
    }
  }
  if (redirects && retryUrl && response.statusCode === 403 && !response.headers['retry-after']) {
    response.destroy()
    return installerResponse(retryUrl, options, { retryUrl: '' })
  }
  throw refuseGithub(response, 'downloading Windows setup')
}

export async function writeVerifiedInstaller(response, target, asset, signal) {
  const hash = createHash('sha256')
  let bytes = 0
  const verify = new Transform({
    transform(chunk, _encoding, callback) {
      bytes += chunk.length
      if (bytes > asset.size) return callback(new Error('The installer is larger than the GitHub release asset.'))
      hash.update(chunk)
      callback(null, chunk)
    },
    flush(callback) {
      if (bytes !== asset.size || hash.digest('hex') !== asset.sha256) {
        return callback(new Error('The installer failed GitHub size or SHA-256 verification.'))
      }
      callback()
    }
  })
  await pipeline(response, verify, createWriteStream(target, { flags: 'wx', mode: 0o600 }), { signal })
}

export function createGithubUpdater({ app, dialog, shell, mainWindow, networkPolicy, canUseNetwork }) {
  let active = null
  let pendingCheck = null
  let startupResult = null
  let apiLimitedUntil = 0
  const supported = app.isPackaged && process.platform === 'win32' && process.arch === 'x64'

  async function run(install) {
    if (!supported) throw new Error('GitHub updates require the packaged Windows x64 app.')
    if (!canUseNetwork()) throw new Error('Enable Tor or direct networking before checking for updates.')
    if (active) throw new Error('An update operation is already in progress.')
    const operation = new AbortController()
    active = operation
    const signal = AbortSignal.any([operation.signal, AbortSignal.timeout(install ? 20 * 60_000 : 20_000)])
    let agent
    let partial
    let target
    let launched = false
    try {
      const policy = await networkPolicy()
      signal.throwIfAborted()
      if (!canUseNetwork(policy.mode)) throw new Error('The network mode changed. Check for updates again.')
      if (policy.mode === 'tor') {
        const host = policy.host.includes(':') ? `[${policy.host}]` : policy.host
        agent = new SocksProxyAgent(`socks5h://${host}:${policy.port}`)
      }
      const options = {
        agent: agent || false, signal,
        skipApi: Date.now() < apiLimitedUntil,
        onApiLimit: until => { apiLimitedUntil = until }
      }
      const asset = await resolveWindowsUpdate(app.getVersion(), options)
      if (!install || !asset) return asset?.version ?? null

      const window = mainWindow()
      if (!window || window.isDestroyed()) throw new Error('Open Ocra before installing an update.')
      const confirmation = await dialog.showMessageBox(window, {
        type: 'question',
        title: 'Update Ocra',
        message: `Install Ocra ${asset.version}?`,
        detail: 'Ocra will download and verify Windows setup in your existing Ocra folder. Save your work and finish any calls or transfers before continuing. Ocra will close when setup opens.',
        buttons: ['Cancel', 'Download and open setup'],
        defaultId: 0,
        cancelId: 0
      })
      if (confirmation.response !== 1) return null
      signal.throwIfAborted()
      const directory = path.dirname(await realpath(app.getPath('exe')))
      target = path.join(directory, `${asset.name.slice(0, -4)}-${randomUUID()}.exe`)
      partial = `${target}.download`
      const installer = await installerResponse(asset.url, options)
      const size = asset.size ?? (/^\d+$/.test(installer.headers['content-length'] || '') ? Number(installer.headers['content-length']) : 0)
      if (!Number.isSafeInteger(size) || size <= 0 || size > downloadLimit) {
        installer.destroy()
        throw new Error('GitHub did not provide a valid Windows installer size.')
      }
      await writeVerifiedInstaller(installer, partial, { ...asset, size }, signal)
      // Preserve Windows' Internet-origin security checks when opening setup.
      await writeFile(`${partial}:Zone.Identifier`, '[ZoneTransfer]\r\nZoneId=3\r\n', { flag: 'wx' })
      signal.throwIfAborted()
      if (!canUseNetwork(policy.mode)) throw new Error('The network mode changed. Check for updates again.')
      await rename(partial, target)
      const openError = await shell.openPath(target)
      if (openError) throw new Error('Windows did not open the verified setup.')
      launched = true
      setImmediate(() => app.quit())
      return asset.version
    } catch (error) {
      if (operation.signal.aborted) throw new Error('The update was canceled because Ocra or its network mode changed.')
      throw error
    } finally {
      agent?.destroy()
      if (partial && !launched) await rm(partial, { force: true }).catch(() => {})
      if (target && !launched) await rm(target, { force: true }).catch(() => {})
      active = null
    }
  }

  function check() {
    if (!pendingCheck) pendingCheck = run(false).finally(() => { pendingCheck = null })
    return pendingCheck
  }

  return Object.freeze({
    info: () => ({ version: app.getVersion(), supported }),
    check,
    startupCheck: () => {
      if (!supported || !canUseNetwork()) return null
      if (!startupResult) startupResult = check().catch(() => null)
      return startupResult
    },
    install: async () => {
      if (pendingCheck) await pendingCheck.catch(() => {})
      return run(true)
    },
    cancel: () => active?.abort()
  })
}
