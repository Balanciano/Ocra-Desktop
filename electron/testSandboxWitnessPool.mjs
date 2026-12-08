import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'

const requestProtocol = 'Ocra-TestWitnessRequest/1'
const responseProtocol = 'Ocra-TestWitnessResponse/1'
const readyProtocol = 'Ocra-TestWitnessReady/1'
const defaultWitnessLabels = Object.freeze(['C', 'D'])

function commandLineFlag(argv, name) {
  return argv.some(value => String(value) === `--${name}`)
}

function exchangeRoot(testSandbox) {
  if (!testSandbox?.root) return ''
  return path.join(path.dirname(path.resolve(testSandbox.root)), '_OcraWitnessExchange')
}

function requestDirectory(testSandbox) {
  return path.join(exchangeRoot(testSandbox), 'requests')
}

function responseDirectory(testSandbox) {
  return path.join(exchangeRoot(testSandbox), 'responses')
}

function readyDirectory(testSandbox) {
  return path.join(exchangeRoot(testSandbox), 'ready')
}

async function ensureExchange(testSandbox) {
  const directories = [exchangeRoot(testSandbox), requestDirectory(testSandbox), responseDirectory(testSandbox), readyDirectory(testSandbox)]
  for (const directory of directories) await fs.promises.mkdir(directory, { recursive: true })
}

async function atomicJsonWrite(file, value) {
  const temp = `${file}.${process.pid}.${randomUUID()}.tmp`
  await fs.promises.writeFile(temp, `${JSON.stringify(value)}\n`, { mode: 0o600 })
  await fs.promises.rename(temp, file)
}

async function readJson(file) {
  return JSON.parse(await fs.promises.readFile(file, 'utf8'))
}

function safeId(value) {
  const text = String(value || '')
  return /^[0-9a-f-]{36}$/i.test(text) ? text.toLowerCase() : ''
}

function safeFingerprint(value) {
  const text = String(value || '').trim().toLowerCase()
  return /^[0-9a-f]{64}$/.test(text) ? text : ''
}

export function sandboxWitnessAgentEnabled(testSandbox, argv = process.argv) {
  return Boolean(testSandbox && commandLineFlag(argv, 'gpq-test-witness-agent'))
}

export async function markSandboxWitnessAgentReady(testSandbox, details = {}) {
  if (!testSandbox) return
  await ensureExchange(testSandbox)
  const label = String(testSandbox.label || '').toUpperCase()
  if (!/^[A-Z0-9_-]{1,16}$/.test(label)) throw new Error('The sandbox witness label is invalid')
  await atomicJsonWrite(path.join(readyDirectory(testSandbox), `${label}.json`), {
    protocol: readyProtocol,
    label,
    pid: process.pid,
    readyAt: new Date().toISOString(),
    ...details
  })
}

export async function clearSandboxWitnessAgentReady(testSandbox) {
  if (!testSandbox) return
  const label = String(testSandbox.label || '').toUpperCase()
  if (!/^[A-Z0-9_-]{1,16}$/.test(label)) return
  await fs.promises.rm(path.join(readyDirectory(testSandbox), `${label}.json`), { force: true }).catch(() => {})
}

export async function waitForSandboxWitnessAgents(testSandbox, labels = defaultWitnessLabels, timeoutMs = 10_000) {
  if (!testSandbox) return false
  await ensureExchange(testSandbox)
  const deadline = Date.now() + Math.max(250, Number(timeoutMs) || 10_000)
  while (Date.now() < deadline) {
    let ready = true
    for (const labelValue of labels) {
      const label = String(labelValue || '').toUpperCase()
      try {
        const record = await readJson(path.join(readyDirectory(testSandbox), `${label}.json`))
        const readyAt = Date.parse(record?.readyAt || '')
        if (record?.protocol !== readyProtocol || record?.label !== label || !Number.isInteger(record?.pid) || !Number.isFinite(readyAt)) ready = false
      } catch {
        ready = false
      }
    }
    if (ready) return true
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  return false
}

export async function requestSandboxWitnessAttestations(testSandbox, bundle, options = {}) {
  if (!testSandbox || sandboxWitnessAgentEnabled(testSandbox)) return []
  const checkpoint = bundle?.witnessBundle?.checkpoint
  const subjectFingerprint = safeFingerprint(checkpoint?.identityFingerprint)
  if (!subjectFingerprint) return []
  await ensureExchange(testSandbox)
  const labels = Array.isArray(options.labels) && options.labels.length ? options.labels.map(value => String(value).toUpperCase()) : [...defaultWitnessLabels]
  const agentsReady = await waitForSandboxWitnessAgents(testSandbox, labels, Math.min(5_000, Number(options.readyTimeoutMs) || 2_000))
  if (!agentsReady) return []
  const requestId = randomUUID()
  const requestFile = path.join(requestDirectory(testSandbox), `${requestId}.json`)
  const createdAt = new Date().toISOString()
  await atomicJsonWrite(requestFile, {
    protocol: requestProtocol,
    requestId,
    requesterLabel: String(testSandbox.label || '').toUpperCase(),
    subjectFingerprint,
    createdAt,
    expiresAt: new Date(Date.now() + 15_000).toISOString(),
    bundle
  })
  const attestations = []
  const fingerprints = new Set()
  const timeoutMs = Math.max(500, Math.min(10_000, Number(options.timeoutMs) || 4_000))
  const deadline = Date.now() + timeoutMs
  try {
    while (Date.now() < deadline && attestations.length < labels.length) {
      for (const label of labels) {
        const responseFile = path.join(responseDirectory(testSandbox), `${requestId}.${label}.json`)
        try {
          const response = await readJson(responseFile)
          if (response?.protocol !== responseProtocol || safeId(response?.requestId) !== requestId || response?.label !== label || response?.ok !== true) continue
          const fingerprint = safeFingerprint(response?.attestation?.witnessFingerprint)
          if (!fingerprint || fingerprint === subjectFingerprint || fingerprints.has(fingerprint)) continue
          fingerprints.add(fingerprint)
          attestations.push(response.attestation)
        } catch {}
      }
      if (attestations.length >= labels.length) break
      await new Promise(resolve => setTimeout(resolve, 75))
    }
    return attestations
  } finally {
    await fs.promises.rm(requestFile, { force: true }).catch(() => {})
    for (const label of labels) await fs.promises.rm(path.join(responseDirectory(testSandbox), `${requestId}.${label}.json`), { force: true }).catch(() => {})
  }
}

export async function runSandboxWitnessAgent({ testSandbox, processRequest, onDiagnostic = null }) {
  if (!testSandbox || typeof processRequest !== 'function') throw new Error('A sandbox witness agent requires a test profile and request handler')
  await ensureExchange(testSandbox)
  const label = String(testSandbox.label || '').toUpperCase()
  const handled = new Set()
  let stopped = false
  let busy = false

  const sweep = async () => {
    if (stopped || busy) return
    busy = true
    try {
      const names = (await fs.promises.readdir(requestDirectory(testSandbox))).filter(name => /^[0-9a-f-]{36}\.json$/i.test(name)).slice(-64)
      for (const name of names) {
        const requestId = name.slice(0, -5).toLowerCase()
        if (handled.has(requestId)) continue
        const responseFile = path.join(responseDirectory(testSandbox), `${requestId}.${label}.json`)
        if (fs.existsSync(responseFile)) { handled.add(requestId); continue }
        let request
        try { request = await readJson(path.join(requestDirectory(testSandbox), name)) }
        catch { continue }
        if (request?.protocol !== requestProtocol || safeId(request?.requestId) !== requestId || Date.parse(request?.expiresAt || '') <= Date.now()) { handled.add(requestId); continue }
        let response
        try {
          const attestation = await processRequest(request)
          response = { protocol: responseProtocol, requestId, label, ok: true, attestation, createdAt: new Date().toISOString() }
          onDiagnostic?.('sandbox_witness_attested', { requestId, label, subjectFingerprint: safeFingerprint(request?.subjectFingerprint), witnessFingerprint: safeFingerprint(attestation?.witnessFingerprint) })
        } catch (error) {
          response = { protocol: responseProtocol, requestId, label, ok: false, error: String(error?.message || error).slice(0, 512), createdAt: new Date().toISOString() }
          onDiagnostic?.('sandbox_witness_failed', { requestId, label, message: String(error?.message || error).slice(0, 512) })
        }
        await atomicJsonWrite(responseFile, response)
        handled.add(requestId)
      }
      if (handled.size > 512) {
        const values = [...handled].slice(-256)
        handled.clear()
        for (const value of values) handled.add(value)
      }
    } finally {
      busy = false
    }
  }

  const timer = setInterval(() => { void sweep() }, 100)
  await markSandboxWitnessAgentReady(testSandbox)
  await sweep()
  return async () => {
    stopped = true
    clearInterval(timer)
    await clearSandboxWitnessAgentReady(testSandbox)
  }
}

export const sandboxWitnessConstants = Object.freeze({ requestProtocol, responseProtocol, readyProtocol, defaultWitnessLabels })
