import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomFillSync, randomUUID } from 'node:crypto'

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
const DEFAULT_RENDERER_CALL_TIMEOUT_MS = 25_000
const DEFAULT_STEP_TIMEOUT_MS = 45_000
const EXERCISE_VERSION = 6
let exerciseNativeSessionId = ''
let exerciseTransport = 'paused'
const transportTimeout = value => exerciseTransport === 'tor' ? Math.max(value, 180_000) : value

async function withTimeout(operation, timeoutMs, description) {
  let timer = null
  try {
    return await Promise.race([
      Promise.resolve().then(operation),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${description} timed out after ${Math.round(timeoutMs / 1000)} seconds`)), timeoutMs)
        timer.unref?.()
      })
    ])
  } finally {
    clearTimeout(timer)
  }
}

function commandLineFlag(argv, name) {
  const exact = `--${name}`
  const prefix = `${exact}=`
  const match = argv.find(value => String(value) === exact || String(value).startsWith(prefix))
  if (!match) return false
  if (String(match) === exact) return true
  const value = String(match).slice(prefix.length).trim().toLowerCase()
  return !['', '0', 'false', 'no', 'off'].includes(value)
}

function environmentFlag(env, name) {
  const value = String(env?.[name] || '').trim().toLowerCase()
  return Boolean(value && !['0', 'false', 'no', 'off'].includes(value))
}

function commandLineValue(argv, name) {
  const prefix = `--${name}=`
  const argument = argv.find(value => String(value).startsWith(prefix))
  return argument ? String(argument).slice(prefix.length).trim().toLowerCase() : ''
}

const exerciseScenarioCatalog = Object.freeze({
  paused: Object.freeze({ id: 'paused', transport: 'paused', networkMode: 'paused', trafficCamouflage: 'off' }),
  'direct-off': Object.freeze({ id: 'direct-off', transport: 'direct', networkMode: 'direct', trafficCamouflage: 'off' }),
  'direct-balanced': Object.freeze({ id: 'direct-balanced', transport: 'direct', networkMode: 'direct', trafficCamouflage: 'balanced' }),
  'direct-maximum': Object.freeze({ id: 'direct-maximum', transport: 'direct', networkMode: 'direct', trafficCamouflage: 'maximum' }),
  'direct-constant': Object.freeze({ id: 'direct-constant', transport: 'direct', networkMode: 'direct', trafficCamouflage: 'constant' }),
  'direct-high-privacy': Object.freeze({ id: 'direct-high-privacy', transport: 'direct', networkMode: 'direct', trafficCamouflage: 'high-privacy' }),
  'tor-off': Object.freeze({ id: 'tor-off', transport: 'tor', networkMode: 'tor', trafficCamouflage: 'off' }),
  'tor-balanced': Object.freeze({ id: 'tor-balanced', transport: 'tor', networkMode: 'tor', trafficCamouflage: 'balanced' }),
  'tor-maximum': Object.freeze({ id: 'tor-maximum', transport: 'tor', networkMode: 'tor', trafficCamouflage: 'maximum' }),
  'tor-constant': Object.freeze({ id: 'tor-constant', transport: 'tor', networkMode: 'tor', trafficCamouflage: 'constant' }),
  'tor-high-privacy': Object.freeze({ id: 'tor-high-privacy', transport: 'tor', networkMode: 'tor', trafficCamouflage: 'high-privacy' })
})

function exerciseScenario(argv = process.argv) {
  const requested = commandLineValue(argv, 'gpq-test-scenario') || String(process.env.GPQ_TEST_SCENARIO || '').trim().toLowerCase()
  return exerciseScenarioCatalog[requested] || exerciseScenarioCatalog['direct-balanced']
}

function exerciseMarkerFile(testSandbox) {
  return testSandbox?.root ? path.join(testSandbox.root, '.gpq-test-exercise') : ''
}

export function testSandboxExerciseEnabled(testSandbox, argv = process.argv, env = process.env) {
  if (!testSandbox) return false
  if (commandLineFlag(argv, 'gpq-test-exercise')) return true
  if (environmentFlag(env, 'GPQ_TEST_EXERCISE')) return true
  const marker = exerciseMarkerFile(testSandbox)
  return Boolean(marker && fs.existsSync(marker))
}

export function recordTestSandboxExerciseActivation(testSandbox, argv = process.argv, env = process.env) {
  if (!testSandboxExerciseEnabled(testSandbox, argv, env)) return null
  const label = String(testSandbox.label || '').toUpperCase()
  if (!['A', 'B'].includes(label)) return null
  const sharedDir = path.join(path.dirname(testSandbox.root), 'automated-client-exercise')
  fs.mkdirSync(sharedDir, { recursive: true })
  const marker = exerciseMarkerFile(testSandbox)
  const activation = {
    version: EXERCISE_VERSION,
    label,
    pid: process.pid,
    activatedAt: new Date().toISOString(),
    root: testSandbox.root,
    sources: {
      commandLine: commandLineFlag(argv, 'gpq-test-exercise'),
      environment: environmentFlag(env, 'GPQ_TEST_EXERCISE'),
      marker: Boolean(marker && fs.existsSync(marker))
    }
  }
  const file = path.join(sharedDir, `activation-${label}.json`)
  fs.writeFileSync(file, `${JSON.stringify(activation, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  return activation
}

export function recordTestSandboxExerciseBootStage(testSandbox, stage, details = {}, state = 'progress') {
  if (!testSandboxExerciseEnabled(testSandbox)) return null
  const label = String(testSandbox?.label || '').toUpperCase()
  if (!['A', 'B'].includes(label)) return null
  const sharedDir = path.join(path.dirname(testSandbox.root), 'automated-client-exercise')
  fs.mkdirSync(sharedDir, { recursive: true })
  const record = {
    version: EXERCISE_VERSION,
    label,
    pid: process.pid,
    at: new Date().toISOString(),
    state: ['progress', 'ready', 'failed'].includes(String(state)) ? String(state) : 'progress',
    stage: String(stage || 'unknown').slice(0, 160),
    details: details && typeof details === 'object' && !Array.isArray(details) ? details : {}
  }
  const file = path.join(sharedDir, `boot-${label}.json`)
  fs.writeFileSync(file, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  return record
}

async function waitForApplicationBootstrap(sharedDir, label, timeoutMs = 120_000) {
  const file = path.join(sharedDir, `boot-${label}.json`)
  const deadline = Date.now() + timeoutMs
  let last = null
  while (Date.now() < deadline) {
    try {
      if (fs.existsSync(file)) {
        last = JSON.parse(await fs.promises.readFile(file, 'utf8'))
        if (last?.state === 'ready') return last
        if (last?.state === 'failed') throw new Error(`Application security initialization failed at ${last.stage || 'unknown'}: ${last?.details?.message || last?.details?.reason || 'unknown failure'}`)
      }
    } catch (error) {
      if (String(error?.message || '').startsWith('Application security initialization failed')) throw error
    }
    await sleep(100)
  }
  throw new Error(`Timed out waiting for application security initialization; last stage=${last?.stage || 'unreported'}`)
}

function safeJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029')
}

async function waitForFile(file, timeoutMs = 45_000) {
  timeoutMs = transportTimeout(timeoutMs)
  const deadline = Date.now() + timeoutMs
  let lastReadError = null
  while (Date.now() < deadline) {
    if (fs.existsSync(file)) {
      try {
        return JSON.parse(await fs.promises.readFile(file, 'utf8'))
      } catch (error) {
        lastReadError = error
      }
    }
    await sleep(100)
  }
  const suffix = lastReadError ? `; last read error: ${lastReadError.message}` : ''
  throw new Error(`Timed out waiting for ${path.basename(file)}${suffix}`)
}

async function writeJsonAtomic(file, value) {
  await fs.promises.mkdir(path.dirname(file), { recursive: true })
  const temporary = `${file}.tmp-${process.pid}-${randomUUID()}`
  await fs.promises.writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  let lastError = null
  for (let attempt = 0; attempt < 12; attempt += 1) {
    try {
      await fs.promises.rename(temporary, file)
      return
    } catch (error) {
      lastError = error
      if (!['EPERM', 'EACCES', 'EBUSY'].includes(String(error?.code || ''))) throw error
      await sleep(25 * (attempt + 1))
    }
  }
  await fs.promises.rm(temporary, { force: true }).catch(() => {})
  throw lastError || new Error(`Could not publish ${path.basename(file)}`)
}

async function sha256File(file) {
  const hash = createHash('sha256')
  const stream = fs.createReadStream(file)
  for await (const chunk of stream) hash.update(chunk)
  return hash.digest('hex')
}

function eventMatches(message, eventName, match = {}) {
  if (!message || message.event !== eventName) return false
  const payload = message.payload || {}
  for (const [key, expected] of Object.entries(match)) {
    if (expected == null) continue
    if (payload?.[key] !== expected) return false
  }
  return true
}

async function ensureRendererAutomation(mainWindow) {
  const deadline = Date.now() + 30_000
  let preloadReady = false
  while (Date.now() < deadline) {
    if (!mainWindow || mainWindow.isDestroyed()) throw new Error('The sandbox renderer closed before the exercise started')
    try {
      preloadReady = Boolean(await mainWindow.webContents.executeJavaScript(`Boolean(window.gpq && typeof window.gpq.ready === 'function')`, true))
      if (preloadReady) break
    } catch {}
    await sleep(100)
  }
  if (!preloadReady) throw new Error('The packaged renderer did not expose window.gpq within 30 seconds')
  await withTimeout(() => mainWindow.webContents.executeJavaScript(`(() => {
    if (!window.gpq) throw new Error('Ocra preload API is unavailable')
    if (!Array.isArray(window.__gpqExerciseEvents)) window.__gpqExerciseEvents = []
    if (!window.__gpqExerciseSubscribed) {
      window.__gpqExerciseSubscribed = true
      window.__gpqExerciseUnsubscribe = window.gpq.onEvent(message => {
        window.__gpqExerciseEvents.push({ at: Date.now(), ...message })
        if (window.__gpqExerciseEvents.length > 5000) window.__gpqExerciseEvents.splice(0, window.__gpqExerciseEvents.length - 5000)
      })
    }
    return true
  })()`, true), DEFAULT_RENDERER_CALL_TIMEOUT_MS, 'renderer automation subscription')
}

async function rendererCall(mainWindow, method, payload, hasPayload = true, timeoutMs = DEFAULT_RENDERER_CALL_TIMEOUT_MS) {
  const nativeScoped = exerciseNativeSessionId && String(method).startsWith('native')
  const effectivePayload = nativeScoped
    ? { ...(payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {}), nativeSessionId: exerciseNativeSessionId }
    : payload
  const expression = `(async () => {
    const api = window.gpq
    if (!api || typeof api[${safeJson(method)}] !== 'function') throw new Error('Missing preload method: ' + ${safeJson(method)})
    return await api[${safeJson(method)}](${hasPayload ? safeJson(effectivePayload) : ''})
  })()`
  return await withTimeout(
    () => mainWindow.webContents.executeJavaScript(expression, true),
    timeoutMs,
    `preload method ${method}`
  )
}

async function rendererCallArgs(mainWindow, method, args = [], timeoutMs = DEFAULT_RENDERER_CALL_TIMEOUT_MS) {
  const expression = `(async () => {
    const api = window.gpq
    if (!api || typeof api[${safeJson(method)}] !== 'function') throw new Error('Missing preload method: ' + ${safeJson(method)})
    return await api[${safeJson(method)}](...${safeJson(args)})
  })()`
  return await withTimeout(
    () => mainWindow.webContents.executeJavaScript(expression, true),
    timeoutMs,
    `preload method ${method}`
  )
}

async function observeSandboxOnboardingUi(mainWindow, label, timeoutMs = 30_000) {
  const username = `Sandbox${String(label || '').toUpperCase()}`
  const deadline = Date.now() + timeoutMs
  let last = null
  let lastError = null
  while (Date.now() < deadline) {
    if (!mainWindow || mainWindow.isDestroyed()) throw new Error('The sandbox renderer closed while waiting for onboarding UI')
    try {
      last = await mainWindow.webContents.executeJavaScript(`(() => {
        const desired = ${safeJson(username)}
        const input = document.querySelector('input[data-gpq-sandbox-username]')
        const directLabels = Array.from(document.querySelectorAll('label.toggle-row'))
        const directLabel = directLabels.find(node => String(node.textContent || '').includes('Use with my own VPN/without TOR'))
        const directToggle = directLabel ? directLabel.querySelector('input[type="checkbox"]') : null
        return {
          readyState: String(document.readyState || ''),
          present: Boolean(input),
          username: input ? String(input.value || '') : desired,
          direct: Boolean(directToggle && directToggle.checked)
        }
      })()`, true)
      if (!last?.present) {
        const prefs = await rendererCall(mainWindow, 'loadUiPreferences', undefined, false, 10_000).catch(() => null)
        if (prefs?.onboardingComplete && prefs?.username === username) {
          return { present: false, username, direct: prefs?.networkMode === 'direct', alreadyConfigured: true }
        }
      } else if (last.username === username) {
        return { ...last, alreadyConfigured: false }
      }
    } catch (error) {
      lastError = error
    }
    await sleep(100)
  }
  const suffix = lastError ? `; last renderer error: ${lastError.message || String(lastError)}` : ''
  throw new Error(`Sandbox onboarding UI did not autonomously show username ${username} within ${Math.round(timeoutMs / 1000)} seconds; last=${JSON.stringify(last)}${suffix}`)
}

async function clickSandboxFinishSetup(mainWindow, label, timeoutMs = 30_000) {
  const username = `Sandbox${String(label || '').toUpperCase()}`
  const deadline = Date.now() + timeoutMs
  let last = null
  let lastError = null
  while (Date.now() < deadline) {
    try {
      last = await mainWindow.webContents.executeJavaScript(`(() => {
        const input = document.querySelector('input[data-gpq-sandbox-username]')
        const button = document.querySelector('button.primary.setup-button')
        if (!input && button && document.querySelector('.setup-network-options')) {
          if (button.disabled) return { present: true, clicked: false, username: ${safeJson(username)}, disabled: true }
          button.click()
          return { present: true, clicked: true, username: ${safeJson(username)}, disabled: false }
        }
        if (!input || !button) return { present: false, clicked: false, username: input ? String(input.value || '') : '' }
        if (String(input.value || '') !== ${safeJson(username)}) return { present: true, clicked: false, username: String(input.value || ''), disabled: Boolean(button.disabled) }
        if (button.disabled) return { present: true, clicked: false, username: String(input.value || ''), disabled: true }
        button.click()
        return { present: true, clicked: false, username: String(input.value || ''), disabled: false, advancingStep: true }
      })()`, true)
      if (last?.clicked) return last
      const prefs = await rendererCall(mainWindow, 'loadUiPreferences', undefined, false, 10_000).catch(() => null)
      if (prefs?.onboardingComplete && prefs?.username === username) return { present: false, clicked: false, username, alreadyConfigured: true }
    } catch (error) {
      lastError = error
    }
    await sleep(100)
  }
  const suffix = lastError ? `; last renderer error: ${lastError.message || String(lastError)}` : ''
  throw new Error(`Sandbox onboarding Finish setup was not clickable for ${username}; last=${JSON.stringify(last)}${suffix}`)
}
async function rendererEvents(mainWindow) {
  return await mainWindow.webContents.executeJavaScript(`Array.isArray(window.__gpqExerciseEvents) ? window.__gpqExerciseEvents.slice() : []`, true)
}

async function rendererEventCount(mainWindow) {
  return await mainWindow.webContents.executeJavaScript(`Array.isArray(window.__gpqExerciseEvents) ? window.__gpqExerciseEvents.length : 0`, true)
}

async function waitRendererEvent(mainWindow, eventName, match = {}, timeoutMs = 30_000, afterIndex = 0) {
  timeoutMs = transportTimeout(timeoutMs)
  const deadline = Date.now() + timeoutMs
  const effectiveMatch = exerciseNativeSessionId && !Object.prototype.hasOwnProperty.call(match, 'nativeSessionId')
    ? { ...match, nativeSessionId: exerciseNativeSessionId }
    : match
  while (Date.now() < deadline) {
    const events = await rendererEvents(mainWindow)
    const visibleEvents = events.slice(Math.max(0, afterIndex))
    const fatal = exerciseNativeSessionId ? visibleEvents.find(message => {
      if (!['protocolError', 'nativeSessionClosed', 'disconnected'].includes(String(message?.event || ''))) return false
      return String(message?.payload?.nativeSessionId || '') === exerciseNativeSessionId
    }) : null
    if (fatal) throw new Error(`Native exercise session emitted ${fatal.event}: ${fatal.payload?.message || fatal.payload?.detail || JSON.stringify(fatal.payload || {})}`)
    const found = visibleEvents.find(message => eventMatches(message, eventName, effectiveMatch))
    if (found) return found
    await sleep(100)
  }
  const events = await rendererEvents(mainWindow).catch(() => [])
  const recent = events.filter(message => !exerciseNativeSessionId || String(message?.payload?.nativeSessionId || '') === exerciseNativeSessionId).slice(-30).map(message => ({ event: message?.event || '', transferId: message?.payload?.transferId || '', sending: message?.payload?.sending, verified: message?.payload?.verified, paused: message?.payload?.paused, completed: message?.payload?.completed, total: message?.payload?.total, detail: message?.payload?.detail || message?.payload?.message || '' }))
  throw new Error(`Timed out waiting for renderer event ${eventName} matching ${JSON.stringify(effectiveMatch)}; recent native events=${JSON.stringify(recent)}`)
}

async function waitTransferFinished(mainWindow, transferId, sending, { timeoutMs = 180_000, inactivityTimeoutMs = 30_000, afterIndex = 0 } = {}) {
  const deadline = Date.now() + timeoutMs
  let lastActivityAt = Date.now()
  let cursor = Math.max(0, afterIndex)
  let lastCompleted = -1
  let lastTotal = -1
  let lastState = ''
  const scopedSessionId = String(exerciseNativeSessionId || '')
  while (Date.now() < deadline) {
    const events = await rendererEvents(mainWindow)
    const visibleEvents = events.slice(cursor)
    cursor = events.length
    const fatal = scopedSessionId ? visibleEvents.find(message => {
      if (!['protocolError', 'nativeSessionClosed', 'disconnected'].includes(String(message?.event || ''))) return false
      return String(message?.payload?.nativeSessionId || '') === scopedSessionId
    }) : null
    if (fatal) throw new Error(`Native exercise session emitted ${fatal.event}: ${fatal.payload?.message || fatal.payload?.detail || JSON.stringify(fatal.payload || {})}`)
    for (const message of visibleEvents) {
      const payload = message?.payload || {}
      if (scopedSessionId && String(payload.nativeSessionId || '') !== scopedSessionId) continue
      if (String(payload.transferId || '') !== String(transferId || '') || payload.sending !== sending) continue
      if (message.event === 'transferFinished') {
        if (payload.verified !== true) throw new Error(`Transfer ${transferId} finished without cryptographic verification: ${payload.detail || 'no detail'}`)
        return message
      }
      if (message.event === 'transferProgress') {
        const completed = Number(payload.completed)
        const total = Number(payload.total)
        if ((Number.isFinite(completed) && completed > lastCompleted) || (Number.isFinite(total) && total !== lastTotal)) {
          lastCompleted = Number.isFinite(completed) ? completed : lastCompleted
          lastTotal = Number.isFinite(total) ? total : lastTotal
          lastActivityAt = Date.now()
        }
      } else if (message.event === 'transferState') {
        const state = `${Boolean(payload.paused)}:${String(payload.detail || '')}`
        if (state !== lastState) {
          lastState = state
          lastActivityAt = Date.now()
        }
      }
    }
    if (Date.now() - lastActivityAt >= inactivityTimeoutMs) {
      const recent = events.filter(message => {
        const payload = message?.payload || {}
        if (scopedSessionId && String(payload.nativeSessionId || '') !== scopedSessionId) return false
        return String(payload.transferId || '') === String(transferId || '')
      }).slice(-40).map(message => ({ event: message?.event || '', completed: message?.payload?.completed, total: message?.payload?.total, sending: message?.payload?.sending, verified: message?.payload?.verified, paused: message?.payload?.paused, detail: message?.payload?.detail || message?.payload?.message || '' }))
      throw new Error(`Transfer ${transferId} made no observable progress for ${Math.round(inactivityTimeoutMs / 1000)} seconds; lastCompleted=${lastCompleted}; lastTotal=${lastTotal}; recent=${JSON.stringify(recent)}`)
    }
    await sleep(100)
  }
  const events = await rendererEvents(mainWindow).catch(() => [])
  const recent = events.filter(message => String(message?.payload?.transferId || '') === String(transferId || '')).slice(-40).map(message => ({ event: message?.event || '', completed: message?.payload?.completed, total: message?.payload?.total, sending: message?.payload?.sending, verified: message?.payload?.verified, paused: message?.payload?.paused, detail: message?.payload?.detail || message?.payload?.message || '' }))
  throw new Error(`Transfer ${transferId} did not reach verified completion within ${Math.round(timeoutMs / 1000)} seconds; lastCompleted=${lastCompleted}; lastTotal=${lastTotal}; recent=${JSON.stringify(recent)}`)
}

async function requireExerciseNativeSession(mainWindow, stage = 'pairing') {
  const nativeSessionId = String(exerciseNativeSessionId || '')
  if (!nativeSessionId) throw new Error(`The isolated sandbox secure session was not created before ${stage}`)
  const sessions = await rendererCall(mainWindow, 'listNativeSessions', undefined, false, 10_000)
  const session = Array.isArray(sessions) ? sessions.find(value => String(value?.nativeSessionId || '') === nativeSessionId) : null
  if (!session || session.closed || !session.ready) throw new Error(`The isolated sandbox secure session disappeared before ${stage}`)
  return session
}

async function waitNativeState(mainWindow, predicate, timeoutMs = 30_000) {
  timeoutMs = transportTimeout(timeoutMs)
  const deadline = Date.now() + timeoutMs
  let last = null
  while (Date.now() < deadline) {
    try {
      last = await rendererCall(mainWindow, 'nativeGetState', {})
      if (predicate(last)) return last
    } catch {}
    await sleep(1500)
  }
  const diagnostics = last?.diagnostics && typeof last.diagnostics === 'object' ? last.diagnostics : {}
  throw new Error(`Timed out waiting for native session state; last status=${last?.status || 'unknown'}; diagnostics=${JSON.stringify({ transport: diagnostics.transport, dataChannelOpen: diagnostics.dataChannelOpen, remoteDescriptionApplied: diagnostics.remoteDescriptionApplied, gatheringComplete: diagnostics.gatheringComplete, localDescriptionAvailable: diagnostics.localDescriptionAvailable, localCandidateCount: diagnostics.localCandidateCount, handshakeError: diagnostics.handshakeError || '' })}`)
}

function serializeError(error) {
  return {
    name: String(error?.name || 'Error'),
    message: String(error?.message || error || 'Unknown error').slice(0, 2000),
    stack: String(error?.stack || '').slice(0, 8000)
  }
}

function createRecorder(label, statusFile, heartbeatFile) {
  const report = {
    version: EXERCISE_VERSION,
    label,
    pid: process.pid,
    startedAt: new Date().toISOString(),
    finishedAt: '',
    lastProgressAt: new Date().toISOString(),
    currentStep: 'bootstrap',
    passed: false,
    criticalFailure: '',
    steps: [],
    observations: {}
  }
  const persist = async () => {
    report.lastProgressAt = new Date().toISOString()
    await writeJsonAtomic(statusFile, report)
    await writeJsonAtomic(heartbeatFile, {
      version: EXERCISE_VERSION,
      label,
      pid: process.pid,
      at: report.lastProgressAt,
      currentStep: report.currentStep,
      finished: Boolean(report.finishedAt),
      passed: Boolean(report.passed),
      criticalFailure: report.criticalFailure || ''
    })
  }
  const step = async (name, operation, { optional = false, timeoutMs = DEFAULT_STEP_TIMEOUT_MS } = {}) => {
    timeoutMs = transportTimeout(timeoutMs)
    const item = { name, optional, timeoutMs, startedAt: new Date().toISOString(), finishedAt: '', status: 'running' }
    report.currentStep = name
    report.steps.push(item)
    await persist()
    try {
      const value = await withTimeout(operation, timeoutMs, `exercise step ${name}`)
      item.status = 'passed'
      if (value !== undefined) item.result = value
      return value
    } catch (error) {
      item.status = optional ? 'failed-optional' : 'failed'
      item.error = serializeError(error)
      if (!optional && !report.criticalFailure) report.criticalFailure = `${name}: ${item.error.message}`
      if (!optional) throw error
      return null
    } finally {
      item.finishedAt = new Date().toISOString()
      report.currentStep = item.status === 'passed' ? `completed: ${name}` : `${item.status}: ${name}`
      await persist()
    }
  }
  const phase = async name => {
    report.currentStep = `phase: ${name}`
    await persist()
  }
  return { report, persist, step, phase }
}

function issueSandboxReadHandle({ fileCapabilities, mainWindow, file }) {
  if (!mainWindow || mainWindow.isDestroyed()) throw new Error('Renderer is unavailable for filesystem capability issuance')
  return fileCapabilities.register(file, {
    context: { rendererId: mainWindow.webContents.id, channel: 'sandbox:exercise' },
    kind: 'file',
    rights: ['read'],
    endpointsByRight: { read: ['native:sendFile'] },
    usesByRight: { read: 8 }
  })
}

function issueSandboxReceiveDirectoryHandle({ fileCapabilities, mainWindow, directory }) {
  if (!mainWindow || mainWindow.isDestroyed()) throw new Error('Renderer is unavailable for sandbox receive-directory issuance')
  fs.mkdirSync(directory, { recursive: true })
  return fileCapabilities.register(directory, {
    context: { rendererId: mainWindow.webContents.id, channel: 'sandbox:exercise' },
    kind: 'directory',
    rights: ['read', 'write'],
    endpointsByRight: { read: ['native:saveSettings'], write: ['native:acceptIncoming'] },
    usesByRight: { read: 16, write: 4096 },
    childConstraint: { allowChildren: true, maximumDepth: 1, maximumChildren: 4096 }
  })
}

async function createLocalRecordExercise(mainWindow, label, peerLabel, report) {
  const state = await rendererCall(mainWindow, 'nativeGetState', {})
  const peerFingerprint = String(state?.identity?.peerFingerprint || '')
  const ownFingerprint = String(state?.identity?.fingerprint || '')
  if (peerFingerprint) {
    let contactId = String(report.observations.contactId || '')
    if (!contactId) {
      const contact = await rendererCall(mainWindow, 'saveContact', {
        fingerprint: peerFingerprint,
        username: `Sandbox${peerLabel}`,
        nickname: `Automated peer ${peerLabel}`,
        permanent: false,
        mutualConsent: true,
        notes: 'Created by the sandbox full-client exercise.'
      })
      contactId = contact?.id || ''
      report.observations.contactId = contactId
    }
    const contacts = await rendererCall(mainWindow, 'loadContacts', undefined, false)
    if (!contacts.some(item => item.id === contactId)) throw new Error('Saved peer contact was not returned by loadContacts')
  }
  if (ownFingerprint) {
    const group = await rendererCall(mainWindow, 'saveGroup', {
      id: randomUUID(),
      name: `Sandbox ${label} Exercise Group`,
      ownerFingerprint: ownFingerprint,
      permanent: false
    })
    report.observations.groupId = group?.id || ''
    const groups = await rendererCall(mainWindow, 'loadGroups', undefined, false)
    if (!groups.some(item => item.id === group.id)) throw new Error('Saved exercise group was not returned by loadGroups')
  }
}

async function pairClients({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report, scenario }) {
  await step('renderer preload ready', async () => {
    await ensureRendererAutomation(mainWindow)
    await rendererCall(mainWindow, 'ready', undefined, false)
    return true
  })
  await step('sandbox username UI autofill', async () => {
    const result = await observeSandboxOnboardingUi(mainWindow, label)
    const desiredUsername = testSandbox.username || `Sandbox${label}`
    if (result.present && result.username !== desiredUsername) throw new Error(`Sandbox username field did not receive ${desiredUsername}`)
    report.observations.usernameUi = result
    return result
  })
  await step('application security initialization', async () => {
    const state = await waitForApplicationBootstrap(sharedDir, label, 120_000)
    return { stage: state.stage, state: state.state }
  }, { timeoutMs: 125_000 })
  await step('autonomous sandbox onboarding', async () => {
    const desiredUsername = testSandbox.username || `Sandbox${label}`
    const ui = await clickSandboxFinishSetup(mainWindow, label)
    await sleep(400)
    const current = await rendererCall(mainWindow, 'loadUiPreferences', undefined, false)
    const saved = await rendererCall(mainWindow, 'saveUiPreferences', {
      ...current,
      onboardingComplete: true,
      username: desiredUsername,
      screenCaptureProtection: false,
      networkPrivacyContinuousTest: false,
      torSocksHost: '127.0.0.1',
      torSocksPort: testSandbox.basePort,
      torControlHost: '127.0.0.1',
      torControlPort: testSandbox.basePort + 1,
      onionLocalPort: testSandbox.basePort + 4
    })
    if (!saved?.onboardingComplete || saved?.username !== desiredUsername) throw new Error(`Sandbox onboarding did not persist ${desiredUsername}`)
    report.observations.username = saved.username
    report.observations.onboardingUi = ui
    return { username: saved.username, onboardingComplete: saved.onboardingComplete, ui }
  })
  if (scenario.transport === 'tor') {
    await step('managed Tor auto-install and local runtime readiness', async () => {
      const installed = await rendererCall(mainWindow, 'installTor', { forceDownload: false }, true, 240_000)
      const status = await rendererCall(mainWindow, 'getTorRuntimeStatus', true, true, 45_000)
      if (!status?.installed || !status?.running) throw new Error(`Managed Tor did not become installed and locally ready: ${JSON.stringify(status)}`)
      const socksHost = status.socksHost || installed?.preferences?.torSocksHost || '127.0.0.1'
      const socksPort = status.socksPort || installed?.preferences?.torSocksPort || 0
      let externalReachable = false
      let externalDetail = ''
      try {
        const probe = await rendererCallArgs(mainWindow, 'testTor', [socksHost, Number(socksPort)], 20_000)
        externalReachable = Boolean(probe?.ok)
        externalDetail = String(probe?.detail || '')
      } catch (error) {
        externalDetail = String(error?.message || error || 'Tor circuit probe unavailable').slice(0, 512)
      }
      report.observations.tor = {
        installed: true,
        running: true,
        localReady: true,
        externalReachable,
        externalDetail,
        version: status.version || '',
        binaryPath: status.binaryPath || '',
        socksHost,
        socksPort,
        controlHost: status.controlHost || installed?.preferences?.torControlHost || '127.0.0.1',
        controlPort: status.controlPort || installed?.preferences?.torControlPort || 0,
        cookiePath: status.cookiePath || installed?.preferences?.torControlCookiePath || ''
      }
      return { ...report.observations.tor, cookiePath: report.observations.tor.cookiePath ? '[brokered]' : '' }
    }, { timeoutMs: 250_000 })
  }
  await step('native backend exercise readiness', async () => {
    const state = await waitNativeState(mainWindow, value => Boolean(value && typeof value === 'object'), 30_000)
    return { status: state?.status || '', secure: Boolean(state?.secure), fingerprintAvailable: Boolean(state?.identity?.fingerprint) }
  }, { timeoutMs: 35_000 })
  await step(`${scenario.networkMode} network mode active`, async () => {
    await rendererCall(mainWindow, 'setNetworkMode', scenario.networkMode, true, scenario.transport === 'tor' ? 240_000 : DEFAULT_RENDERER_CALL_TIMEOUT_MS)
    const mode = await rendererCall(mainWindow, 'getNetworkMode', undefined, false)
    const active = mode?.networkMode || mode?.mode || mode
    if (active !== scenario.networkMode) throw new Error(`Expected ${scenario.networkMode} mode, received ${JSON.stringify(mode)}`)
    return { mode: active }
  }, { timeoutMs: scenario.transport === 'tor' ? 250_000 : DEFAULT_STEP_TIMEOUT_MS })

  const readyFile = path.join(sharedDir, `ready-${label}.json`)
  await writeJsonAtomic(readyFile, { label, scenario: scenario.id, readyAt: new Date().toISOString() })
  const peerReady = await waitForFile(path.join(sharedDir, `ready-${label === 'A' ? 'B' : 'A'}.json`), 45_000)
  if (peerReady.scenario !== scenario.id) throw new Error(`Peer scenario mismatch: ${peerReady.scenario || 'unknown'} versus ${scenario.id}`)

  if (scenario.transport === 'paused') {
    await step('paused mode blocks secure session creation', async () => {
      let blocked = false
      let detail = ''
      let createdSessionId = ''
      try {
        const session = await rendererCall(mainWindow, 'createNativeSession', { label: `sandbox-exercise-${scenario.id}-${label}` })
        createdSessionId = String(session?.nativeSessionId || '')
      } catch (error) {
        blocked = true
        detail = String(error?.message || error || '').slice(0, 512)
      }
      if (createdSessionId) await rendererCall(mainWindow, 'closeNativeSession', createdSessionId).catch(() => {})
      if (!blocked) throw new Error('Paused mode allowed a secure backend session to be created')
      return { blocked, detail }
    })
    await writeJsonAtomic(path.join(sharedDir, `paused-${label}.json`), { label, blocked: true, at: new Date().toISOString() })
    const peer = await waitForFile(path.join(sharedDir, `paused-${label === 'A' ? 'B' : 'A'}.json`), 30_000)
    if (!peer.blocked) throw new Error('The peer did not confirm paused-mode network blocking')
    report.observations.expectedBlock = true
    return { expectedBlock: true }
  }

  await step('isolated secure session ready', async () => {
    const session = await rendererCall(mainWindow, 'createNativeSession', { label: `sandbox-exercise-${scenario.id}-${label}` })
    exerciseNativeSessionId = String(session?.nativeSessionId || '')
    if (!exerciseNativeSessionId) throw new Error('The isolated sandbox pairing backend did not return a native session identifier')
    report.observations.nativeSessionId = exerciseNativeSessionId
    await requireExerciseNativeSession(mainWindow, 'native settings configuration')
    return session
  })

  await step('native settings configured', async () => {
    await requireExerciseNativeSession(mainWindow, 'native settings configuration')
    const receiveDirectory = testSandbox.receiveDirectory || path.join(testSandbox.downloads, 'Ocra')
    const receiveDirectoryHandle = issueSandboxReceiveDirectoryHandle({ fileCapabilities, mainWindow, directory: receiveDirectory })
    const payload = {
      displayName: testSandbox.displayName || `Sandbox ${label}`,
      receiveDirectory: receiveDirectoryHandle,
      receiveDirectoryLabel: receiveDirectory,
      shareDisplayName: true,
      uploadLimitKbps: 8192,
      downloadLimitKbps: 8192,
      concurrentTransfers: 2,
      keyRotationHours: 6,
      trafficCamouflage: scenario.trafficCamouflage
    }
    if (scenario.trafficCamouflage === 'high-privacy') {
      const intervalMs = Number(process.env.GPQ_TEST_HIGH_PRIVACY_INTERVAL_MS || 100)
      if (![50, 100, 250, 500].includes(intervalMs)) throw new Error('The exercise high-privacy interval must be 50, 100, 250, or 500 ms')
      Object.assign(payload, {
        highPrivacyRecordBytes: 65536,
        highPrivacyIntervalMs: intervalMs,
        highPrivacyMaxDeliveryDelayMs: 100,
        highPrivacyFilePaddingRecords: 4,
        highPrivacyStartPaddingRecords: 4,
        highPrivacyStopPaddingRecords: 4
      })
      report.observations.highPrivacyProfile = { recordBytes: payload.highPrivacyRecordBytes, intervalMs }
    }
    return await rendererCall(mainWindow, 'nativeSaveSettings', payload)
  })

  if (scenario.transport === 'direct') {
    if (label === 'A') {
      await step('create direct pairing offer', async () => {
        await requireExerciseNativeSession(mainWindow, 'offer creation')
        await rendererCall(mainWindow, 'nativeCreateOffer', {})
        const offer = await waitRendererEvent(mainWindow, 'connectionCode', { kind: 'offer' }, 30_000)
        await writeJsonAtomic(path.join(sharedDir, 'offer.json'), { code: offer.payload.code })
        return { offerBytes: String(offer.payload.code || '').length }
      })
      await step('apply direct pairing answer', async () => {
        const answer = await waitForFile(path.join(sharedDir, 'answer.json'), 45_000)
        await rendererCall(mainWindow, 'nativeApplyAnswer', { code: answer.code })
        return { answerBytes: String(answer.code || '').length }
      })
    } else {
      await step('answer direct pairing offer', async () => {
        const offer = await waitForFile(path.join(sharedDir, 'offer.json'), 45_000)
        await requireExerciseNativeSession(mainWindow, 'answer creation')
        await rendererCall(mainWindow, 'nativeCreateAnswer', { code: offer.code })
        const answer = await waitRendererEvent(mainWindow, 'connectionCode', { kind: 'answer' }, 30_000)
        await writeJsonAtomic(path.join(sharedDir, 'answer.json'), { code: answer.payload.code })
        return { offerBytes: String(offer.code || '').length, answerBytes: String(answer.payload.code || '').length }
      })
    }
  } else if (scenario.transport === 'tor') {
    if (label === 'A') {
      await step('create managed onion service', async () => {
        const tor = report.observations.tor || {}
        const result = await rendererCall(mainWindow, 'createManagedOnion', {
          host: tor.controlHost || '127.0.0.1',
          port: Number(tor.controlPort || 9051),
          cookiePath: tor.cookiePath || '',
          virtualPort: 443,
          localPort: Number(testSandbox.basePort + 4)
        }, true, 60_000)
        if (!result?.active || !/^[a-z2-7]{56}\.onion$/.test(String(result.onionAddress || ''))) throw new Error(`Managed onion service did not become active: ${JSON.stringify(result)}`)
        report.observations.onionAddress = result.onionAddress
        report.observations.onionVirtualPort = result.virtualPort
        report.observations.onionLocalPort = result.localPort
        return { active: true, onionAddress: result.onionAddress, virtualPort: result.virtualPort, localPort: result.localPort }
      }, { timeoutMs: 70_000 })
      await step('create Tor onion pairing invite', async () => {
        await requireExerciseNativeSession(mainWindow, 'onion offer creation')
        const result = await rendererCall(mainWindow, 'nativeCreateOnionOffer', {
          onionAddress: report.observations.onionAddress,
          virtualPort: Number(report.observations.onionVirtualPort || 443),
          localPort: Number(report.observations.onionLocalPort || testSandbox.basePort + 4)
        }, true, 60_000)
        if (!String(result?.inviteCode || '').startsWith('GPQO2:')) throw new Error('The onion host did not return a GPQO2 invite')
        await writeJsonAtomic(path.join(sharedDir, 'onion-invite.json'), { inviteCode: result.inviteCode })
        return { inviteBytes: String(result.inviteCode).length, transport: result.transport, multiplexGateway: Boolean(result.multiplexGateway) }
      }, { timeoutMs: 70_000 })
    } else {
      await step('join Tor onion pairing invite', async () => {
        const invite = await waitForFile(path.join(sharedDir, 'onion-invite.json'), 90_000)
        await requireExerciseNativeSession(mainWindow, 'onion invite join')
        const result = await rendererCall(mainWindow, 'nativeJoinOnion', { inviteCode: invite.inviteCode }, true, 120_000)
        if (result?.transport !== 'tor-onion-tcp') throw new Error(`Unexpected onion transport result: ${JSON.stringify(result)}`)
        return result
      }, { timeoutMs: 130_000 })
    }
  }

  const secureState = await step(`${scenario.transport} hybrid secure session established`, async () => await waitNativeState(mainWindow, value => Boolean(value?.secure && value?.safetyCode && value?.sessionBinding), scenario.transport === 'tor' ? 330_000 : 60_000), { timeoutMs: scenario.transport === 'tor' ? 340_000 : 70_000 })
  report.observations.safetyCode = secureState?.safetyCode || ''
  report.observations.sessionBinding = secureState?.sessionBinding || ''
  report.observations.transport = secureState?.diagnostics?.transport || scenario.transport
  report.observations.trafficCamouflage = scenario.trafficCamouflage

  const identityState = await step('authenticated peer identity ready', async () => await waitNativeState(mainWindow, value => {
    const peerFingerprint = String(value?.identity?.peerFingerprint || '').toLowerCase()
    return Boolean(value?.secure && value?.identity?.peerSignatureValid && /^[0-9a-f]{64}$/.test(peerFingerprint))
  }, 45_000), { timeoutMs: 55_000 })
  report.observations.peerFingerprint = String(identityState?.identity?.peerFingerprint || '').toLowerCase()

  await step('safety verification', async () => {
    await rendererCall(mainWindow, 'nativeVerifySafety', { verified: true })
    return await waitNativeState(mainWindow, value => Boolean(value?.localVerified && value?.peerVerified && value?.readyToContinue), 45_000)
  }, { timeoutMs: 55_000 })
  await step('trust peer identity', async () => {
    await rendererCall(mainWindow, 'nativeTrustCurrentPeer', { label: `Sandbox ${label === 'A' ? 'B' : 'A'} automated peer` })
    const state = await rendererCall(mainWindow, 'nativeGetState', {})
    const peerFingerprint = String(state?.identity?.peerFingerprint || '').toLowerCase()
    if (!state?.identity?.peerSignatureValid || !/^[0-9a-f]{64}$/.test(peerFingerprint)) throw new Error('The trusted peer fingerprint is unavailable after trust')
    if (report.observations.peerFingerprint && report.observations.peerFingerprint !== peerFingerprint) throw new Error('The authenticated peer fingerprint changed before contact persistence')
    report.observations.peerFingerprint = peerFingerprint
    return { peerFingerprint }
  })
  await step('persist paired peer contact', async () => {
    const peerFingerprint = String(report.observations.peerFingerprint || '').toLowerCase()
    if (!/^[0-9a-f]{64}$/.test(peerFingerprint)) throw new Error('The paired peer fingerprint is unavailable')
    const contact = await rendererCall(mainWindow, 'saveContact', {
      fingerprint: peerFingerprint,
      username: `Sandbox${label === 'A' ? 'B' : 'A'}`,
      nickname: `Automated peer ${label === 'A' ? 'B' : 'A'}`,
      permanent: false,
      mutualConsent: true,
      notes: `Created by the ${scenario.id} sandbox client matrix exercise.`
    })
    report.observations.contactId = contact?.id || ''
    if (!report.observations.contactId) throw new Error('The saved peer contact did not return an identifier')
    return { contactId: report.observations.contactId }
  })

  await writeJsonAtomic(path.join(sharedDir, `paired-${label}.json`), { label, scenario: scenario.id, pairedAt: new Date().toISOString(), sessionBinding: report.observations.sessionBinding })
  const peerPaired = await waitForFile(path.join(sharedDir, `paired-${label === 'A' ? 'B' : 'A'}.json`), 45_000)
  if (peerPaired.scenario !== scenario.id) throw new Error(`The two clients paired under different scenarios: ${scenario.id} versus ${peerPaired.scenario || 'unknown'}`)
  if (peerPaired.sessionBinding && report.observations.sessionBinding && peerPaired.sessionBinding !== report.observations.sessionBinding) throw new Error('The two clients reported different session bindings')
  return { expectedBlock: false }
}

async function exerciseChat({ mainWindow, label, sharedDir, step, report, scenario }) {
  if (label === 'A') {
    await step('typing indicator A to B', async () => {
      await rendererCall(mainWindow, 'nativeTyping', { typing: true })
      await writeJsonAtomic(path.join(sharedDir, 'typing-A-on.json'), { at: new Date().toISOString(), scenario: scenario.id })
      await waitForFile(path.join(sharedDir, 'typing-B-seen.json'), scenario.trafficCamouflage === 'high-privacy' ? 20_000 : 10_000)
      await rendererCall(mainWindow, 'nativeTyping', { typing: false })
      return true
    })
    const outgoing = await step('message A to B', async () => await rendererCall(mainWindow, 'nativeSendChat', { text: 'Hello from Sandbox A — automated encrypted client exercise.' }))
    report.observations.primaryMessageId = outgoing?.id || ''
    await writeJsonAtomic(path.join(sharedDir, 'a-message.json'), { id: outgoing.id, text: outgoing.text })
    await step('receive read receipt and reaction from B', async () => {
      await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'receipt', status: 'read', targetId: outgoing.id }, 30_000)
      await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'reaction', targetId: outgoing.id }, 30_000)
      return true
    })
    await step('receive reply from B', async () => {
      const event = await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'message', direction: 'incoming', text: 'Hello back from Sandbox B — encrypted reply received.' }, 30_000)
      await writeJsonAtomic(path.join(sharedDir, 'b-message.json'), { id: event.payload.id, text: event.payload.text })
      return event.payload
    })
    await step('edit A message', async () => await rendererCall(mainWindow, 'nativeEditMessage', { messageId: outgoing.id, text: 'Hello from Sandbox A — edited after encrypted delivery.' }))
    const bMessage = await waitForFile(path.join(sharedDir, 'b-message.json'), 20_000)
    await step('react to B reply', async () => await rendererCall(mainWindow, 'nativeReactMessage', { messageId: bMessage.id, emoji: '✅', add: true }))
    await step('send expiring message', async () => await rendererCall(mainWindow, 'nativeSendChat', { text: 'Sandbox A ephemeral message', expiresSeconds: 5 }))
    await step('send collaboration contact card', async () => await rendererCall(mainWindow, 'nativeSendCollaborationEvent', { event: { kind: 'contact_card', username: 'Sandbox.A' } }))
    await waitForFile(path.join(sharedDir, 'chat-B-done.json'), 30_000)
  } else {
    await step('receive typing indicator from A', async () => {
      await waitForFile(path.join(sharedDir, 'typing-A-on.json'), 20_000)
      const event = await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'typing', direction: 'incoming', typing: true }, scenario.trafficCamouflage === 'high-privacy' ? 45_000 : 30_000)
      await writeJsonAtomic(path.join(sharedDir, 'typing-B-seen.json'), { at: new Date().toISOString(), scenario: scenario.id })
      return event
    })
    const incoming = await step('receive message from A', async () => {
      const event = await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'message', direction: 'incoming', text: 'Hello from Sandbox A — automated encrypted client exercise.' }, 30_000)
      return event.payload
    })
    await step('mark A message read', async () => await rendererCall(mainWindow, 'nativeMarkRead', { messageId: incoming.id }))
    await step('react to A message', async () => await rendererCall(mainWindow, 'nativeReactMessage', { messageId: incoming.id, emoji: '✅', add: true }))
    const reply = await step('reply B to A', async () => await rendererCall(mainWindow, 'nativeSendChat', { text: 'Hello back from Sandbox B — encrypted reply received.', replyTo: incoming.id }))
    await writeJsonAtomic(path.join(sharedDir, 'b-outgoing-message.json'), { id: reply.id, text: reply.text })
    await step('receive A message edit', async () => await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'edit', targetId: incoming.id }, 30_000))
    await step('receive reaction from A', async () => await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'reaction', targetId: reply.id }, 30_000))
    await step('receive expiring message', async () => await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'message', direction: 'incoming', text: 'Sandbox A ephemeral message' }, 30_000))
    await step('receive collaboration contact card', async () => await waitRendererEvent(mainWindow, 'chatEvent', { kind: 'contact_card', direction: 'incoming', username: 'Sandbox.A' }, 30_000))
    await writeJsonAtomic(path.join(sharedDir, 'chat-B-done.json'), { finishedAt: new Date().toISOString() })
  }
}

async function exerciseAcceptedTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report }) {
  const tor = report.scenario.transport === 'tor'
  const transferDeadline = { timeoutMs: tor ? 1800_000 : 180_000, inactivityTimeoutMs: tor ? 330_000 : 30_000 }
  const transferDone = path.join(sharedDir, 'file-A-to-B-done.json')
  if (label === 'A') {
    const source = path.join(testSandbox.downloads, 'sandbox-A-message.txt')
    const sourceSha256 = await sha256File(source)
    const handle = issueSandboxReadHandle({ fileCapabilities, mainWindow, file: source })
    const result = await step('offer encrypted file A to B', async () => await rendererCall(mainWindow, 'nativeSendFile', { path: handle, kind: 'file', sha256: sourceSha256 }))
    await writeJsonAtomic(path.join(sharedDir, 'file-A-to-B-offer.json'), { transferId: result.transferId, fileName: result.fileName, sourceSha256 })
    await step('sender observes A to B verified transfer finish', async () => await waitTransferFinished(mainWindow, result.transferId, true, transferDeadline), { timeoutMs: transferDeadline.timeoutMs + 10_000 })
    await waitForFile(transferDone, 45_000)
  } else {
    const offered = await waitForFile(path.join(sharedDir, 'file-A-to-B-offer.json'), 45_000)
    const event = await step('receive file offer from A', async () => await waitRendererEvent(mainWindow, 'incomingFile', { transferId: offered.transferId }, 30_000))
    await step('accept file from A', async () => await rendererCall(mainWindow, 'nativeAcceptIncoming', { transferId: offered.transferId }))
    await step('receiver observes A to B verified transfer finish', async () => await waitTransferFinished(mainWindow, offered.transferId, false, transferDeadline), { timeoutMs: transferDeadline.timeoutMs + 10_000 })
    const received = path.join(testSandbox.downloads, 'Ocra', event.payload?.fileName || offered.fileName)
    const deadline = Date.now() + 10_000
    while (!fs.existsSync(received) && Date.now() < deadline) await sleep(100)
    if (!fs.existsSync(received)) throw new Error(`Received file was not materialized at ${received}`)
    const receivedHash = await sha256File(received)
    if (receivedHash !== offered.sourceSha256) throw new Error('A to B transferred file SHA-256 did not match the source')
    report.observations.receivedFileA = received
    await writeJsonAtomic(transferDone, { received, sha256: receivedHash })
  }
}

async function exercisePauseResumeTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report }) {
  const tor = report.scenario.transport === 'tor'
  const transferDeadline = { timeoutMs: tor ? 1800_000 : 180_000, inactivityTimeoutMs: tor ? 330_000 : 30_000 }
  const doneFile = path.join(sharedDir, 'file-B-to-A-done.json')
  if (label === 'B') {
    const source = path.join(testSandbox.downloads, 'sandbox-B-8MiB.bin')
    const sourceSha256 = await sha256File(source)
    const handle = issueSandboxReadHandle({ fileCapabilities, mainWindow, file: source })
    const result = await step('offer 8 MiB encrypted file B to A', async () => await rendererCall(mainWindow, 'nativeSendFile', { path: handle, kind: 'file', sha256: sourceSha256 }))
    await writeJsonAtomic(path.join(sharedDir, 'file-B-to-A-offer.json'), { transferId: result.transferId, fileName: result.fileName, sourceSha256 })
    await step('sender observes B to A verified transfer finish', async () => await waitTransferFinished(mainWindow, result.transferId, true, transferDeadline), { timeoutMs: transferDeadline.timeoutMs + 10_000 })
    await step('sender observes B to A pause and resume', async () => {
      const events = await rendererEvents(mainWindow)
      const scoped = events.filter(message => message?.event === 'transferState' && message?.payload?.transferId === result.transferId && message?.payload?.sending === true)
      if (!scoped.some(message => message?.payload?.paused === true)) throw new Error('Sender never observed the receiver pause the B to A transfer')
      if (!scoped.some(message => message?.payload?.paused === false && String(message?.payload?.detail || '').toLowerCase().includes('resum'))) throw new Error('Sender never observed the receiver resume the B to A transfer')
      return { states: scoped.map(message => ({ paused: message.payload.paused, detail: message.payload.detail || '' })) }
    })
    await waitForFile(doneFile, 90_000)
  } else {
    const offered = await waitForFile(path.join(sharedDir, 'file-B-to-A-offer.json'), 45_000)
    const event = await step('receive 8 MiB file offer from B', async () => await waitRendererEvent(mainWindow, 'incomingFile', { transferId: offered.transferId }, 30_000))
    const progressCursor = await rendererEventCount(mainWindow)
    await step('accept 8 MiB file from B', async () => await rendererCall(mainWindow, 'nativeAcceptIncoming', { transferId: offered.transferId }))
    await step('receive B to A transfer progress before pause', async () => await waitRendererEvent(mainWindow, 'transferProgress', { transferId: offered.transferId, sending: false }, 20_000, progressCursor))
    await step('pause incoming B to A transfer', async () => {
      const cursor = await rendererEventCount(mainWindow)
      await rendererCall(mainWindow, 'nativeSetTransferPaused', { transferId: offered.transferId, paused: true })
      return await waitRendererEvent(mainWindow, 'transferState', { transferId: offered.transferId, sending: false, paused: true }, 10_000, cursor)
    })
    await sleep(350)
    await step('resume incoming B to A transfer', async () => {
      const cursor = await rendererEventCount(mainWindow)
      await rendererCall(mainWindow, 'nativeSetTransferPaused', { transferId: offered.transferId, paused: false })
      return await waitRendererEvent(mainWindow, 'transferState', { transferId: offered.transferId, sending: false, paused: false }, 10_000, cursor)
    })
    await step('receiver observes B to A verified transfer finish', async () => await waitTransferFinished(mainWindow, offered.transferId, false, transferDeadline), { timeoutMs: transferDeadline.timeoutMs + 10_000 })
    const received = path.join(testSandbox.downloads, 'Ocra', event.payload?.fileName || offered.fileName)
    const deadline = Date.now() + 10_000
    while (!fs.existsSync(received) && Date.now() < deadline) await sleep(100)
    if (!fs.existsSync(received)) throw new Error(`Received 8 MiB file was not materialized at ${received}`)
    const receivedHash = await sha256File(received)
    if (receivedHash !== offered.sourceSha256) throw new Error('B to A transferred file SHA-256 did not match the source')
    report.observations.receivedFileB = received
    await writeJsonAtomic(doneFile, { received, sha256: receivedHash })
  }
}

async function exerciseRejectedTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step }) {
  if (label === 'A') {
    await waitForFile(path.join(sharedDir, 'file-B-to-A-done.json'), 60_000)
    const source = path.join(testSandbox.downloads, 'sandbox-A-message.txt')
    const sourceSha256 = await sha256File(source)
    const handle = issueSandboxReadHandle({ fileCapabilities, mainWindow, file: source })
    const result = await step('offer file for rejection test', async () => await rendererCall(mainWindow, 'nativeSendFile', { path: handle, kind: 'file', sha256: sourceSha256 }))
    await writeJsonAtomic(path.join(sharedDir, 'file-reject-offer.json'), { transferId: result.transferId })
    await waitForFile(path.join(sharedDir, 'file-reject-done.json'), 30_000)
  } else {
    const offered = await waitForFile(path.join(sharedDir, 'file-reject-offer.json'), 45_000)
    await step('receive rejection-test offer', async () => await waitRendererEvent(mainWindow, 'incomingFile', { transferId: offered.transferId }, 30_000))
    await step('reject incoming file', async () => await rendererCall(mainWindow, 'nativeRejectIncoming', { transferId: offered.transferId }))
    await writeJsonAtomic(path.join(sharedDir, 'file-reject-done.json'), { rejectedAt: new Date().toISOString() })
  }
}

async function exerciseCallSignaling({ mainWindow, label, sharedDir, step, report, scenario }) {
  const callId = '6e5d11c8-56c7-4f39-90f1-5e901f2ac641'
  const mediaTransport = scenario.transport === 'tor' ? 'onion-media-v1' : 'direct-webrtc'
  const mediaSuite = scenario.transport === 'tor' ? 'GPQ-AEAD/3' : 'GPQ-Media/2'
  const onionCapabilities = scenario.transport === 'tor' ? { onionMediaTypes: ['audio/webm;codecs=opus'] } : {}
  if (scenario.transport === 'direct' && scenario.trafficCamouflage === 'high-privacy') {
    if (label === 'A') {
      const cursor = await rendererEventCount(mainWindow)
      await step('send high-privacy direct call invite', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'call-invite', callId, mode: 'voice', transport: mediaTransport, mediaSuite, ...onionCapabilities } }))
      await step('receive high-privacy direct call rejection', async () => await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'call-reject', callId }, 30_000, cursor))
    } else {
      await step('receive high-privacy direct call invite', async () => await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'call-invite', callId }, 30_000))
      await step('reject high-privacy direct call media policy', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'call-reject', callId, transport: mediaTransport, reason: 'high-privacy direct mode does not expose live media' } }))
    }
    report.observations.highPrivacyDirectCallPolicy = 'signaling-only-rejected-before-media'
    return
  }
  if (label === 'A') {
    const acceptanceCursor = await rendererEventCount(mainWindow)
    await step('send voice-call invite', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'call-invite', callId, mode: 'voice', transport: mediaTransport, mediaSuite, ...onionCapabilities } }))
    await step('receive voice-call acceptance', async () => await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'call-accept', callId }, 30_000, acceptanceCursor))
    await rendererCall(mainWindow, 'nativeSetCallActive', { active: true, callId })
    const keys = await step('derive A call media keys', async () => await rendererCall(mainWindow, 'nativeGetMediaKeys', { callId }))
    await writeJsonAtomic(path.join(sharedDir, 'call-keys-A.json'), { suite: keys.suite, sendAudioKey: keys.sendAudioKey, receiveAudioKey: keys.receiveAudioKey, sendVideoKey: keys.sendVideoKey, receiveVideoKey: keys.receiveVideoKey })
    const peerKeys = await waitForFile(path.join(sharedDir, 'call-keys-B.json'), 30_000)
    if (keys.sendAudioKey !== peerKeys.receiveAudioKey || keys.receiveAudioKey !== peerKeys.sendAudioKey) throw new Error('Call audio keys were not complementary across clients')
    report.observations.mediaSuite = keys.suite
    await step('send call media-state signal', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'media-state', callId, transport: mediaTransport, muted: true, camera: false, screen: false } }))
    await step('end voice-call signaling', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'call-end', callId, transport: mediaTransport, reason: 'sandbox exercise complete' } }))
    await rendererCall(mainWindow, 'nativeSetCallActive', { active: false, callId })
    await waitForFile(path.join(sharedDir, 'call-B-done.json'), 20_000)
  } else {
    await step('receive voice-call invite', async () => {
      const event = await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'call-invite', callId }, 30_000)
      return event.payload
    })
    await step('accept voice-call signaling', async () => await rendererCall(mainWindow, 'nativeSendMediaSignal', { signal: { type: 'call-accept', callId, mode: 'voice', transport: mediaTransport, mediaSuite, ...onionCapabilities } }))
    await rendererCall(mainWindow, 'nativeSetCallActive', { active: true, callId })
    const keys = await step('derive B call media keys', async () => await rendererCall(mainWindow, 'nativeGetMediaKeys', { callId }))
    await writeJsonAtomic(path.join(sharedDir, 'call-keys-B.json'), { suite: keys.suite, sendAudioKey: keys.sendAudioKey, receiveAudioKey: keys.receiveAudioKey, sendVideoKey: keys.sendVideoKey, receiveVideoKey: keys.receiveVideoKey })
    const peerKeys = await waitForFile(path.join(sharedDir, 'call-keys-A.json'), 30_000)
    if (keys.sendAudioKey !== peerKeys.receiveAudioKey || keys.receiveAudioKey !== peerKeys.sendAudioKey) throw new Error('Call audio keys were not complementary across clients')
    await step('receive call media-state signal', async () => await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'media-state', callId }, 30_000))
    await step('receive call end signal', async () => await waitRendererEvent(mainWindow, 'mediaSignal', { type: 'call-end', callId }, 30_000))
    await rendererCall(mainWindow, 'nativeSetCallActive', { active: false, callId })
    await writeJsonAtomic(path.join(sharedDir, 'call-B-done.json'), { finishedAt: new Date().toISOString() })
  }
}

async function exerciseLocalLink({ mainWindow, label, sharedDir, step, report }) {
  if (label === 'A') {
    const state = await rendererCall(mainWindow, 'nativeGetState', {})
    const sourceFingerprint = String(state?.identity?.peerFingerprint || report.observations.peerFingerprint || '')
    const contactId = String(report.observations.contactId || '')
    if (!sourceFingerprint || !contactId) throw new Error('Local Link exercise requires the verified saved peer contact')
    const result = await step('offer permission-scoped Local Link', async () => await rendererCall(mainWindow, 'nativeShareLocalPort', {
      profile: {
        label: 'Sandbox full-client exercise Local Link',
        protocol: 'tcp',
        targetAddress: '127.0.0.1',
        targetPort: 9,
        allowedAddresses: ['127.0.0.1'],
        maxConnections: 1,
        bandwidthKbps: 1024,
        idleTimeoutSeconds: 30,
        minutes: 1,
        oneUse: true,
        requireUserPresence: false,
        sourceKind: 'contact',
        sourceFingerprint
      },
      securityContext: { contactId, action: 'local-link', transport: 'direct-webrtc', identityVerified: true, protocolVersion: 2 }
    }))
    await writeJsonAtomic(path.join(sharedDir, 'local-link-offer.json'), { shareId: result.shareId })
    await waitForFile(path.join(sharedDir, 'local-link-rejected.json'), 30_000)
  } else {
    const offered = await waitForFile(path.join(sharedDir, 'local-link-offer.json'), 30_000)
    await step('receive Local Link offer', async () => await waitRendererEvent(mainWindow, 'localLinkOffered', { shareId: offered.shareId }, 30_000))
    await step('reject Local Link offer', async () => await rendererCall(mainWindow, 'nativeRejectLocalLink', { shareId: offered.shareId }))
    await writeJsonAtomic(path.join(sharedDir, 'local-link-rejected.json'), { shareId: offered.shareId, rejectedAt: new Date().toISOString() })
  }
}

async function exerciseKeyRotation({ mainWindow, label, sharedDir, step }) {
  if (label === 'A') {
    const proposal = await step('propose session key rotation', async () => await rendererCall(mainWindow, 'nativeProposeKeyRotation', { hours: 6 }), { optional: true })
    if (proposal?.proposalId) {
      await writeJsonAtomic(path.join(sharedDir, 'rotation-proposal.json'), { proposalId: proposal.proposalId })
      await waitForFile(path.join(sharedDir, 'rotation-vote.json'), 30_000)
    } else {
      await writeJsonAtomic(path.join(sharedDir, 'rotation-skip.json'), { reason: 'proposal unavailable' })
    }
  } else {
    const deadline = Date.now() + 30_000
    while (Date.now() < deadline && !fs.existsSync(path.join(sharedDir, 'rotation-proposal.json')) && !fs.existsSync(path.join(sharedDir, 'rotation-skip.json'))) await sleep(100)
    if (fs.existsSync(path.join(sharedDir, 'rotation-proposal.json'))) {
      const proposal = await waitForFile(path.join(sharedDir, 'rotation-proposal.json'), 1000)
      await step('receive session key-rotation proposal', async () => await waitRendererEvent(mainWindow, 'keyRotationProposal', { proposalId: proposal.proposalId }, 30_000), { optional: true })
      await step('vote for session key rotation', async () => await rendererCall(mainWindow, 'nativeVoteKeyRotation', { proposalId: proposal.proposalId, accept: true }), { optional: true })
      await writeJsonAtomic(path.join(sharedDir, 'rotation-vote.json'), { proposalId: proposal.proposalId, votedAt: new Date().toISOString() })
    }
  }
}

async function prepareExerciseFixtures({ label, testSandbox, step, report }) {
  await step('prepare transfer fixtures', async () => {
    await fs.promises.mkdir(testSandbox.downloads, { recursive: true })
    if (label === 'A') {
      const file = path.join(testSandbox.downloads, 'sandbox-A-message.txt')
      const body = `Ocra automated encrypted transfer fixture from Sandbox A.
${'crimson-transport-check-'.repeat(64)}
`
      await fs.promises.writeFile(file, body, { encoding: 'utf8', mode: 0o600 })
      report.observations.sourceFileA = file
      return { fileName: path.basename(file), bytes: Buffer.byteLength(body), sha256: await sha256File(file) }
    }
    const file = path.join(testSandbox.downloads, 'sandbox-B-8MiB.bin')
    const block = Buffer.alloc(1024 * 1024)
    const handle = await fs.promises.open(file, 'w', 0o600)
    try {
      for (let index = 0; index < 8; index += 1) {
        randomFillSync(block);
        await handle.write(block)
      }
    } finally {
      await handle.close()
    }
    report.observations.sourceFileB = file
    return { fileName: path.basename(file), bytes: 8 * 1024 * 1024, sha256: await sha256File(file) }
  }, { timeoutMs: 60_000 })
}

async function exerciseLocalClientFeatures({ mainWindow, label, peerLabel, step, report }) {
  await step('client diagnostics', async () => {
    const result = await rendererCall(mainWindow, 'nativeConnectionTest', {})
    if (!result?.diagnostics?.secure) throw new Error('Connection diagnostics did not report a secure session')
    report.observations.rttMs = result.diagnostics.rttMs
    return result
  })
  await step('acceleration information', async () => await rendererCall(mainWindow, 'getAccelerationInfo', undefined, false), { optional: true })
  await step('network privacy state', async () => await rendererCall(mainWindow, 'getNetworkPrivacyState', undefined, false), { optional: true })
  await step('diagnostics summary', async () => await rendererCall(mainWindow, 'diagnosticsSummary', undefined, false), { optional: true })
  await step('contacts and groups persistence', async () => await createLocalRecordExercise(mainWindow, label, peerLabel, report), { optional: true })
}

async function finishExercise({ mainWindow, label, sharedDir, step, report, scenario }) {
  await writeJsonAtomic(path.join(sharedDir, `pre-finish-${label}.json`), { at: new Date().toISOString(), scenario: scenario.id })
  await waitForFile(path.join(sharedDir, `pre-finish-${label === 'A' ? 'B' : 'A'}.json`), 45_000)
  if (scenario.transport !== 'paused') await step('disconnect secure peer session', async () => await rendererCall(mainWindow, 'nativeDisconnect', {}), { optional: true })
  await step('restore paused network mode', async () => {
    await rendererCall(mainWindow, 'setNetworkMode', 'paused')
    const mode = await rendererCall(mainWindow, 'getNetworkMode', undefined, false)
    const active = mode?.networkMode || mode?.mode || mode
    if (active !== 'paused') throw new Error(`Expected paused mode after exercise, received ${JSON.stringify(mode)}`)
    return { mode: active }
  })
  report.passed = !report.criticalFailure
  report.finishedAt = new Date().toISOString()
}

function syntheticMissingReport(label, reason) {
  return {
    version: EXERCISE_VERSION,
    label,
    startedAt: '',
    finishedAt: new Date().toISOString(),
    passed: false,
    criticalFailure: reason,
    currentStep: 'unavailable',
    steps: [{ name: 'exercise coordinator', optional: false, status: 'failed', error: { name: 'Error', message: reason, stack: '' } }],
    observations: {}
  }
}

async function readReportIfPresent(file) {
  try {
    if (!fs.existsSync(file)) return null
    return JSON.parse(await fs.promises.readFile(file, 'utf8'))
  } catch {
    return null
  }
}

async function aggregateSummary(sharedDir, ownReport, { waitForPeerMs = 90_000 } = {}) {
  const peerLabel = ownReport.label === 'A' ? 'B' : 'A'
  const peerReportFile = path.join(sharedDir, `report-${peerLabel}.json`)
  const peerDoneFile = path.join(sharedDir, `done-${peerLabel}.json`)
  const deadline = Date.now() + waitForPeerMs
  let peerReport = null
  while (Date.now() < deadline) {
    peerReport = await readReportIfPresent(peerReportFile)
    if (peerReport?.finishedAt || fs.existsSync(peerDoneFile)) break
    await sleep(200)
  }
  peerReport = peerReport || await readReportIfPresent(peerReportFile)
  if (!peerReport?.finishedAt) {
    const current = peerReport?.currentStep ? ` Last reported step: ${peerReport.currentStep}.` : ''
    throw new Error(`Client ${peerLabel} did not publish a terminal exercise report within ${Math.round(waitForPeerMs / 1000)} seconds.${current}`)
  }
  const reports = ownReport.label === 'A' ? { A: ownReport, B: peerReport } : { A: peerReport, B: ownReport }
  const steps = Object.values(reports).flatMap(report => (report.steps || []).map(step => ({ client: report.label, ...step })))
  const summary = {
    version: EXERCISE_VERSION,
    exercise: 'Ocra two-client full-client sandbox exercise',
    scenario: ownReport.scenario || reports.A.scenario || reports.B.scenario || null,
    generatedAt: new Date().toISOString(),
    publishedBy: ownReport.label,
    passed: Boolean(reports.A.passed && reports.B.passed),
    clients: {
      A: { passed: Boolean(reports.A.passed), criticalFailure: reports.A.criticalFailure || '', currentStep: reports.A.currentStep || '', observations: reports.A.observations || {} },
      B: { passed: Boolean(reports.B.passed), criticalFailure: reports.B.criticalFailure || '', currentStep: reports.B.currentStep || '', observations: reports.B.observations || {} }
    },
    totals: {
      passed: steps.filter(step => step.status === 'passed').length,
      optionalFailures: steps.filter(step => step.status === 'failed-optional').length,
      failures: steps.filter(step => step.status === 'failed').length,
      steps: steps.length
    },
    steps
  }
  await writeJsonAtomic(path.join(sharedDir, 'summary.json'), summary)
  const lines = [
    '# Ocra Two-Client Full-Client Exercise',
    '',
    `Result: **${summary.passed ? 'PASS' : 'FAIL'}**`,
    `Generated: ${summary.generatedAt}`,
    `Published by client: ${summary.publishedBy}`,
    `Scenario: ${summary.scenario?.id || 'unknown'} · transport=${summary.scenario?.transport || 'unknown'} · camouflage=${summary.scenario?.trafficCamouflage || 'unknown'}`,
    '',
    `Steps passed: ${summary.totals.passed}/${summary.totals.steps}`,
    `Optional failures: ${summary.totals.optionalFailures}`,
    `Critical failures: ${summary.totals.failures}`,
    '',
    `Client A: ${summary.clients.A.passed ? 'PASS' : 'FAIL'} — ${summary.clients.A.criticalFailure || summary.clients.A.currentStep || 'complete'}`,
    `Client B: ${summary.clients.B.passed ? 'PASS' : 'FAIL'} — ${summary.clients.B.criticalFailure || summary.clients.B.currentStep || 'complete'}`,
    '',
    '## Exercised paths',
    '',
    summary.scenario?.transport === 'direct' ? '- Real direct WebRTC offer / answer pairing through the packaged renderer preload API' : summary.scenario?.transport === 'tor' ? '- Real Tor v3 onion session hosting and joining through the packaged renderer preload API' : '- Paused-mode negative test requiring peer connection creation to be blocked',
    '- Hybrid secure-session establishment and safety verification',
    '- Peer trust and identity state',
    '- Bidirectional chat, typing, read receipts, replies, edits, reactions, expiring messages',
    '- Collaboration contact-card event',
    '- Accepted encrypted file transfer with SHA-256 verification',
    '- 8 MiB reverse file transfer with required pause/resume state verification, in-flight ACK-race coverage, and SHA-256 verification',
    '- Rejected file-transfer path',
    '- Voice-call signaling, call-active state, and complementary media-key derivation',
    '- Permission-scoped Local Link offer/reject',
    '- Key-rotation proposal/vote when available',
    '- Native connection diagnostics, acceleration/privacy diagnostics, contacts/groups persistence',
    '- Peer disconnect and paused/direct network-mode transition',
    '',
    'Destructive actions such as panic wipe, identity regeneration, bulk deletion, and recovery import are intentionally not automated because they would destroy the test state or require explicit user-presence confirmation.',
    ''
  ]
  await fs.promises.writeFile(path.join(sharedDir, 'SUMMARY.md'), `${lines.join('\n')}\n`, 'utf8')
  return summary
}

export async function runTestSandboxClientExercise({ testSandbox, mainWindow, fileCapabilities, argv = process.argv, onDiagnostic = null }) {
  if (!testSandboxExerciseEnabled(testSandbox, argv)) return null
  if (!mainWindow || mainWindow.isDestroyed()) throw new Error('The sandbox window is unavailable')
  const label = String(testSandbox.label || '').toUpperCase()
  if (!['A', 'B'].includes(label)) return null
  const peerLabel = label === 'A' ? 'B' : 'A'
  const sharedDir = path.join(path.dirname(testSandbox.root), 'automated-client-exercise')
  await fs.promises.mkdir(sharedDir, { recursive: true })
  const statusFile = path.join(sharedDir, `report-${label}.json`)
  const heartbeatFile = path.join(sharedDir, `heartbeat-${label}.json`)
  const doneFile = path.join(sharedDir, `done-${label}.json`)
  const { report, persist, step, phase } = createRecorder(label, statusFile, heartbeatFile)
  const scenario = exerciseScenario(argv)
  exerciseTransport = scenario.transport
  report.scenario = { ...scenario }
  const diagnostic = (kind, details = {}) => {
    if (typeof onDiagnostic === 'function') void Promise.resolve(onDiagnostic(kind, { label, ...details })).catch(() => {})
  }
  await writeJsonAtomic(path.join(sharedDir, `started-${label}.json`), { version: EXERCISE_VERSION, label, pid: process.pid, startedAt: report.startedAt, root: testSandbox.root })
  await persist()
  try {
    diagnostic('sandbox_exercise_started', { scenario: scenario.id })
    await phase('deterministic test fixtures')
    await prepareExerciseFixtures({ label, testSandbox, step, report })
    await phase(`pairing and trust · ${scenario.id}`)
    const pairing = await pairClients({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report, scenario })
    if (!pairing?.expectedBlock) {
      await phase('bidirectional chat')
      await exerciseChat({ mainWindow, label, sharedDir, step, report, scenario })
      await phase('accepted A to B transfer')
      await exerciseAcceptedTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report })
      await phase('reverse transfer pause/resume')
      await exercisePauseResumeTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step, report })
      await phase('rejected transfer')
      await exerciseRejectedTransfer({ mainWindow, label, sharedDir, testSandbox, fileCapabilities, step })
      await phase('call signaling and media keys')
      await exerciseCallSignaling({ mainWindow, label, sharedDir, step, report, scenario })
      if (scenario.transport === 'direct') {
        await phase('permission-scoped Local Link')
        await exerciseLocalLink({ mainWindow, label, sharedDir, step, report })
      }
      await phase('key rotation')
      await exerciseKeyRotation({ mainWindow, label, sharedDir, step })
      await phase('local client features')
      await exerciseLocalClientFeatures({ mainWindow, label, peerLabel, step, report })
    }
    await phase('disconnect and network-mode restore')
    await finishExercise({ mainWindow, label, sharedDir, step, report, scenario })
  } catch (error) {
    report.passed = false
    report.finishedAt = new Date().toISOString()
    report.currentStep = `failed: ${report.currentStep}`
    if (!report.criticalFailure) report.criticalFailure = String(error?.message || error)
    try {
      const events = await rendererEvents(mainWindow)
      report.observations.lastRendererEvents = events.slice(-20).map(item => ({ event: item?.event || '', at: item?.at || 0 }))
      report.observations.lastNativeStatus = events.filter(item => String(item?.payload?.nativeSessionId || '') === exerciseNativeSessionId && ['log', 'status', 'protocolError', 'secureVaultUnavailable'].includes(item.event)).slice(-16).map(item => ({ event: item.event, detail: String(item.payload?.message || item.payload?.status || '').slice(0, 1500) }))
    } catch {}
    diagnostic('sandbox_exercise_failed', { message: report.criticalFailure, currentStep: report.currentStep })
  } finally {
    if (!report.finishedAt) report.finishedAt = new Date().toISOString()
    if (!report.criticalFailure) report.passed = true
    report.currentStep = report.passed ? 'finished' : report.currentStep
    await persist()
    await writeJsonAtomic(doneFile, { version: EXERCISE_VERSION, label, pid: process.pid, finishedAt: report.finishedAt, passed: report.passed, criticalFailure: report.criticalFailure, currentStep: report.currentStep })
  }
  try {
    const summary = await aggregateSummary(sharedDir, report)
    diagnostic('sandbox_exercise_finished', { passed: summary.passed, totals: summary.totals, publishedBy: label })
  } catch (error) {
    diagnostic('sandbox_exercise_summary_failed', { message: String(error?.message || error), publishedBy: label })
  }
  return report
}

