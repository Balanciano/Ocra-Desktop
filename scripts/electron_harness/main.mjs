import { app, BrowserWindow, ipcMain } from 'electron'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'
import { ipcEndpointByChannel, ipcEventByChannel } from '../../electron/ipc/registry.mjs'
import { validateSchema } from '../../electron/ipc/schemas.mjs'
import { valueForSchema } from '../adversarial/schemaGenerator.mjs'
import { DeterministicRandom } from '../adversarial/prng.mjs'

const require = createRequire(import.meta.url)
const codec = require('../../electron/ipc/codec.cjs')
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
const random = new DeterministicRandom(0x71e13)

app.commandLine.appendSwitch('disable-gpu')
if (process.platform === 'linux' && process.getuid?.() === 0) app.commandLine.appendSwitch('no-sandbox')
app.commandLine.appendSwitch('headless')

function validResponse(channel) {
  const definition = ipcEndpointByChannel.get(channel)
  if (!definition) throw new Error(`Unknown IPC channel ${channel}`)
  return valueForSchema(definition.response, random)
}

ipcMain.handle('gpq:invoke:v1', async (event, channel, serializedRequest) => {
  const definition = ipcEndpointByChannel.get(channel)
  if (!definition) throw new Error('Unknown IPC channel')
  const request = codec.decodePayload(serializedRequest)
  const validatedRequest = validateSchema(request, definition.request, `${channel}.request`)
  if (channel === 'system:rendererReady') {
    const eventDefinition = ipcEventByChannel.get('event:status')
    const payload = valueForSchema(eventDefinition.payload, random)
    setTimeout(() => event.sender.send('gpq:event:v1', codec.encodePayload({ channel: eventDefinition.channel, payload })), 10)
  }
  const response = validResponse(channel)
  validateSchema(response, definition.response, `${channel}.response`)
  if (!validatedRequest || typeof validatedRequest !== 'object') throw new Error('Renderer request did not cross the typed IPC boundary')
  return codec.encodePayload(response)
})

app.whenReady().then(async () => {
  const preloadFailures = []
  const loadFailures = []
  const window = new BrowserWindow({
    show: false,
    webPreferences: {
      preload: path.join(root, 'electron', 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  })
  window.webContents.on('preload-error', (_event, preloadPath, error) => {
    preloadFailures.push({ preloadPath: String(preloadPath || ''), message: String(error?.stack || error || 'Unknown preload error') })
  })
  window.webContents.on('did-fail-load', (_event, code, description, url, isMainFrame) => {
    if (isMainFrame) loadFailures.push({ code, description, url })
  })
  await window.loadFile(path.join(root, 'scripts', 'electron_harness', 'renderer.html'))
  if (preloadFailures.length) throw new Error(`Preload failed: ${JSON.stringify(preloadFailures)}`)
  if (loadFailures.length) throw new Error(`Renderer load failed: ${JSON.stringify(loadFailures)}`)
  const report = await window.webContents.executeJavaScript(`(async () => {
    const messages = []
    const unsubscribe = window.gpq.onEvent(message => messages.push(message))
    const contacts = await window.gpq.loadContacts()
    const networkMode = await window.gpq.getNetworkMode()
    await window.gpq.ready()
    await new Promise(resolve => setTimeout(resolve, 100))
    unsubscribe()
    return {
      frozen: Object.isFrozen(window.gpq),
      hasRequire: typeof window.require !== 'undefined',
      hasProcess: typeof window.process !== 'undefined',
      hasIpcRenderer: typeof window.ipcRenderer !== 'undefined',
      contactResponseType: Array.isArray(contacts) ? 'array' : typeof contacts,
      networkModeType: typeof networkMode,
      statusEvents: messages.filter(message => message && message.event === 'status').length
    }
  })()`)
  if (!report.frozen || report.hasRequire || report.hasProcess || report.hasIpcRenderer || report.statusEvents !== 1) throw new Error(`Renderer/preload isolation failed: ${JSON.stringify(report)}`)
  process.stdout.write(`${JSON.stringify(report)}\n`)
  window.destroy()
  app.quit()
}).catch(error => {
  process.stderr.write(`${error?.stack || error}\n`)
  app.exit(1)
})
