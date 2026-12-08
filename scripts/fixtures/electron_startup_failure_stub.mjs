import { EventEmitter } from 'node:events'
import os from 'node:os'

const events = new EventEmitter()
const paths = new Map()
export const app = {
  commandLine: { appendSwitch() {} },
  setName() {},
  getPath(name) { return paths.get(name) || os.tmpdir() },
  setPath(name, value) { paths.set(name, value) },
  setAppLogsPath() {},
  getAppPath() { return process.cwd() },
  whenReady: () => Promise.resolve(),
  on: (...args) => events.on(...args),
  quit() {
    let prevented = false
    events.emit('before-quit', { preventDefault() { prevented = true } })
    if (!prevented) process.exit(0)
  },
  exit(code) { process.exit(code) },
  isPackaged: true
}
export class BrowserWindow {
  constructor() { throw new Error('Injected startup window failure') }
  static getAllWindows() { return [] }
}
export const dialog = { showErrorBox() { throw new Error('A modal dialog blocked the automated test') } }
export const clipboard = {}
export const desktopCapturer = {}
export const ipcMain = { handle() {}, on() {} }
export const nativeImage = {}
export const safeStorage = {}
export const screen = {}
export const session = {}
export const shell = {}
