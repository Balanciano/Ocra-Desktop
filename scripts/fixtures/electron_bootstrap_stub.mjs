const never = () => new Promise(() => {})

export const app = Object.freeze({
  commandLine: Object.freeze({ appendSwitch() {} }),
  setName() {},
  whenReady: never,
  on() {},
  isPackaged: true,
})

export class BrowserWindow {}
export const clipboard = Object.freeze({})
export const desktopCapturer = Object.freeze({})
export const dialog = Object.freeze({})
export const ipcMain = Object.freeze({ handle() {}, on() {} })
export const nativeImage = Object.freeze({})
export const safeStorage = Object.freeze({})
export const screen = Object.freeze({})
export const session = Object.freeze({})
export const shell = Object.freeze({})
