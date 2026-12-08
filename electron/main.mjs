import { app, BrowserWindow, dialog } from 'electron'
import path from 'node:path'
import fs from 'node:fs'
import { startupReporter } from './startupDiagnostics.mjs'
import { configureTestSandbox } from './testSandbox.mjs'

startupReporter.mark('entry')
try {
  app.setName('Ocra')
  const earlyTestSandbox = configureTestSandbox({ app, fs, path })
  if (!earlyTestSandbox) app.setPath('userData', path.join(app.getPath('appData'), 'Ocra'))
  const isolated = Boolean(earlyTestSandbox)
  if (!isolated && !app.requestSingleInstanceLock()) {
    app.quit()
  } else {
    app.on('second-instance', () => {
      const window = BrowserWindow.getAllWindows().find(value => !value.isDestroyed())
      if (window) {
        if (window.isMinimized()) window.restore()
        window.show()
        window.focus()
      }
    })
    startupReporter.mark('loading-main-runtime')
    await import('./MainProcessRuntime.mjs')
  }
} catch (error) {
  startupReporter.fail(error)
  if (startupReporter.enabled) {
    app.exit(1)
  } else {
    await app.whenReady()
    dialog.showErrorBox('Ocra could not start', `${error.message}\n\nExtract the entire ZIP. If this is the source package, run BUILD_AND_RUN.bat.`)
    app.exit(1)
  }
}
