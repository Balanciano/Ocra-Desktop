function commandLineOption(argv, name) {
  const prefix = `--${name}=`
  const argument = argv.find(value => String(value).startsWith(prefix))
  return argument ? String(argument).slice(prefix.length) : ''
}

export function configureTestSandbox({ app, fs, path, argv = process.argv }) {
  const rootValue = (commandLineOption(argv, 'gpq-test-root') || String(process.env.GPQ_TEST_SANDBOX_ROOT || '')).trim()
  if (!rootValue) return null
  const labelValue = (commandLineOption(argv, 'gpq-test-label') || String(process.env.GPQ_TEST_CLIENT_LABEL || '')).trim().toUpperCase()
  const label = /^[A-Z0-9_-]{1,16}$/.test(labelValue) ? labelValue : 'TEST'
  const basePortValue = Number(commandLineOption(argv, 'gpq-test-base-port') || process.env.GPQ_TEST_BASE_PORT)
  const basePort = Number.isSafeInteger(basePortValue) && basePortValue >= 10000 && basePortValue <= 64000 ? basePortValue : 19050
  const root = path.resolve(rootValue)
  const directories = {
    root,
    userData: path.join(root, 'electron-user-data'),
    sessionData: path.join(root, 'session-data'),
    temp: path.join(root, 'temp'),
    downloads: path.join(root, 'downloads'),
    receiveDirectory: path.join(root, 'downloads', 'Ocra'),
    documents: path.join(root, 'documents'),
    crashDumps: path.join(root, 'crash-dumps'),
    logs: path.join(root, 'logs')
  }
  for (const directory of Object.values(directories)) fs.mkdirSync(directory, { recursive: true })
  process.env.GPQ_TEST_SANDBOX_ROOT = root
  process.env.GPQ_TEST_CLIENT_LABEL = label
  process.env.GPQ_TEST_BASE_PORT = String(basePort)
  app.setPath('userData', directories.userData)
  app.setPath('sessionData', directories.sessionData)
  app.setPath('temp', directories.temp)
  app.setPath('downloads', directories.downloads)
  app.setPath('documents', directories.documents)
  app.setPath('crashDumps', directories.crashDumps)
  app.setAppLogsPath(directories.logs)
  return { label, basePort, username: `Sandbox${label}`, displayName: `Sandbox ${label}`, ...directories }
}

export function testSandboxWindowBounds(testSandbox, screen) {
  if (!testSandbox) return { width: 1380, height: 900, minWidth: 1050, minHeight: 700 }
  const displayArea = screen.getPrimaryDisplay().workArea
  const width = Math.max(640, Math.floor(displayArea.width / 2))
  const height = Math.max(700, displayArea.height)
  return {
    width,
    height,
    minWidth: 640,
    minHeight: 620,
    x: displayArea.x + (testSandbox.label === 'B' ? Math.max(0, displayArea.width - width) : 0),
    y: displayArea.y
  }
}

export async function initializeTestSandboxProfile(testSandbox, services) {
  if (!testSandbox) return
  const marker = services.userDataFile('test-sandbox-profile.v2.json')
  const current = await services.loadUiPreferences()
  const selectedMode = ['tor', 'paused', 'direct'].includes(current.networkMode) ? current.networkMode : 'paused'
  const preferences = await services.saveUiPreferences({
    ...current,
    onboardingComplete: Boolean(current.onboardingComplete),
    username: String(current.username || ''),
    networkMode: selectedMode,
    torOnly: selectedMode === 'tor',
    directNetworkConsent: selectedMode === 'direct',
    screenCaptureProtection: false,
    torSocksHost: '127.0.0.1',
    torSocksPort: testSandbox.basePort,
    torControlHost: '127.0.0.1',
    torControlPort: testSandbox.basePort + 1,
    onionVirtualPort: 443,
    onionLocalPort: testSandbox.basePort + 4,
    onionAutoStart: false,
    networkPrivacyContinuousTest: false,
    defenderMode: 'ask'
  })
  const profile = { version: 2, label: testSandbox.label, username: testSandbox.username || `Sandbox${testSandbox.label}`, displayName: testSandbox.displayName || `Sandbox ${testSandbox.label}`, receiveDirectory: testSandbox.receiveDirectory, basePort: testSandbox.basePort, updatedAt: new Date().toISOString(), preferences: { onboardingComplete: preferences.onboardingComplete, username: preferences.username, networkMode: preferences.networkMode, torSocksPort: preferences.torSocksPort, torControlPort: preferences.torControlPort, onionLocalPort: preferences.onionLocalPort } }
  await services.fs.promises.writeFile(marker, `${JSON.stringify(profile, null, 2)}\n`, { mode: 0o600 })
}
