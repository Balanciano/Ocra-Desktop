import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import vm from 'node:vm'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createStartupReporter } from '../electron/startupDiagnostics.mjs'

const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ocra-startup-tests-'))
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
try {
  const disabled = createStartupReporter({ argv: [], environment: {}, output() { throw new Error('Disabled reporter wrote output') } })
  disabled.mark('normal-launch')
  disabled.fail(new Error('ordinary-error'))
  assert.equal(disabled.enabled, false)
  const output = []
  const profile = path.join(directory, 'unit')
  const reporter = createStartupReporter({ argv: ['--ocra-smoke-test', `--gpq-test-root=${profile}`], environment: {}, output: value => output.push(value) })
  reporter.mark('opening-encrypted-state')
  reporter.fail(new Error('Vault initialization failed'))
  reporter.fail(new Error('Later failure'))
  const failure = JSON.parse(fs.readFileSync(path.join(profile, 'ocra-startup-failure.json'), 'utf8'))
  assert.equal(failure.stage, 'opening-encrypted-state')
  assert.equal(failure.message, 'Vault initialization failed')
  assert.ok(output.some(value => value.includes('Vault initialization failed')))
  assert.throws(() => reporter.complete({}), /failed startup/)
  const success = createStartupReporter({ argv: ['--ocra-smoke-test', `--gpq-test-root=${path.join(directory, 'success')}`], environment: {}, output() {} })
  success.complete({ bridge: true })
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(success.root, 'ocra-smoke-result.json'), 'utf8')), { bridge: true })
  const loader = pathToFileURL(path.join(root, 'scripts/fixtures/electron_startup_failure_loader.mjs')).href
  for (const [scenario, startupFlag] of [['import', '--ocra-smoke-test'], ['window', '--ocra-smoke-test'], ['import', '--gpq-test-exercise']]) {
    const target = path.join(directory, `${scenario}-${startupFlag}`)
    const env = { ...process.env, OCRA_TEST_FAILURE: scenario }
    for (const key of Object.keys(env)) if (key.startsWith('GPQ_')) delete env[key]
    const result = spawnSync(process.execPath, ['--no-warnings', '--experimental-loader', loader, path.join(root, 'electron/main.mjs'), `--gpq-test-root=${target}`, startupFlag], { cwd: root, env, encoding: 'utf8', timeout: 12000 })
    assert.equal(result.error, undefined, result.error?.message)
    assert.equal(result.status, 1, result.stderr)
    const report = JSON.parse(fs.readFileSync(path.join(target, 'ocra-startup-failure.json'), 'utf8'))
    assert.match(report.message, scenario === 'import' ? /Injected main runtime import failure/ : /Injected startup window failure/)
    assert.doesNotMatch(result.stderr, /A modal dialog blocked/)
    assert.equal(fs.existsSync(path.join(target, 'ocra-smoke-result.json')), false)
  }
  const runtime = fs.readFileSync(path.join(root, 'electron/MainProcessRuntime.mjs'), 'utf8')
  const handler = runtime.slice(runtime.indexOf('function failApplicationStartup(error) {'), runtime.indexOf("process.on('uncaughtException'"))
  let exits = 0
  let reported = 0
  const invokeFailure = vm.runInNewContext(`let startupFailureHandled=false, fatalExitCode=0; ${handler}; failApplicationStartup`, {
    startupWatchdog: null, startupSmokeActive: false, clearTimeout,
    startupReporter: { enabled: true, fail() { reported++ } },
    sanitizeDiagnosticText: value => String(value), appendDiagnostic: async () => {},
    app: { quit() { exits++ } }, dialog: { showErrorBox() { throw new Error('Exercise startup opened a modal') } }
  })
  invokeFailure(new Error('Injected exercise vault failure'))
  invokeFailure(new Error('Duplicate failure'))
  assert.equal(reported, 1)
  assert.equal(exits, 1)
  const normalProfile = path.join(directory, 'normal-sandbox')
  fs.mkdirSync(normalProfile, { recursive: true })
  fs.writeFileSync(path.join(normalProfile, 'ocra-startup-ready.json'), '{}')
  fs.writeFileSync(path.join(normalProfile, 'ocra-startup-failure.json'), '{}')
  const ordinary = createStartupReporter({ argv: [`--gpq-test-root=${normalProfile}`, '--gpq-startup-report'], environment: {}, output() {} })
  assert.equal(ordinary.enabled, true)
  assert.equal(fs.existsSync(path.join(normalProfile, 'ocra-startup-ready.json')), false)
  assert.equal(fs.existsSync(path.join(normalProfile, 'ocra-startup-failure.json')), false)
  ordinary.mark('opening-encrypted-state')
  ordinary.ready({ backendReady: true })
  assert.equal(JSON.parse(fs.readFileSync(path.join(normalProfile, 'ocra-startup-ready.json'), 'utf8')).status, 'ready')
  const failedProfile = path.join(directory, 'failed-sandbox')
  const failed = createStartupReporter({ argv: [`--gpq-test-root=${failedProfile}`, '--gpq-startup-report'], environment: {}, output() {} })
  failed.mark('opening-encrypted-state')
  failed.fail(new Error('Native vault returned invalid plaintext'))
  assert.equal(fs.existsSync(path.join(failedProfile, 'ocra-startup-ready.json')), false)
  assert.equal(JSON.parse(fs.readFileSync(path.join(failedProfile, 'ocra-startup-failure.json'), 'utf8')).stage, 'opening-encrypted-state')
  assert.throws(() => failed.ready(), /failed startup/)
  const launcher = fs.readFileSync(path.join(root, 'scripts/run_two_clients_windows.ps1'), 'utf8')
  assert.match(launcher, /Wait-ForClientReady \$ProcessA \$A 'A'/)
  assert.match(launcher, /Wait-ForClientReady \$ProcessB \$B 'B'/)
  assert.match(launcher, /--gpq-startup-report/)
  console.log('Startup diagnostics passed: first error retained, failed startup rejected, and both import/window failures exit without a modal dialog.')
} finally {
  fs.rmSync(directory, { recursive: true, force: true })
}
