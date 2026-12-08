import fs from 'node:fs'
import path from 'node:path'

export function createStartupReporter({ argv = process.argv, environment = process.env, output = text => process.stderr.write(text) } = {}) {
  const argument = argv.find(value => String(value).startsWith('--gpq-test-root='))
  const rootValue = argument ? argument.slice('--gpq-test-root='.length) : environment.GPQ_TEST_SANDBOX_ROOT
  const enabled = Boolean(rootValue && (argv.includes('--ocra-smoke-test') || argv.includes('--gpq-startup-report') || argv.includes('--gpq-test-exercise')))
  const root = enabled ? path.resolve(rootValue) : ''
  let stage = 'entry'
  let failed = false
  let ready = false
  if (enabled) {
    try { fs.rmSync(path.join(root, 'ocra-startup-ready.json'), { force: true }); fs.rmSync(path.join(root, 'ocra-startup-failure.json'), { force: true }) } catch {}
  }
  const clean = value => String(value ?? '').replace(/[A-Za-z0-9+/_=-]{80,}/g, '[large-token]').slice(0, 2000)
  const write = (name, data) => {
    if (!enabled) return
    fs.mkdirSync(root, { recursive: true })
    const target = path.join(root, name)
    fs.writeFileSync(target, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
  }
  const mark = (name, details = {}) => {
    stage = String(name).slice(0, 80)
    if (!enabled) return
    const record = { time: new Date().toISOString(), stage, details: Object.fromEntries(Object.entries(details).map(([key, value]) => [key, clean(value)])) }
    try {
      fs.mkdirSync(root, { recursive: true })
      fs.appendFileSync(path.join(root, 'ocra-startup-events.jsonl'), JSON.stringify(record) + '\n', { mode: 0o600 })
    } catch {}
    try { output(`[Ocra startup] ${stage}\n`) } catch {}
  }
  return {
    enabled,
    root,
    get stage() { return stage },
    mark,
    ready(details = {}) {
      if (failed) throw new Error('A failed startup cannot be marked ready.')
      if (ready) return
      ready = true
      mark('main-window-ready', details)
      write('ocra-startup-ready.json', { status: 'ready', time: new Date().toISOString(), stage, pid: process.pid })
    },
    fail(error) {
      if (failed) return
      failed = true
      try { if (enabled) fs.rmSync(path.join(root, 'ocra-startup-ready.json'), { force: true }) } catch {}
      const failure = { status: 'failed', stage, message: clean(error?.message || error), stack: clean(error?.stack || ''), time: new Date().toISOString() }
      try { write('ocra-startup-failure.json', failure) } catch {}
      try { if (enabled) output(`[Ocra startup failed] ${failure.stage}: ${failure.message}\n`) } catch {}
    },
    complete(report) {
      if (failed) throw new Error('A failed startup cannot be marked successful.')
      write('ocra-smoke-result.json', report)
      mark('startup-test-passed')
    }
  }
}

export const startupReporter = createStartupReporter()
