import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const loader = pathToFileURL(path.join(root, 'scripts', 'fixtures', 'electron_bootstrap_loader.mjs')).href
const runtime = path.join(root, 'electron', 'MainProcessRuntime.mjs')
const result = spawnSync(process.execPath, ['--no-warnings', '--experimental-loader', loader, runtime], {
  cwd: root,
  encoding: 'utf8',
  env: { ...process.env },
  shell: false,
  timeout: 30000,
})

if (result.error) throw result.error
if (result.status !== 0) {
  process.stderr.write(result.stdout || '')
  process.stderr.write(result.stderr || '')
  throw new Error(`MainProcessRuntime module bootstrap failed with exit code ${result.status}`)
}
const output = `${result.stdout || ''}\n${result.stderr || ''}`
if (/before initialization|ReferenceError|Temporal Dead Zone/i.test(output)) throw new Error(`MainProcessRuntime bootstrap exposed a lexical initialization failure:\n${output}`)
process.stdout.write('Main-process module bootstrap passed without temporal-dead-zone failures\n')
