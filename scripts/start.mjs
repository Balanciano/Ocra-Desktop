import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'
import { spawn } from 'node:child_process'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const suffix = process.platform === 'win32' ? '.exe' : ''
for (const file of ['dist-ui/index.html', `backend-runtime/OcraBackend${suffix}`, `backend-runtime/OcraVault${suffix}`]) {
  if (!fs.existsSync(path.join(root, file))) {
    console.error(`Missing ${file}. Run BUILD_AND_RUN.bat on Windows or scripts/build_linux.sh on Linux.`)
    process.exit(1)
  }
}
const require = createRequire(import.meta.url)
const env = { ...process.env }
delete env.ELECTRON_RUN_AS_NODE
delete env.OCRA_DEV_URL
delete env.GPQ_DEV_URL
const child = spawn(require('electron'), ['.'], { cwd: root, stdio: 'inherit', env })
child.on('error', error => { console.error(error.message); process.exitCode = 1 })
child.on('exit', code => { process.exitCode = code ?? 1 })
