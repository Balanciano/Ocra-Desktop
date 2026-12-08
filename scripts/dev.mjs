import { createServer } from 'vite'
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const require = createRequire(import.meta.url)
const server = await createServer({ configFile: path.join(root, 'vite.config.mjs') })
await server.listen()
const env = { ...process.env, OCRA_DEV_URL: 'http://127.1.0.1:5173' }
delete env.ELECTRON_RUN_AS_NODE
const child = spawn(require('electron'), ['.'], { cwd: root, stdio: 'inherit', env })
child.on('error', async error => { console.error(error.message); await server.close(); process.exitCode = 1 })
child.on('exit', async code => { await server.close(); process.exitCode = code ?? 1 })
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal))
