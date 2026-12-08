import fs from 'node:fs'
import path from 'node:path'

const configIndex = process.argv.indexOf('-f')
const torrc = configIndex >= 0 ? process.argv[configIndex + 1] : ''
const text = fs.readFileSync(torrc, 'utf8')
const cookieMatch = text.match(/^CookieAuthFile\s+"([^"]+)"/m)
const pidMatch = text.match(/^PidFile\s+"([^"]+)"/m)
if (!cookieMatch) process.exit(2)
fs.mkdirSync(path.dirname(cookieMatch[1]), { recursive: true })
fs.writeFileSync(cookieMatch[1], Buffer.alloc(32, 0x5a), { mode: 0o600 })
if (pidMatch) fs.writeFileSync(pidMatch[1], String(process.pid), { mode: 0o600 })
process.stdout.write('Bootstrapped 100% (done): Done\n')
setInterval(() => {}, 1000)
process.on('SIGTERM', () => process.exit(0))
