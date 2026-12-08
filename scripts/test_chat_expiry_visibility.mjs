import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { isMessageExpiredAt, isMessageVisibleAt, isNonExpiringMessage } from '../ui/src/messageExpiry.js'

const now = 1_800_000_000_000
for (const value of [undefined, null, '', 0, '0']) {
  assert.equal(isNonExpiringMessage(value), true, `expected ${String(value)} to be non-expiring`)
  assert.equal(isMessageVisibleAt(value, now), true, `expected ${String(value)} to remain visible`)
  assert.equal(isMessageExpiredAt(value, now), false, `expected ${String(value)} not to expire`)
}

for (const value of [now + 1, String(now + 1)]) {
  assert.equal(isMessageVisibleAt(value, now), true)
  assert.equal(isMessageExpiredAt(value, now), false)
}
for (const value of [now, now - 1, String(now), String(now - 1), 'not-a-timestamp']) {
  assert.equal(isMessageVisibleAt(value, now), false)
  assert.equal(isMessageExpiredAt(value, now), true)
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const controller = fs.readFileSync(path.join(root, 'ui/src/features/app/controllers/contactController.jsx'), 'utf8')
assert.match(controller, /isMessageVisibleAt\(item\.expiresAt\)/)
assert.doesNotMatch(controller, /!item\.expiresAt\s*\|\|\s*Number\(item\.expiresAt\)\s*>\s*Date\.now\(\)/)

const support = fs.readFileSync(path.join(root, 'ui/src/features/app/appSupport.jsx'), 'utf8')
assert.match(support, /isMessageVisibleAt\(item\.expiresAt\)/)
assert.match(support, /isMessageExpiredAt\(item\.expiresAt, now\)/)

const chatProtocol = fs.readFileSync(path.join(root, 'backend/src/session/ChatProtocol.cpp'), 'utf8')
assert.match(chatProtocol, /if \(expiresAt > 0\) \{\s*object\.insert\("expiresAt", QString::number\(expiresAt\)\);/)
assert.match(chatProtocol, /if \(boundedExpiresAt > 0\)[\s\S]*object\.remove\("expiresAt"\);/)

const backendBridge = fs.readFileSync(path.join(root, 'backend/src/BackendBridge.cpp'), 'utf8')
assert.match(backendBridge, /if \(expiresAt > 0\) event\.insert\("expiresAt", QString::number\(expiresAt\)\);/)
assert.doesNotMatch(backendBridge, /\{"expiresAt", QString::number\(expiresAt\)\}/)

const sessionController = fs.readFileSync(path.join(root, 'ui/src/features/app/controllers/sessionController.js'), 'utf8')
assert.match(sessionController, /const sent = await request\('sendChat'/)
assert.match(sessionController, /previous\.filter\(\(item\) => item\.id !== sent\.id\)/)

console.log('Chat non-expiring message visibility regression passed')
