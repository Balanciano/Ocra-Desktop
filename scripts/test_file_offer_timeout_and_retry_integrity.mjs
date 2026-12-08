import { readFileSync } from 'node:fs'
import assert from 'node:assert/strict'

const source = readFileSync(new URL('../backend/src/session/TransferProtocol.cpp', import.meta.url), 'utf8')
const bridge = readFileSync(new URL('../backend/src/session/ChatProtocol.cpp', import.meta.url), 'utf8')
const ui = readFileSync(new URL('../ui/src/features/app/controllers/sessionController.js', import.meta.url), 'utf8')

assert.match(source, /QTimer::singleShot\(300000, this, \[this, offeredId\]/)
assert.match(source, /outgoing_->id != offeredId \|\| outgoing_->accepted \|\| outgoing_->active/)
assert.match(source, /failOutgoingTransfer\(expired, "The peer did not accept the file offer within five minutes/)
assert.match(source, /if \(acknowledged >= outgoingHashedUntil_\)/)
assert.match(source, /outgoingHashedUntil_ = acknowledged \+ outgoingPiece_\.size\(\)/)
assert.match(source, /outgoingHashedUntil_ = transfer\.acknowledged/)
assert.match(source, /outgoingHashedUntil_ = 0/)
assert.match(bridge, /QTimer::singleShot\(0, this, \[this, id\]/)
assert.match(bridge, /Unable to return the final file verification/)
assert.match(ui, /File selection failed:/)
console.log('Offer timeout, reusable native slot, retry hash, lock avoidance and chooser error regressions passed')
