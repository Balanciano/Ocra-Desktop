import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createTransferEventObserver, safeTransferError, summarizeTransferTrace } from '../electron/transferDiagnostics.mjs'

const id = '11111111-2222-4333-8444-555555555555'
const entries = []
let now = 100000
const observer = createTransferEventObserver((kind, details) => entries.push({ timestamp: new Date(now).toISOString(), kind, details }), { clock: () => now, records: new Map() })
assert.equal(observer.mark('command_started', { transferId: id, sending: true, transport: 'tor-onion-tcp', stage: 'sendFile' }), true)
assert.equal(observer.mark('command_started', { transferId: 'not-an-id', sending: true }), false)
assert.equal(observer.observe('incomingFile', { transferId: id, size: 8000 }), true)
assert.equal(observer.observe('transferState', { transferId: id, sending: true, detail: 'Peer accepted; seeding compressed pieces' }), true)
assert.equal(observer.observe('transferProgress', { transferId: id, sending: true, completed: '5', total: '8000', wireBytes: '15' }), true)
for (let i = 0; i < 40; i++) observer.observe('transferProgress', { transferId: id, sending: true, completed: '5', total: '8000', wireBytes: '15' })
assert.equal(entries.filter(event => event.kind === 'file_transfer_progress').length, 1)
now += 11000
observer.observe('transferProgress', { transferId: id, sending: true, completed: '6', total: '8000' })
assert.equal(entries.filter(event => event.kind === 'file_transfer_progress').length, 2)
observer.observe('transferFinished', { transferId: id, sending: true, verified: true, detail: 'SHA-256 matched' })
assert.equal(summarizeTransferTrace(entries, now)[0].status, 'Verified')
assert.equal(summarizeTransferTrace(entries, now)[0].stalled, false)
assert.equal(safeTransferError('Failed reading C:\\Users\\person\\Documents\\private.txt via abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd.onion'), 'Failed reading [path] via [onion-address]')
const broken = []
const blocked = createTransferEventObserver((kind, details) => broken.push({ timestamp: new Date(200000).toISOString(), kind, details }), { clock: () => 200000, records: new Map() })
blocked.mark('command_started', { transferId: id, sending: true, transport: 'tor-onion-tcp' })
const report = summarizeTransferTrace(broken, 235000)
assert.equal(report.length, 1)
assert.equal(report[0].stalled, true)
assert.match(report[0].diagnosis, /no acceptance/)
const main = readFileSync(new URL('../electron/MainProcessRuntime.mjs', import.meta.url), 'utf8')
const files = readFileSync(new URL('../ui/src/features/app/views/FilesView.jsx', import.meta.url), 'utf8')
const panel = readFileSync(new URL('../ui/src/features/app/views/FileTransferDebugging.jsx', import.meta.url), 'utf8')
const backend = readFileSync(new URL('../electron/ipc/controllers/backendController.mjs', import.meta.url), 'utf8')
assert.match(main, /transferObserver\.observe\(name, payload\)/)
assert.match(main, /transferTraces: summarizeTransferTrace\(transferDiagnosticBuffer\)/)
assert.match(backend, /trace\('command_started'/)
assert.match(backend, /trace\('command_failed'/)
assert.match(files, /FileTransferDebugging items=\{visibleTransfers\}/)
assert.match(panel, /Export diagnostic report/)
assert.match(panel, /diagnosticsSummary\(\)/)
assert.match(panel, /setInterval\(\(\) => void refresh\(\), 3000\)/)
console.log('Transfer diagnostics: native command stages, peer events, throttled progress, failure diagnosis, path redaction, export and UI contract passed')
