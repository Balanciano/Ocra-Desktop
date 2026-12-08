import { readFileSync } from 'node:fs'
import { createNativeProcessOperations } from '../electron/app/services/NativeProcessService.mjs'

const pending = new Map()
let written = ''
const context = {
  backend: { killed: false, stdin: { writable: true, write(value, callback) { written = value; callback?.(null) } } },
  pending,
  randomUUID: () => '11111111-1111-1111-1111-111111111111',
}
const operations = createNativeProcessOperations(context)
const promise = operations.backendRequest('sendFile', { path: 'opaque' })
const request = pending.get('11111111-1111-1111-1111-111111111111')
if (!request) throw new Error('Native request was not registered')
if (request.command !== 'sendFile') throw new Error('Native request command attribution was not preserved')
if (!written.includes('"command":"sendFile"')) throw new Error('Native request wire command changed unexpectedly')
clearTimeout(request.timer)
pending.delete('11111111-1111-1111-1111-111111111111')
request.resolve({ ok: true })
await promise

const main = readFileSync(new URL('../electron/MainProcessRuntime.mjs', import.meta.url), 'utf8')
if (!main.includes("appendDiagnostic('backend_request_failed', { command, detail })")) throw new Error('Main backend failures are not recorded with their command')
if (!main.includes('The native backend rejected ${command} without an error detail')) throw new Error('Main backend empty-error fallback is missing')
const pool = readFileSync(new URL('../electron/nativeSessionPool.mjs', import.meta.url), 'utf8')
if (!pool.includes("this.onDiagnostic('auxiliary_backend_request_failed'")) throw new Error('Auxiliary backend failures are not attributed')
const bridge = readFileSync(new URL('../backend/src/BackendBridge.cpp', import.meta.url), 'utf8')
if (!bridge.includes('The native backend rejected the request without an error detail')) throw new Error('Native backend may still emit an empty failure detail')
if (!bridge.includes('The encrypted file offer failed before the peer could receive it')) throw new Error('File-offer failure fallback is missing')
const transfer = readFileSync(new URL('../backend/src/session/TransferProtocol.cpp', import.meta.url), 'utf8')
if (!transfer.includes('The encrypted file offer could not be queued on the secure application channel')) throw new Error('Secure file-offer stage fallback is missing')
console.log('Native backend error attribution and file-offer failure-detail contract passed')
