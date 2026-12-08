import { eventSchemaForName } from '../electron/ipc/eventContracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'

const schema = eventSchemaForName('onionMediaChunk')
const payload = {
  version: 1,
  callId: 'call_12345678',
  streamId: '12345678-1234-1234-1234-123456789abc',
  kind: 'audio',
  sequence: 0,
  mime: 'audio/webm;codecs=opus',
  start: true,
  final: false,
  receivedAt: String(Date.now()),
  dataBase64: '',
}
validateSchema(payload, schema, 'event:onionMediaChunk.event')

let rejected = false
try {
  validateSchema({ ...payload, unexpectedNativeField: true }, schema, 'event:onionMediaChunk.event')
} catch (error) {
  rejected = /unknown field unexpectedNativeField/.test(String(error?.message || error))
}
if (!rejected) throw new Error('onionMediaChunk must remain strict for undeclared native fields')

console.log('Onion media native-event contract regression passed')

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const nativeMedia = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'MediaProtocol.cpp'), 'utf8')
if (!nativeMedia.includes('if (endsStream && !startsStream && data.isEmpty()) return true;'))
  throw new Error('unknown-stream onion cleanup must remain an idempotent no-ciphertext close')
if (!nativeMedia.includes('{"version", 1}'))
  throw new Error('native onion media events must declare version 1')
if (!nativeMedia.includes('{"sequence", static_cast<qint64>(sequence)}'))
  throw new Error('native onion media events must expose sequence as a JSON integer')
if (!nativeMedia.includes('mediaBacklogLimit = 384LL * 1024LL'))
  throw new Error('onion media must reserve ordered Tor queue headroom for chat/control traffic')
