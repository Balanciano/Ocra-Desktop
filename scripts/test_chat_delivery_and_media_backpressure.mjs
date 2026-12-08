import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ChatEventSchema } from '../electron/ipc/contracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const messageId = '12345678-1234-1234-1234-123456789abc'

for (const status of ['delivered', 'read']) {
  validateSchema({
    kind: 'receipt',
    targetId: messageId,
    status,
    direction: 'incoming'
  }, ChatEventSchema, `chatEvent.receipt.${status}`)
}

const chat = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'ChatProtocol.cpp'), 'utf8')
const media = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'MediaProtocol.cpp'), 'utf8')
const onion = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'HandshakeController.cpp'), 'utf8')
const diagnostics = fs.readFileSync(path.join(root, 'electron', 'MainProcessRuntime.mjs'), 'utf8')

const receiptEmits = (chat.match(/\{"kind", "receipt"\}/g) || []).length
if (receiptEmits < 2)
  throw new Error('direct and metadata-batched delivery receipts must reach the renderer')

const backlogCheck = media.indexOf('mediaBacklogLimit = 384LL * 1024LL')
const mediaEncrypt = media.indexOf('if (!sendEncrypted(6, payload, error)) return false;')
if (backlogCheck < 0 || mediaEncrypt < 0 || backlogCheck > mediaEncrypt)
  throw new Error('media backpressure must be checked before ratchet encryption')

if (!onion.includes('socketBufferTarget = 256LL * 1024LL'))
  throw new Error('Tor socket buffering must remain bounded for chat/control latency')

if (!diagnostics.includes('function normalizeDiagnosticValue(value, depth = 0)'))
  throw new Error('diagnostic details must be normalized before strict IPC validation')

console.log('Chat delivery receipts and Tor media backpressure regression passed')
