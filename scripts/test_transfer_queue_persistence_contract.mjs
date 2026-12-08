import { persistentTransferQueue, toPersistentTransferQueueItem } from '../ui/src/features/app/transferQueuePersistence.js'

const source = {
  id: '11111111-1111-1111-1111-111111111111',
  path: 'gpqfile:v1:0123456789abcdef0123456789abcdef',
  fileName: 'example.txt',
  size: '12',
  modifiedAt: '1234567890',
  sha256: 'a'.repeat(64),
  mime: 'text/plain',
  detectedType: 'Text',
  extension: 'txt',
  extensionMismatch: false,
  risk: 'low',
  activeContent: false,
  warning: 'renderer-only warning',
  transientUiState: { selected: true },
  kind: 'file',
  status: 'queued',
  completed: '0',
  peerFingerprint: 'b'.repeat(64),
  createdAt: '2026-10-03T05:50:00.000Z',
  sending: true,
}

const persisted = toPersistentTransferQueueItem(source)
if ('warning' in persisted) throw new Error('Renderer-only file warning leaked into transfer queue persistence')
if ('transientUiState' in persisted) throw new Error('Unknown renderer metadata leaked into transfer queue persistence')
for (const key of ['error', 'groupId', 'groupName', 'fanoutId', 'fanoutRecipientCount']) {
  if (!(key in persisted)) throw new Error(`Required persistence field ${key} is missing`)
}
const queue = persistentTransferQueue([source, { ...source, id: '22222222-2222-2222-2222-222222222222', status: 'complete' }])
if (queue.length !== 1) throw new Error('Completed transfers must not be persisted')
if (queue[0].id !== source.id) throw new Error('Persistent queue changed the active transfer identity')
console.log('Transfer queue canonical persistence contract passed')
