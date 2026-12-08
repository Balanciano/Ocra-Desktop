import { readFileSync } from 'node:fs'
import { createTransferQueuePersistenceScheduler } from '../ui/src/features/app/transferQueuePersistence.js'

let active = 0
let maximumActive = 0
const saved = []
let releaseFirst
const firstGate = new Promise((resolve) => { releaseFirst = resolve })
let call = 0

const scheduler = createTransferQueuePersistenceScheduler(async (queue) => {
  call += 1
  active += 1
  maximumActive = Math.max(maximumActive, active)
  if (call === 1) await firstGate
  saved.push(queue.map((item) => item.id))
  active -= 1
  return queue
})

const make = (id, completed = '0') => ({
  id,
  path: 'gpqfile:v1:0123456789abcdef0123456789abcdef',
  fileName: `${id}.bin`,
  size: '16',
  modifiedAt: '1',
  sha256: 'a'.repeat(64),
  mime: 'application/octet-stream',
  detectedType: 'Binary data',
  extension: 'bin',
  extensionMismatch: false,
  risk: 'low',
  activeContent: false,
  kind: 'file',
  status: 'active',
  completed,
  peerFingerprint: 'b'.repeat(64),
  createdAt: '2026-10-03T06:30:00.000Z',
  error: '',
  groupId: '',
  groupName: '',
  fanoutId: '',
  fanoutRecipientCount: 0,
  sending: true,
})

const first = scheduler.schedule([make('first', '1')])
scheduler.schedule([make('second', '2')])
scheduler.schedule([make('latest', '3')])
await Promise.resolve()
if (maximumActive !== 1) throw new Error('Transfer queue persistence started overlapping saves')
releaseFirst()
await first
await scheduler.flush()
if (maximumActive !== 1) throw new Error('Transfer queue persistence exceeded one concurrent save')
if (saved.length !== 2) throw new Error(`Expected two coalesced saves, received ${saved.length}`)
if (saved[0][0] !== 'first') throw new Error('The first transfer queue snapshot was not saved')
if (saved[1][0] !== 'latest') throw new Error('The newest pending transfer queue snapshot was not coalesced')
console.log('Transfer queue single-flight persistence contract passed')

const appContainerSource = readFileSync(new URL('../ui/src/features/app/AppContainer.jsx', import.meta.url), 'utf8')
if (!appContainerSource.includes('createTransferQueuePersistenceScheduler')) throw new Error('AppContainer does not construct the single-flight transfer queue persistence scheduler')
if (!appContainerSource.includes('transferQueuePersistence.schedule(queue)')) throw new Error('AppContainer bypasses the single-flight transfer queue persistence scheduler')
