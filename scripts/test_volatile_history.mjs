import assert from 'node:assert/strict'
import { VolatileHistoryVault } from '../electron/volatileHistory.mjs'

const peer = 'AA:BB:CC:DD'
const firstId = '123e4567-e89b-42d3-a456-426614174000'
const secondId = '123e4567-e89b-42d3-a456-426614174001'
const transferId = '123e4567-e89b-42d3-a456-426614174002'
const vault = new VolatileHistoryVault({ maximumConversations: 4, maximumItems: 500, maximumConversationBytes: 1024 * 1024, maximumTotalBytes: 4 * 1024 * 1024 })

const original = [
  { kind: 'message', id: firstId, direction: 'outgoing', text: 'first secret message', sentAt: '2026-07-22T12:00:00.000Z', replyTo: '' },
  { kind: 'message', id: secondId, direction: 'incoming', text: 'second secret message', sentAt: '2026-07-22T12:00:01.000Z', replyTo: firstId, editedAt: '2026-07-22T12:00:02.000Z' },
  { kind: 'fileOffer', id: `file-${transferId}`, transferId, direction: 'outgoing', name: 'private.bin', size: '8192', sentAt: '2026-07-22T12:00:03.000Z' }
]

assert.deepEqual(vault.replace(peer, original).items, 3)
const conversation = vault.conversations.get(peer)
assert.ok(conversation)
assert.equal(conversation.key.length, 32)
for (const record of conversation.items.values()) {
  const encoded = record.ciphertext.toString('utf8')
  assert.ok(!encoded.includes('secret message'))
  assert.equal(record.nonce.length, 12)
  assert.equal(record.tag.length, 16)
}
assert.deepEqual(vault.load(peer), original.map(item => item.kind === 'fileOffer' ? { ...item, historyOnly: true } : item))

const updated = [{ ...original[0], text: 'edited final state', editedAt: '2026-07-22T12:00:04.000Z' }, original[2]]
const oldKey = conversation.key
vault.replace(peer, updated)
assert.ok(oldKey.every(value => value === 0))
assert.equal(vault.load(peer).length, 2)
assert.equal(vault.load(peer)[0].text, 'edited final state')
const deleted = vault.deleteItem(peer, `file-${transferId}`)
assert.equal(deleted.items, 1)
assert.equal(vault.load(peer).length, 1)
vault.replace(peer, updated)

vault.clear(peer, 'messages')
assert.equal(vault.load(peer).length, 1)
assert.equal(vault.load(peer)[0].kind, 'fileOffer')
const remainingKey = vault.conversations.get(peer).key
vault.wipeAll()
assert.ok(remainingKey.every(value => value === 0))
assert.deepEqual(vault.stats(), { conversations: 0, items: 0, bytes: 0, storage: 'AES-256-GCM encrypted process memory only' })

console.log('Encrypted volatile history lifecycle checks passed')
