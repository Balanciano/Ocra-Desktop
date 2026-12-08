import assert from 'node:assert/strict'
import { createPersistenceOperations } from '../electron/app/services/PersistenceService.mjs'

function fixture(options = {}) {
  const state = {
    contacts: [{ id: 'aaaa', fingerprint: 'peer-a' }, { id: 'bbbb', fingerprint: 'peer-b' }],
    transparencyHistory: [{ local: { records: ['keep-local-record'], checkpoints: ['keep-local-checkpoint'] }, peers: { 'peer-a': { records: ['remove'] } } }],
    permanentGroups: [{ id: 'keep-group' }],
    uiPreferences: { networkMode: 'tor', theme: 'midnight' },
    deletionRecords: [{ id: 'keep-history' }]
  }
  const requests = []
  const context = {
    ensureTransactionalStateMigrated: async () => {},
    sanitizeTransparencyStore: value => value,
    backendRequest: async (command, payload) => {
      requests.push([command, payload])
      if (options.offline) throw new Error('Native backend unavailable')
      if (command === 'getState') return options.malformed ? {} : { trustedPeers: [{ fingerprint: 'peer-a' }, { fingerprint: 'peer-b' }, { fingerprint: 'peer-a' }] }
      if (command === 'removeTrustedPeer' && options.failOn === payload.fingerprint) throw new Error('Trust removal failed')
      return { trustedPeers: [] }
    },
    getTransactionalStateStore: () => ({
      transaction: async (operation, label) => {
        assert.equal(label, 'saved-connections-clear')
        await operation(state)
      }
    })
  }
  return { state, requests, operation: createPersistenceOperations(context).clearSavedConnections }
}

const success = fixture()
assert.deepEqual(await success.operation(), { deleted: 2, trustedRemoved: 2 })
assert.deepEqual(success.state.contacts, [])
assert.deepEqual(success.state.transparencyHistory[0].peers, {})
assert.deepEqual(success.state.transparencyHistory[0].local.records, ['keep-local-record'])
assert.deepEqual(success.state.transparencyHistory[0].local.checkpoints, ['keep-local-checkpoint'])
assert.deepEqual(success.state.permanentGroups, [{ id: 'keep-group' }])
assert.deepEqual(success.state.uiPreferences, { networkMode: 'tor', theme: 'midnight' })
assert.deepEqual(success.state.deletionRecords, [{ id: 'keep-history' }])
assert.deepEqual(success.requests.map(item => item[0]), ['getState', 'removeTrustedPeer', 'removeTrustedPeer'])
for (const options of [{ offline: true }, { malformed: true }, { failOn: 'peer-b' }]) {
  const failure = fixture(options)
  await assert.rejects(() => failure.operation())
  assert.equal(failure.state.contacts.length, 2)
  assert.ok(failure.state.transparencyHistory[0].peers['peer-a'])
}
console.log('Clear saved connections preserved identity-adjacent state and rejected partial native failures')
