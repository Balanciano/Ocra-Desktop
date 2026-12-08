import { readMainContract, readPreloadContract, readRendererContract } from './source_contract.mjs'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { CompromiseModeController } from '../electron/compromiseMode.mjs'

let transactionalState = {}
const loadState = async () => structuredClone(transactionalState)
const saveState = async value => { transactionalState = structuredClone(value) }
const deriveKey = async (password, parameters) => createHash('sha256')
  .update('test-compromise-mode\0')
  .update(password)
  .update(parameters.salt)
  .digest()

{
  const controller = new CompromiseModeController({ deriveKey, loadState, saveState })
  let status = await controller.status()
  assert.equal(status.configured, false)
  status = await controller.configure('correct horse battery staple')
  assert.equal(status.configured, true)
  status = await controller.activate()
  assert.equal(status.locked, true)

  const restarted = new CompromiseModeController({ deriveKey, loadState, saveState })
  status = await restarted.status()
  assert.equal(status.locked, true)
  status = await restarted.unlock('correct horse battery staple')
  assert.equal(status.locked, false)
  assert.ok(status.unlockedAt > 0)

  await restarted.activate()
  await assert.rejects(() => restarted.unlock('incorrect password'), /failed/)
  status = await restarted.status()
  assert.equal(status.locked, true)
  assert.ok(status.failedAttempts >= 1)
  assert.ok(status.backoffUntil > Date.now())

  const stored = JSON.stringify(transactionalState)
  assert.equal(stored.includes('correct horse battery staple'), false)
  assert.equal(stored.includes('incorrect password'), false)
  assert.throws(() => new CompromiseModeController({ deriveKey }), /transactional load and save providers/)

  const main = readMainContract()
  const app = readRendererContract()
  for (const marker of [
    "setApplicationNetworkMode('paused')",
    "backendRequest('panicWipe')",
    'destroyRuntimeSessionSecrets()',
    'saveTransferQueue([])',
    'managedTorRuntime?.stop',
    'clearEphemeralData()',
    'assertCompromiseModeUnlocked()',
    'deriveCompromiseKey',
    'backend.kill()',
    'compromiseModeLocked || backendRestartTimer',
  ]) assert.ok(main.includes(marker), marker)
  for (const marker of [
    'Compromise mode is active',
    'activateCompromiseMode',
    'unlockCompromiseMode',
    'setContacts([])',
    'setGroups([])',
  ]) assert.ok(app.includes(marker), marker)

  console.log('compromise mode tests passed')
}
