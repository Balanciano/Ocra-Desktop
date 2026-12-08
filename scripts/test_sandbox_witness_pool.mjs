import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { requestSandboxWitnessAttestations, runSandboxWitnessAgent } from '../electron/testSandboxWitnessPool.mjs'

const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ocra-sandbox-witness-'))
const sandbox = label => ({ root: path.join(root, label), label })
for (const label of ['A', 'C', 'D']) await fs.mkdir(path.join(root, label), { recursive: true })
const subjectFingerprint = 'a'.repeat(64)
const witnessC = 'c'.repeat(64)
const witnessD = 'd'.repeat(64)
let stopC
let stopD
try {
  stopC = await runSandboxWitnessAgent({
    testSandbox: sandbox('C'),
    processRequest: async request => ({ witnessFingerprint: witnessC, subjectFingerprint: request.subjectFingerprint, marker: 'C' })
  })
  stopD = await runSandboxWitnessAgent({
    testSandbox: sandbox('D'),
    processRequest: async request => ({ witnessFingerprint: witnessD, subjectFingerprint: request.subjectFingerprint, marker: 'D' })
  })
  const attestations = await requestSandboxWitnessAttestations(sandbox('A'), {
    witnessBundle: { checkpoint: { identityFingerprint: subjectFingerprint } }
  }, { timeoutMs: 2000, readyTimeoutMs: 1000 })
  assert.equal(attestations.length, 2)
  assert.deepEqual(new Set(attestations.map(item => item.witnessFingerprint)), new Set([witnessC, witnessD]))
  assert.ok(attestations.every(item => item.subjectFingerprint === subjectFingerprint))
} finally {
  await stopC?.()
  await stopD?.()
  await fs.rm(root, { recursive: true, force: true })
}

process.stdout.write('Isolated sandbox transparency witness-pool tests passed\n')
