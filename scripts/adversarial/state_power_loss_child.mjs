import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { TransactionalEncryptedStateStore } from '../../electron/transactionalStateStore.mjs'
import { syncDirectory } from '../../electron/filesystemDurability.mjs'

const [mode, rootDir, checkpoint = ''] = process.argv.slice(2)
const keyFile = path.join(rootDir, 'power-loss.key')
const protectedFile = path.join(rootDir, 'power-loss.protected.json')
const handle = `gpqvault:v1:${'d'.repeat(64)}`

async function ensureKey() {
  await fs.promises.mkdir(rootDir, { recursive: true })
  try { return await fs.promises.readFile(keyFile) } catch {}
  const key = randomBytes(32)
  const descriptor = await fs.promises.open(keyFile, 'wx', 0o600)
  try {
    await descriptor.writeFile(key)
    await descriptor.sync()
  } finally {
    await descriptor.close()
  }
  await syncDirectory(rootDir)
  return key
}

async function readProtected() {
  try {
    const value = JSON.parse(await fs.promises.readFile(protectedFile, 'utf8'))
    return { sequence: Number(value.sequence || 0), commitHash: String(value.commitHash || '') }
  } catch {
    return { sequence: 0, commitHash: '' }
  }
}

async function writeProtected(value) {
  const temp = `${protectedFile}.${process.pid}.tmp`
  const descriptor = await fs.promises.open(temp, 'wx', 0o600)
  try {
    await descriptor.writeFile(JSON.stringify(value), 'utf8')
    await descriptor.sync()
  } finally {
    await descriptor.close()
  }
  await fs.promises.rename(temp, protectedFile)
  await syncDirectory(rootDir)
}

function createCrypto(key) {
  return {
    async findHandle() { return handle },
    async generateHandle() { return handle },
    async seal(_handle, plaintext, aad) {
      const nonce = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, nonce)
      cipher.setAAD(Buffer.from(aad))
      const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()])
      return { nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: cipher.getAuthTag().toString('base64url') }
    },
    async open(_handle, sealed, aad) {
      const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.nonce, 'base64url'))
      decipher.setAAD(Buffer.from(aad))
      decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'))
      return Buffer.concat([decipher.update(Buffer.from(sealed.ciphertext, 'base64url')), decipher.final()])
    },
    async getAntiRollback() { return readProtected() },
    async advanceAntiRollback(expectedSequence, expectedCommitHash, nextSequence, nextCommitHash) {
      const current = await readProtected()
      if (current.sequence !== expectedSequence || current.commitHash !== expectedCommitHash || nextSequence !== expectedSequence + 1) return false
      await writeProtected({ sequence: nextSequence, commitHash: nextCommitHash })
      return true
    }
  }
}

const key = await ensureKey()
try {
  if (mode === 'crash') {
    let armed = false
    const store = new TransactionalEncryptedStateStore({
      rootDir: path.join(rootDir, 'state'),
      crypto: createCrypto(key),
      failureInjector: async name => {
        if (armed && name === checkpoint) process.kill(process.pid, 'SIGKILL')
      }
    })
    await store.initialize()
    await store.replaceCollection('contacts', [{ id: 'before-power-loss' }], 'power-loss-baseline')
    armed = true
    await store.replaceCollection('contacts', [{ id: 'after-power-loss' }], `power-loss-${checkpoint}`)
    process.exitCode = 97
  } else if (mode === 'recover') {
    const store = new TransactionalEncryptedStateStore({ rootDir: path.join(rootDir, 'state'), crypto: createCrypto(key) })
    const status = await store.initialize()
    const contacts = await store.readCollection('contacts', [])
    process.stdout.write(`${JSON.stringify({ status, contacts })}\n`)
  } else {
    throw new Error('Unknown power-loss worker mode')
  }
} finally {
  key.fill(0)
}
