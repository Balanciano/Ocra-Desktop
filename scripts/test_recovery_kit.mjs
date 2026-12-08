import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto'
import { createRecoveryKit, formatPrintableRecoveryCodes, inspectRecoveryKit, openRecoveryKit } from '../electron/recoveryKit.mjs'

const vault = new Map()
let handleCounter = 0

function storeSecret(secret) {
  handleCounter += 1
  const handle = `gpqvault:v1:${createHash('sha256').update(secret).update(String(handleCounter)).digest('hex')}`
  vault.set(handle, Buffer.from(secret))
  return handle
}

async function deriveKey(password, parameters) {
  const seed = Buffer.from(`${password}\0${parameters.salt}\0${parameters.memoryKiB}\0${parameters.iterations}\0${parameters.parallelism}`, 'utf8')
  const key = createHash('sha256').update(seed).digest()
  seed.fill(0)
  const handle = storeSecret(key)
  key.fill(0)
  return handle
}

async function createRecoveryHandle(dataKey) {
  return storeSecret(dataKey)
}

async function destroyRecoveryHandle(handle) {
  const secret = vault.get(handle)
  secret?.fill(0)
  vault.delete(handle)
}

async function wrapRecoveryRecord(handle, record, metadata) {
  const key = vault.get(handle)
  if (!key) throw new Error('Missing mock recovery handle')
  const nonce = createHash('sha256').update(JSON.stringify(metadata)).update(record).digest().subarray(0, 12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  cipher.setAAD(Buffer.from(JSON.stringify(metadata)))
  const ciphertext = Buffer.concat([cipher.update(record), cipher.final()])
  const tag = cipher.getAuthTag()
  return { version: 1, suite: 'AES-256-GCM', nonce: nonce.toString('base64url'), ciphertext: ciphertext.toString('base64url'), tag: tag.toString('base64url') }
}

async function openRecoveryRecord(handle, record, metadata) {
  const key = vault.get(handle)
  if (!key) throw new Error('Missing mock recovery handle')
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(record.nonce, 'base64url'))
  decipher.setAAD(Buffer.from(JSON.stringify(metadata)))
  decipher.setAuthTag(Buffer.from(record.tag, 'base64url'))
  return Buffer.concat([decipher.update(Buffer.from(record.ciphertext, 'base64url')), decipher.final()])
}

const nativeOptions = { deriveKey, createRecoveryHandle, destroyRecoveryHandle, wrapRecoveryRecord, openRecoveryRecord }


const payload = {
  nativeIdentity: {
    version: 1,
    algorithm: 'ML-DSA-65',
    publicKey: 'public-key-material',
    secretKey: 'secret-key-material',
    fingerprint: 'a'.repeat(64),
    trustedPeers: []
  },
  settings: { displayName: 'Recovery User' },
  uiPreferences: { username: 'recovery.user' },
  contacts: [{ id: '8a47e47f-8e1c-4b2a-a3f4-388a0fcd779a', username: 'friend' }],
  groups: [{ id: '8b44b2ce-3d33-42ad-93f8-1eb29d91b0f7', name: 'Recovered Group' }],
  managedOnionCredential: { serviceId: 'a'.repeat(56), privateKey: 'ED25519-V3:secret' },
  rendezvousIdentity: { privateKey: 'b'.repeat(64), rendezvousSecret: 'secret' }
}

const created = await createRecoveryKit(payload, 'correct horse battery staple', { ...nativeOptions, sourceVersion: '6.5.0', includeRecoveryCodes: true })
assert.equal(created.recoveryCodes.length, 3)
assert.equal(created.metadata.recoveryCodesEnabled, true)
assert.equal(created.serialized.includes('secret-key-material'), false)
assert.equal(created.serialized.includes('Recovery User'), false)
assert.equal(created.serialized.includes('recovery.user'), false)
assert.equal(created.serialized.includes('friend'), false)
assert.equal(inspectRecoveryKit(created.serialized).sourceVersion, '6.5.0')

const passwordOpened = await openRecoveryKit(created.serialized, { password: 'correct horse battery staple' }, nativeOptions)
assert.equal(passwordOpened.payload.nativeIdentity.secretKey, 'secret-key-material')
assert.equal(passwordOpened.payload.exclusions.volatileHistory, true)
assert.equal(passwordOpened.payload.exclusions.chatMessages, true)
assert.equal(passwordOpened.payload.exclusions.files, true)

for (const pair of [[0, 1], [0, 2], [1, 2]]) {
  const opened = await openRecoveryKit(created.serialized, { recoveryCodes: [created.recoveryCodes[pair[0]], created.recoveryCodes[pair[1]]] }, nativeOptions)
  assert.equal(opened.payload.recoveryId, created.recoveryId)
  assert.equal(opened.payload.contacts.length, 1)
}

await assert.rejects(() => openRecoveryKit(created.serialized, { password: 'incorrect password value' }, nativeOptions), /incorrect|modified/i)
await assert.rejects(() => openRecoveryKit(created.serialized, { recoveryCodes: [created.recoveryCodes[0], created.recoveryCodes[0]] }, nativeOptions), /different/i)

const tampered = JSON.parse(created.serialized)
tampered.payload.ciphertext = `${tampered.payload.ciphertext.slice(0, -1)}${tampered.payload.ciphertext.endsWith('A') ? 'B' : 'A'}`
await assert.rejects(() => openRecoveryKit(JSON.stringify(tampered), { password: 'correct horse battery staple' }, nativeOptions), /incorrect|modified|malformed/i)


const saltTampered = JSON.parse(created.serialized)
saltTampered.kdf.salt = `${saltTampered.kdf.salt.slice(0, -1)}${saltTampered.kdf.salt.endsWith('A') ? 'B' : 'A'}`
await assert.rejects(() => openRecoveryKit(JSON.stringify(saltTampered), { recoveryCodes: [created.recoveryCodes[0], created.recoveryCodes[1]] }, nativeOptions), /incorrect|modified|malformed/i)

const sharingTampered = JSON.parse(created.serialized)
sharingTampered.secretSharing.enabled = false
sharingTampered.secretSharing.threshold = 0
sharingTampered.secretSharing.total = 0
sharingTampered.secretSharing.codeVersion = 0
await assert.rejects(() => openRecoveryKit(JSON.stringify(sharingTampered), { password: 'correct horse battery staple' }, nativeOptions), /incorrect|modified|malformed/i)

await assert.rejects(() => openRecoveryKit(created.serialized, { recoveryCodes: [created.recoveryCodes[0]] }, nativeOptions), /two different/i)

const codeTamper = `${created.recoveryCodes[0].slice(0, -1)}${created.recoveryCodes[0].endsWith('A') ? 'B' : 'A'}`
await assert.rejects(() => openRecoveryKit(created.serialized, { recoveryCodes: [codeTamper, created.recoveryCodes[1]] }, nativeOptions), /checksum|invalid/i)

const other = await createRecoveryKit(payload, 'another correct recovery password', { ...nativeOptions, sourceVersion: '6.5.0', includeRecoveryCodes: true })
await assert.rejects(() => openRecoveryKit(created.serialized, { recoveryCodes: [other.recoveryCodes[0], other.recoveryCodes[1]] }, nativeOptions), /belong|different/i)
await assert.rejects(async () => formatPrintableRecoveryCodes({ recoveryId: created.recoveryId, createdAt: created.createdAt, codes: [created.recoveryCodes[0], created.recoveryCodes[0], created.recoveryCodes[2]] }), /unique|different/i)
await assert.rejects(async () => formatPrintableRecoveryCodes({ recoveryId: created.recoveryId, createdAt: created.createdAt, codes: other.recoveryCodes }), /belong/i)

const passwordOnly = await createRecoveryKit(payload, 'password only recovery secret', { ...nativeOptions, sourceVersion: '6.5.0', includeRecoveryCodes: false })
assert.equal(passwordOnly.recoveryCodes.length, 0)
const passwordOnlyOpened = await openRecoveryKit(passwordOnly.serialized, { password: 'password only recovery secret' }, nativeOptions)
assert.equal(passwordOnlyOpened.payload.nativeIdentity.fingerprint, payload.nativeIdentity.fingerprint)
await assert.rejects(() => openRecoveryKit(passwordOnly.serialized, { recoveryCodes: [created.recoveryCodes[0], created.recoveryCodes[1]] }, nativeOptions), /not created with recovery codes/i)

const printable = formatPrintableRecoveryCodes({ recoveryId: created.recoveryId, createdAt: created.createdAt, codes: created.recoveryCodes })
assert.match(printable, /2-of-3 Recovery Codes/)
assert.match(printable, /Code 1:/)
assert.equal(printable.includes('secret-key-material'), false)

console.log('Encrypted identity recovery kit tests passed')
