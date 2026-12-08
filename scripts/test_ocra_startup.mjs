import assert from 'node:assert/strict'
import path from 'node:path'
import { startupTarget } from '../electron/startupTarget.mjs'
import { nativeEnvironment } from '../electron/nativeEnvironment.mjs'

const root = path.resolve('an app directory with spaces')
for (const packaged of [true, false]) {
  const result = startupTarget({ root, packaged, devUrl: '', exists: () => true })
  assert.equal(result.kind, 'file')
  assert.equal(result.value, path.join(root, 'dist-ui', 'index.html'))
  assert.throws(() => startupTarget({ root, packaged, exists: () => false }), /interface is missing/)
}
assert.equal(startupTarget({ root, packaged: false, devUrl: 'http://127.1.0.1:5173', exists: () => false }).kind, 'url')
for (const devUrl of ['https://example.com', 'http://example.com', 'file:///tmp/app.html', 'http://user:password@localhost:5173']) {
  assert.throws(() => startupTarget({ root, packaged: false, devUrl, exists: () => true }))
}
assert.throws(() => startupTarget({ root, packaged: true, devUrl: 'http://localhost:5173', exists: () => true }), /disabled/)
console.log('Ocra startup routing passed: built files, missing files, local development, and packaged isolation.')
const inherited = { LD_LIBRARY_PATH: '/existing/libraries', TEST_SETTING: 'preserved' }
const linuxEnv = nativeEnvironment(path.join(root, 'OcraBackend'), 'linux', inherited)
assert.equal(linuxEnv.LD_LIBRARY_PATH, [root, '/existing/libraries'].join(path.delimiter))
assert.equal(linuxEnv.TEST_SETTING, 'preserved')
assert.equal(inherited.LD_LIBRARY_PATH, '/existing/libraries')
assert.deepEqual(nativeEnvironment(path.join(root, 'OcraBackend.exe'), 'win32', inherited), inherited)
