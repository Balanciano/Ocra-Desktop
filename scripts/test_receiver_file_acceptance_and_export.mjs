import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { endpointResponseSchemas } from '../electron/ipc/responseContracts.mjs'
import { validateSchema } from '../electron/ipc/schemas.mjs'

const files = readFileSync(new URL('../ui/src/features/app/views/FilesView.jsx', import.meta.url), 'utf8')
const workspace = readFileSync(new URL('../ui/src/features/app/AppContainer.jsx', import.meta.url), 'utf8')
const messages = readFileSync(new URL('../ui/src/features/app/appSupport.jsx', import.meta.url), 'utf8')
const diagnostics = readFileSync(new URL('../ui/src/features/app/views/FileTransferDebugging.jsx', import.meta.url), 'utf8')
const native = readFileSync(new URL('../electron/ipc/controllers/backendController.mjs', import.meta.url), 'utf8')
const main = readFileSync(new URL('../electron/MainProcessRuntime.mjs', import.meta.url), 'utf8')

assert.match(files, /pendingIncoming\.length > 0/)
assert.match(files, /incomingMessage\(item\)/)
assert.match(files, /onClick=\{\(\) => void respond\(item, true\)\}/)
assert.match(files, /onClick=\{\(\) => void respond\(item, false\)\}/)
assert.match(workspace, /const filesView = <TransferWorkspace scope=\{\{[\s\S]*?acceptFile,[\s\S]*?rejectFile,[\s\S]*?messages,/)
assert.match(messages, /className="accept"[\s\S]*?Accept file/)
assert.match(messages, /className="decline"[\s\S]*?Decline/)
assert.match(diagnostics, /Press Accept file above to begin delivery/)
assert.match(native, /\['sendFile', 'acceptIncoming', 'rejectIncoming', 'setTransferPaused'\]/)
assert.match(native, /trace\('command_started'/)
assert.match(native, /trace\('command_completed'/)
assert.match(native, /trace\('command_failed'/)

const schema = endpointResponseSchemas.get('diagnostics:export')
assert.ok(schema)
assert.equal(validateSchema(null, schema, 'diagnostics:export.response'), null)
const handle = 'gpqfile:v1:0123456789abcdef0123456789abcdef'
assert.equal(validateSchema(handle, schema, 'diagnostics:export.response'), handle)
assert.throws(() => validateSchema('C:\\Sensitive\\log.json', schema, 'diagnostics:export.response'), /FileHandle/)
assert.match(main, /if \(result\.canceled \|\| !result\.filePath\) return null/)
assert.match(main, /if \(kind === 'filesystem_capability' && details\?\.operation === 'issue' && details\?\.outcome === 'allowed'\) return/)
assert.match(main, /normalizeDiagnosticValue\(bundle\)/)

const begin = main.indexOf('function sanitizeDiagnosticText(value) {')
const end = main.indexOf('async function appendDiagnostic(', begin)
assert.ok(begin >= 0 && end > begin)
const script = main.slice(begin, end)
const sanitizer = vm.runInNewContext(`${script}\n({sanitizeDiagnosticText, normalizeDiagnosticValue})`)
const onion = `${'a'.repeat(56)}.onion`
assert.equal(sanitizer.sanitizeDiagnosticText(onion), '[onion-address]')
const unsafe = { route: `peer ${onion}`, events: [{ kind: 'backend_log', details: { status: `Incoming file offer: personal-document.pdf (500 bytes), awaiting explicit acceptance through ${onion}` } }] }
const safe = sanitizer.normalizeDiagnosticValue(unsafe)
const json = JSON.stringify(safe)
assert.doesNotMatch(json, /personal-document\.pdf/)
assert.doesNotMatch(json, /\.onion/)
assert.match(json, /file-transfer-name-redacted/)
assert.match(json, /onion-address/)

console.log('Receiver acceptance visibility, native acceptance tracing, canceled-export schema, diagnostic event retention and onion/file-name redaction regressions passed')
