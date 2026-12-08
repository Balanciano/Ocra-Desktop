import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function collect(directory, extensions) {
  const files = []
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const target = path.join(directory, entry.name)
    if (entry.isDirectory()) files.push(...collect(target, extensions))
    else if (extensions.has(path.extname(entry.name))) files.push(target)
  }
  return files.sort()
}

function read(files) {
  return files.map(file => fs.readFileSync(file, 'utf8')).join('\n')
}

export function readRendererContract() {
  const directory = path.join(root, 'ui', 'src')
  const preferred = [
    path.join(directory, 'features', 'app', 'AppContainer.jsx'),
    path.join(directory, 'features', 'app', 'appSupport.jsx')
  ]
  const files = collect(directory, new Set(['.js', '.jsx']))
  return read([...preferred.filter(file => files.includes(file)), ...files.filter(file => !preferred.includes(file))])
}

export function readMainContract() {
  const electron = collect(path.join(root, 'electron'), new Set(['.mjs', '.cjs']))
  return read(electron)
}


export function readMainProcessContract() {
  const services = collect(path.join(root, 'electron', 'app', 'services'), new Set(['.mjs']))
  return read([
    path.join(root, 'electron', 'main.mjs'),
    path.join(root, 'electron', 'MainProcessRuntime.mjs'),
    path.join(root, 'electron', 'app', 'IpcCompositionRoot.mjs'),
    ...services
  ])
}

export function readPreloadContract() {
  return read([
    path.join(root, 'electron', 'preload.cjs'),
    path.join(root, 'electron', 'ipc', 'generated', 'preloadBindings.cjs')
  ])
}

export function readPeerSessionContract() {
  const sessionRoot = path.join(root, 'backend', 'src', 'session')
  const order = ['SessionStateMachine', 'HandshakeController', 'SecureFrameCodec', 'HighPrivacyScheduler', 'ChatProtocol', 'TransferProtocol', 'MediaProtocol', 'LocalLinkProtocol', 'KeyRotationController', 'PeerPolicyEnforcer', 'SessionDiagnostics']
  return read([path.join(root, 'backend', 'src', 'PeerSession.cpp'), ...order.map(name => path.join(sessionRoot, `${name}.cpp`))])
}
