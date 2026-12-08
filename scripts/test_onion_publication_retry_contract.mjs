import assert from 'node:assert/strict'
import { readMainProcessContract, readPeerSessionContract } from './source_contract.mjs'

const peer = readPeerSessionContract()
for (const token of [
  'QAbstractSocket::RemoteHostClosedError',
  'QAbstractSocket::SocketTimeoutError',
  'QAbstractSocket::NetworkError',
  'QAbstractSocket::ProxyProtocolError',
  'Tor onion service is not reachable yet; retrying'
]) assert.ok(peer.includes(token), `Missing transient onion retry contract: ${token}`)
const main = readMainProcessContract()
for (const token of [
  'sandbox_witness_quorum_request_started',
  'sandbox_witness_quorum_empty',
  'sandbox_witness_quorum_collected',
  'sandbox_witness_quorum_failed'
]) assert.ok(main.includes(token), `Missing sandbox witness diagnostic contract: ${token}`)
process.stdout.write('Tor onion publication retry and witness diagnostics contract passed\n')
