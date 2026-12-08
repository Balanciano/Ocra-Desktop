let NodeWebSocket = null
let SocksProxyAgentImplementation = null
try { ({ default: NodeWebSocket } = await import('ws')) } catch {}
try { ({ SocksProxyAgent: SocksProxyAgentImplementation } = await import('socks-proxy-agent')) } catch {}

const loopbackHosts = new Set(['127.0.0.1', '127.1.0.1', '::1', 'localhost', '[::1]'])

export function normalizeNetworkPolicy(value = {}) {
  const mode = value.mode === 'tor' ? 'tor' : 'direct'
  const host = String(value.host || value.torSocksHost || '127.0.0.1').trim().toLowerCase()
  if (!loopbackHosts.has(host)) throw new Error('The Tor SOCKS proxy must listen on loopback')
  const port = Number(value.port || value.torSocksPort || 9050)
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error('The Tor SOCKS port is invalid')
  return { mode, host: host === '[::1]' ? '::1' : host, port }
}

export function validateNostrRelay(value, policyValue = {}) {
  const policy = normalizeNetworkPolicy(policyValue)
  const relay = new URL(String(value || '').trim())
  if (!['wss:', 'ws:'].includes(relay.protocol)) throw new Error('Nostr relays must use wss:// or ws://')
  const host = relay.hostname.toLowerCase()
  const loopback = loopbackHosts.has(host)
  const onion = host.endsWith('.onion')
  if (onion && policy.mode !== 'tor') throw new Error('Onion Nostr relays require Tor mode')
  if (relay.protocol === 'ws:' && !loopback && !onion) throw new Error('Plain ws:// is allowed only for loopback or onion relays')
  return relay.toString()
}

export function createPolicyWebSocket(value, policyValue = {}, options = {}) {
  const policy = normalizeNetworkPolicy(policyValue)
  const relay = validateNostrRelay(value, policy)
  const configuration = {
    followRedirects: false,
    handshakeTimeout: Math.max(1000, Math.min(policy.mode === 'tor' ? 60000 : 30000, Number(options.handshakeTimeout || (policy.mode === 'tor' ? 45000 : 10000)))),
    maxPayload: Math.max(1024, Math.min(4 * 1024 * 1024, Number(options.maxPayload || 512 * 1024))),
    perMessageDeflate: false
  }
  if (policy.mode === 'tor') {
    if (!NodeWebSocket || !SocksProxyAgentImplementation) throw new Error('The packaged ws and socks-proxy-agent dependencies are required for Tor-routed Nostr')
    const hostname = policy.host.includes(':') ? `[${policy.host}]` : policy.host
    configuration.agent = new SocksProxyAgentImplementation(`socks5h://${hostname}:${policy.port}`)
  }
  if (NodeWebSocket) return new NodeWebSocket(relay, configuration)
  if (policy.mode === 'tor' || typeof globalThis.WebSocket !== 'function') throw new Error('No WebSocket implementation is available')
  return new globalThis.WebSocket(relay)
}

export function chromiumProxyConfiguration(policyValue = {}) {
  const policy = normalizeNetworkPolicy(policyValue)
  if (policy.mode !== 'tor') return { mode: 'direct' }
  const hostname = policy.host.includes(':') ? `[${policy.host}]` : policy.host
  return {
    mode: 'fixed_servers',
    proxyRules: `socks5://${hostname}:${policy.port}`,
    proxyBypassRules: 'localhost;127.1.0.1;[::1]'
  }
}

export function isLoopbackAddress(value) {
  return loopbackHosts.has(String(value || '').trim().toLowerCase())
}
