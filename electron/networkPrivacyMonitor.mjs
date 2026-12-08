import dgram from 'node:dgram'
import dns from 'node:dns'
import { promises as dnsPromises } from 'node:dns'
import net from 'node:net'
import { randomBytes } from 'node:crypto'

const allowedModes = new Set(['paused', 'tor', 'direct'])
const allowedTransports = new Set(['paused', 'onion', 'nostr', 'dht', 'webrtc', 'lan', 'media-relay', 'unknown'])
const maximumRelays = 12
const maximumHistory = 64
const minimumIntervalMs = 60_000
const maximumIntervalMs = 3_600_000
const staleRouteMs = 15 * 60_000

function boundedText(value, maximum = 240) {
  return String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maximum)
}

function boundedNumber(value, minimum, maximum, fallback = 0) {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return fallback
  return Math.max(minimum, Math.min(maximum, parsed))
}

function modeOf(value) {
  const mode = boundedText(value?.networkMode || value?.mode, 16).toLowerCase()
  if (allowedModes.has(mode)) return mode
  if (value?.torOnly) return 'tor'
  if (value?.directNetworkConsent) return 'direct'
  return 'paused'
}

function normalizeTransport(value) {
  const text = boundedText(value, 32).toLowerCase()
  const aliases = {
    'tor-onion': 'onion',
    'onion-media-v1': 'onion',
    'tor-onion-mesh-v1': 'onion',
    'nostr-dht-stream-v1': 'nostr',
    'gpq-media-relay-v1': 'media-relay',
    'scalable-relay': 'media-relay',
    'direct': 'webrtc',
    'google-stun': 'webrtc',
    'local': 'lan',
  }
  const normalized = aliases[text] || text
  return allowedTransports.has(normalized) ? normalized : 'unknown'
}

function safeRelayLabel(value) {
  try {
    const parsed = new URL(String(value || ''))
    const port = parsed.port ? `:${parsed.port}` : ''
    return `${parsed.protocol}//${parsed.hostname}${port}`.slice(0, 260)
  } catch {
    return boundedText(value, 260)
  }
}

function probeResult(status, route, startedAt, detail = '', extra = {}) {
  return {
    status,
    route,
    latencyMs: Math.max(0, Date.now() - startedAt),
    detail: boundedText(detail, 400),
    ...extra,
  }
}

function directTcpProbe(host = 'example.com', port = 443, timeoutMs = 7000) {
  const startedAt = Date.now()
  return new Promise(resolve => {
    let settled = false
    const socket = net.createConnection({ host, port })
    const finish = result => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(result)
    }
    const timer = setTimeout(() => finish(probeResult('unreachable', 'direct', startedAt, 'The controlled TCP probe timed out.')), timeoutMs)
    socket.once('connect', () => finish(probeResult('reachable', 'direct', startedAt, 'A direct TCP connection reached the controlled IANA example endpoint.')))
    socket.once('error', error => finish(probeResult('unreachable', 'direct', startedAt, error.message)))
  })
}

function torTcpProbe(options = {}) {
  const host = boundedText(options.host || 'example.com', 253)
  const port = Math.round(boundedNumber(options.port, 1, 65535, 443))
  const socksHost = boundedText(options.socksHost || '127.0.0.1', 64)
  const socksPort = Math.round(boundedNumber(options.socksPort, 1, 65535, 9050))
  const timeoutMs = Math.round(boundedNumber(options.timeoutMs, 1000, 30_000, 10_000))
  const startedAt = Date.now()
  return new Promise(resolve => {
    let settled = false
    let stage = 0
    let buffer = Buffer.alloc(0)
    const socket = net.createConnection({ host: socksHost, port: socksPort })
    const finish = result => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      buffer.fill(0)
      socket.destroy()
      resolve(result)
    }
    const timer = setTimeout(() => finish(probeResult('unreachable', 'tor', startedAt, 'The Tor-routed TCP probe timed out.')), timeoutMs)
    socket.once('error', error => finish(probeResult('unreachable', 'tor', startedAt, error.message)))
    socket.once('connect', () => socket.write(Buffer.from([0x05, 0x01, 0x00])))
    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk])
      if (stage === 0 && buffer.length >= 2) {
        if (buffer[0] !== 0x05 || buffer[1] !== 0x00) return finish(probeResult('blocked', 'tor', startedAt, 'The configured proxy rejected SOCKS5.'))
        buffer = buffer.subarray(2)
        const domain = Buffer.from(host, 'ascii')
        if (!domain.length || domain.length > 253) return finish(probeResult('blocked', 'tor', startedAt, 'The controlled TCP hostname was invalid.'))
        socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, domain.length]), domain, Buffer.from([(port >> 8) & 0xff, port & 0xff])]))
        stage = 1
      }
      if (stage === 1 && buffer.length >= 4) {
        if (buffer[0] !== 0x05 || buffer[1] !== 0x00) return finish(probeResult('unreachable', 'tor', startedAt, `Tor SOCKS CONNECT returned status ${buffer[1]}.`))
        return finish(probeResult('reachable', 'tor', startedAt, 'The controlled TCP connection completed through Tor SOCKS5 with proxy-side hostname handling.'))
      }
    })
  })
}

async function directDnsProbe(host = 'example.com', timeoutMs = 7000) {
  const startedAt = Date.now()
  let timer
  try {
    const result = await Promise.race([
      dnsPromises.lookup(host, { all: true, verbatim: true }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('The controlled DNS lookup timed out.')), timeoutMs) }),
    ])
    return probeResult(result.length ? 'reachable' : 'unreachable', 'direct', startedAt, result.length ? 'The operating-system resolver completed a direct DNS lookup.' : 'The operating-system resolver returned no addresses.', { answerCount: Math.min(16, result.length) })
  } catch (error) {
    return probeResult('unreachable', 'direct', startedAt, error.message)
  } finally {
    clearTimeout(timer)
  }
}

function encodeDnsQuery(host) {
  const labels = String(host || '').toLowerCase().split('.').filter(Boolean)
  if (!labels.length || labels.some(label => label.length > 63 || !/^[a-z0-9-]+$/.test(label))) throw new Error('The controlled DNS hostname is invalid')
  const id = randomBytes(2)
  const parts = [id, Buffer.from([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])]
  for (const label of labels) {
    const bytes = Buffer.from(label, 'ascii')
    parts.push(Buffer.from([bytes.length]), bytes)
  }
  parts.push(Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01]))
  return { id: id.readUInt16BE(0), packet: Buffer.concat(parts) }
}

function resolverTarget() {
  const servers = dns.getServers().map(value => String(value || '').replace(/^\[|\]$/g, '')).filter(Boolean)
  const ipv4 = servers.find(net.isIPv4)
  if (ipv4) return { host: ipv4, family: 'udp4' }
  const ipv6 = servers.find(net.isIPv6)
  if (ipv6) return { host: ipv6, family: 'udp6' }
  return { host: '1.1.1.1', family: 'udp4' }
}

function directUdpProbe(host = 'example.com', timeoutMs = 5000) {
  const startedAt = Date.now()
  const target = resolverTarget()
  return new Promise(resolve => {
    let query
    try { query = encodeDnsQuery(host) } catch (error) { return resolve(probeResult('unreachable', 'direct', startedAt, error.message)) }
    const socket = dgram.createSocket(target.family)
    let settled = false
    const finish = result => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      query.packet.fill(0)
      try { socket.close() } catch {}
      resolve(result)
    }
    const timer = setTimeout(() => finish(probeResult('unreachable', 'direct', startedAt, 'The controlled UDP DNS probe timed out.')), timeoutMs)
    socket.once('error', error => finish(probeResult('unreachable', 'direct', startedAt, error.message)))
    socket.once('message', message => {
      const matching = message.length >= 2 && message.readUInt16BE(0) === query.id
      finish(probeResult(matching ? 'reachable' : 'unreachable', 'direct', startedAt, matching ? 'A controlled UDP DNS response returned through the active direct or own-VPN route.' : 'A UDP response returned with an unexpected transaction identifier.'))
    })
    socket.send(query.packet, 53, target.host, error => { if (error) finish(probeResult('unreachable', 'direct', startedAt, error.message)) })
  })
}

function blockedProbe(kind, mode) {
  return {
    status: 'blocked',
    route: mode,
    latencyMs: 0,
    detail: `${kind.toUpperCase()} was rejected before a network socket was created by the ${mode} policy.`,
  }
}

async function safeProbe(factory, route, kind) {
  const startedAt = Date.now()
  try {
    const value = await factory()
    if (value && typeof value === 'object' && typeof value.status === 'string') return value
    return probeResult('unreachable', route, startedAt, `The controlled ${kind.toUpperCase()} probe returned no status result.`)
  } catch (error) {
    return probeResult('unreachable', route, startedAt, error?.message || `The controlled ${kind.toUpperCase()} probe failed.`)
  }
}

function sanitizeRoute(value = {}) {
  const at = Math.max(0, Number(value.at || value.verifiedAt || 0))
  const success = value.success !== false
  return {
    channel: value.channel === 'media' ? 'media' : 'chat',
    transport: normalizeTransport(value.transport),
    throughTor: Boolean(value.throughTor),
    peer: boundedText(value.peer, 96),
    relay: safeRelayLabel(value.relay),
    latencyMs: Math.round(boundedNumber(value.latencyMs, 0, 300_000, 0)),
    verifiedAt: at,
    lastSuccessfulAt: Math.max(0, Number(value.lastSuccessfulAt || (success ? at : 0))),
    success,
    failoverReason: boundedText(value.failoverReason || value.reason, 240),
  }
}

function emptyState() {
  return {
    version: 1,
    updatedAt: 0,
    networkMode: 'paused',
    activeTransport: 'paused',
    trafficThroughTor: false,
    udpEnabled: false,
    coverTrafficProfile: 'maximum',
    directExposureWarning: false,
    onionService: { configured: false, active: false, onionAddress: '', lastCheckedAt: 0, detail: 'Not checked' },
    relayReachability: [],
    dht: { enabled: false, available: false, latencyMs: 0, lastCheckedAt: 0, detail: 'Not checked' },
    chatRoute: sanitizeRoute({ channel: 'chat', transport: 'paused' }),
    mediaRoute: sanitizeRoute({ channel: 'media', transport: 'paused' }),
    leakTest: { running: false, status: 'never', policyCompliant: false, lastRunAt: 0, nextRunAt: 0, tcp: null, dns: null, udp: null, summary: 'Not run' },
    continuousLeakTest: true,
    intervalMs: 300_000,
    routeHistory: [],
  }
}

export class NetworkPrivacyMonitor {
  constructor(options = {}) {
    this.options = options
    this.stateValue = emptyState()
    this.timer = null
    this.running = false
    this.refreshing = null
    this.relayCursor = 0
    this.probes = {
      directTcp: options.probes?.directTcp || directTcpProbe,
      torTcp: options.probes?.torTcp || torTcpProbe,
      directDns: options.probes?.directDns || directDnsProbe,
      torDns: options.probes?.torDns || (async value => {
        const startedAt = Date.now()
        try {
          const result = await options.torSocksProbe?.(value.socksHost, value.socksPort)
          return probeResult(result?.ok ? 'reachable' : 'unreachable', 'tor', startedAt, result?.detail || 'Tor proxy-side hostname resolution completed.', { latencyMs: Number(result?.latencyMs || Date.now() - startedAt) })
        } catch (error) {
          return probeResult('unreachable', 'tor', startedAt, error.message)
        }
      }),
      directUdp: options.probes?.directUdp || directUdpProbe,
    }
  }

  state() {
    return structuredClone(this.stateValue)
  }

  diagnosticState() {
    const route = value => ({
      channel: value.channel,
      transport: value.transport,
      throughTor: value.throughTor,
      latencyMs: value.latencyMs,
      verifiedAt: value.verifiedAt,
      lastSuccessfulAt: value.lastSuccessfulAt,
      success: value.success,
      failoverRecorded: Boolean(value.failoverReason),
    })
    return {
      version: this.stateValue.version,
      updatedAt: this.stateValue.updatedAt,
      networkMode: this.stateValue.networkMode,
      activeTransport: this.stateValue.activeTransport,
      trafficThroughTor: this.stateValue.trafficThroughTor,
      udpEnabled: this.stateValue.udpEnabled,
      coverTrafficProfile: this.stateValue.coverTrafficProfile,
      directExposureWarning: this.stateValue.directExposureWarning,
      onionService: {
        configured: this.stateValue.onionService.configured,
        active: this.stateValue.onionService.active,
        lastCheckedAt: this.stateValue.onionService.lastCheckedAt,
      },
      relayReachability: this.stateValue.relayReachability.map(value => ({
        kind: value.kind,
        reachable: value.reachable,
        latencyMs: value.latencyMs,
        lastCheckedAt: value.lastCheckedAt,
        lastSuccessfulAt: value.lastSuccessfulAt,
        throughTor: value.throughTor,
      })),
      dht: structuredClone(this.stateValue.dht),
      chatRoute: route(this.stateValue.chatRoute),
      mediaRoute: route(this.stateValue.mediaRoute),
      leakTest: structuredClone(this.stateValue.leakTest),
      continuousLeakTest: this.stateValue.continuousLeakTest,
      intervalMs: this.stateValue.intervalMs,
      routeHistory: this.stateValue.routeHistory.slice(-16).map(route),
    }
  }

  emit() {
    this.stateValue.updatedAt = Date.now()
    this.options.onUpdate?.(this.state())
  }

  async preferences() {
    const value = await this.options.preferencesProvider?.()
    return value && typeof value === 'object' ? value : {}
  }

  async start() {
    if (this.running) return this.state()
    this.running = true
    await this.refresh({ runLeakTest: true })
    this.schedule()
    return this.state()
  }

  stop() {
    this.running = false
    clearTimeout(this.timer)
    this.timer = null
  }

  schedule() {
    clearTimeout(this.timer)
    if (!this.running || !this.stateValue.continuousLeakTest) return
    const wait = Math.max(minimumIntervalMs, this.stateValue.intervalMs)
    this.stateValue.leakTest.nextRunAt = Date.now() + wait
    this.timer = setTimeout(() => {
      this.timer = null
      void this.refresh({ runLeakTest: true }).finally(() => this.schedule())
    }, wait)
    this.timer.unref?.()
  }

  async configure(value = {}) {
    const enabled = value.enabled !== false
    const intervalMs = Math.round(boundedNumber(value.intervalMs, minimumIntervalMs, maximumIntervalMs, 300_000))
    this.stateValue.continuousLeakTest = enabled
    this.stateValue.intervalMs = intervalMs
    this.schedule()
    this.emit()
    return this.state()
  }

  noteRoute(value = {}) {
    const channel = value.channel === 'media' ? 'media' : 'chat'
    const previous = channel === 'media' ? this.stateValue.mediaRoute : this.stateValue.chatRoute
    const at = value.at || Date.now()
    const route = sanitizeRoute({
      ...value,
      channel,
      at,
      lastSuccessfulAt: value.success === false ? previous.lastSuccessfulAt : value.lastSuccessfulAt || at,
    })
    if (route.channel === 'media') this.stateValue.mediaRoute = route
    else this.stateValue.chatRoute = route
    this.stateValue.routeHistory.push(route)
    if (this.stateValue.routeHistory.length > maximumHistory) this.stateValue.routeHistory.splice(0, this.stateValue.routeHistory.length - maximumHistory)
    this.updateDerived()
    this.emit()
    return route
  }

  noteRelay(value = {}) {
    const label = safeRelayLabel(value.relay || value.url)
    if (!label) return
    const kind = value.kind === 'media' || value.kind === 'media-relay' ? 'media' : 'nostr'
    const index = this.stateValue.relayReachability.findIndex(item => item.relay === label && item.kind === kind)
    const previous = index >= 0 ? this.stateValue.relayReachability[index] : null
    const hasLastCheckedAt = Object.prototype.hasOwnProperty.call(value, 'lastCheckedAt')
    const entry = {
      relay: label,
      kind,
      reachable: value.reachable === true,
      latencyMs: Math.round(boundedNumber(value.latencyMs, 0, 300_000, 0)),
      lastCheckedAt: Math.max(0, Number(hasLastCheckedAt ? value.lastCheckedAt : Date.now())),
      lastSuccessfulAt: value.reachable === true
        ? Math.max(0, Number(value.lastSuccessfulAt || Date.now()))
        : Math.max(0, Number(value.lastSuccessfulAt || previous?.lastSuccessfulAt || 0)),
      throughTor: Boolean(value.throughTor),
      detail: boundedText(value.detail || value.error, 240),
    }
    if (index >= 0) this.stateValue.relayReachability[index] = { ...this.stateValue.relayReachability[index], ...entry }
    else this.stateValue.relayReachability.push(entry)
    this.stateValue.relayReachability = this.stateValue.relayReachability.sort((left, right) => left.kind.localeCompare(right.kind) || left.relay.localeCompare(right.relay)).slice(0, maximumRelays)
    this.emit()
  }

  noteDht(value = {}) {
    const available = value.available === true || value.ok === true
    this.stateValue.dht = {
      enabled: this.stateValue.networkMode === 'direct',
      available,
      latencyMs: Math.round(boundedNumber(value.latencyMs, 0, 300_000, 0)),
      lastCheckedAt: Math.max(0, Number(value.lastCheckedAt || Date.now())),
      detail: boundedText(value.detail || value.error, 240),
    }
    this.emit()
  }

  updateDerived() {
    const mode = this.stateValue.networkMode
    const now = Date.now()
    const recentMedia = this.stateValue.mediaRoute.success && now - this.stateValue.mediaRoute.verifiedAt <= staleRouteMs
    const recentChat = this.stateValue.chatRoute.success && now - this.stateValue.chatRoute.verifiedAt <= staleRouteMs
    this.stateValue.activeTransport = mode === 'paused' ? 'paused' : recentMedia ? this.stateValue.mediaRoute.transport : recentChat ? this.stateValue.chatRoute.transport : 'unknown'
    this.stateValue.trafficThroughTor = mode === 'tor'
    this.stateValue.udpEnabled = mode === 'direct'
    this.stateValue.directExposureWarning = mode === 'direct'
  }

  async refresh(options = {}) {
    if (this.refreshing) return await this.refreshing
    this.refreshing = this.refreshInternal(options).finally(() => { this.refreshing = null })
    return await this.refreshing
  }

  async refreshInternal(options = {}) {
    const preferences = await this.preferences()
    const mode = modeOf(preferences)
    this.stateValue.networkMode = mode
    this.stateValue.coverTrafficProfile = ['off', 'balanced', 'maximum', 'constant', 'high-privacy'].includes(preferences.trafficCamouflage) ? preferences.trafficCamouflage : 'maximum'
    this.stateValue.continuousLeakTest = preferences.networkPrivacyContinuousTest !== false
    this.stateValue.intervalMs = Math.round(boundedNumber(preferences.networkPrivacyTestIntervalSeconds, 60, 3600, 300) * 1000)
    this.updateDerived()

    try {
      const onion = await this.options.onionStatusProvider?.(preferences)
      this.stateValue.onionService = {
        configured: Boolean(onion?.configured),
        active: Boolean(onion?.active),
        onionAddress: boundedText(onion?.onionAddress, 80),
        lastCheckedAt: Date.now(),
        detail: boundedText(onion?.error || (onion?.active ? 'Onion service is published and the local gateway is listening.' : onion?.configured ? 'Onion service is configured but not currently active.' : 'No managed onion service is configured.'), 260),
      }
    } catch (error) {
      this.stateValue.onionService = { ...this.stateValue.onionService, active: false, lastCheckedAt: Date.now(), detail: boundedText(error.message, 260) }
    }

    await this.refreshRelays(preferences, mode)
    await this.refreshDht(preferences, mode)
    if (options.runLeakTest) await this.runLeakTest(preferences)
    this.updateDerived()
    this.emit()
    return this.state()
  }

  async refreshRelays(preferences, mode) {
    const nostrRelays = [...new Set((Array.isArray(preferences.nostrRelays) ? preferences.nostrRelays : []).map(safeRelayLabel).filter(Boolean))].slice(0, 8)
    for (const relay of nostrRelays) {
      const known = this.stateValue.relayReachability.some(item => item.relay === relay && item.kind === 'nostr')
      if (!known) this.noteRelay({ relay, kind: 'nostr', reachable: false, lastCheckedAt: 0, detail: 'Awaiting the next scheduled relay probe.' })
    }
    if (nostrRelays.length) {
      const relay = nostrRelays[this.relayCursor % nostrRelays.length]
      this.relayCursor += 1
      if (mode === 'paused') {
        this.noteRelay({ relay, kind: 'nostr', reachable: false, detail: 'Not probed while networking is paused.' })
      } else {
        const startedAt = Date.now()
        try {
          const result = await this.options.nostrProbe?.(relay)
          this.noteRelay({ relay, kind: 'nostr', reachable: Boolean(result?.ok), latencyMs: Number(result?.latencyMs || Date.now() - startedAt), throughTor: mode === 'tor', detail: result?.detail || 'Nostr relay responded.' })
        } catch (error) {
          this.noteRelay({ relay, kind: 'nostr', reachable: false, latencyMs: Date.now() - startedAt, throughTor: mode === 'tor', detail: error.message })
        }
      }
    }
    const media = await this.options.mediaRelayStatusProvider?.()
    const configured = Array.isArray(media?.configured) ? media.configured.slice(0, 4) : []
    const connected = new Set(Array.isArray(media?.connected) ? media.connected : [])
    for (const relay of configured) this.noteRelay({ relay, kind: 'media', reachable: connected.has(relay), throughTor: mode === 'tor', detail: connected.has(relay) ? 'Connected to the encrypted media relay.' : boundedText(media?.lastError || 'Configured but not connected.', 240) })
  }

  async refreshDht(preferences, mode) {
    if (mode !== 'direct') {
      this.stateValue.dht = { enabled: false, available: false, latencyMs: 0, lastCheckedAt: Date.now(), detail: mode === 'tor' ? 'Disabled because Mainline DHT requires UDP, which Tor cannot carry.' : 'Disabled while networking is paused.' }
      return
    }
    if (!preferences.magnetDht) {
      this.stateValue.dht = { enabled: true, available: false, latencyMs: 0, lastCheckedAt: Date.now(), detail: 'No local Magnet DHT capability is configured.' }
      return
    }
    const startedAt = Date.now()
    try {
      const result = await this.options.dhtProbe?.(preferences.magnetDht)
      this.stateValue.dht = { enabled: true, available: Boolean(result?.ok), latencyMs: Math.round(Number(result?.latencyMs || Date.now() - startedAt)), lastCheckedAt: Date.now(), detail: boundedText(result?.detail || 'Mainline DHT bootstrap responded.', 240) }
    } catch (error) {
      this.stateValue.dht = { enabled: true, available: false, latencyMs: Date.now() - startedAt, lastCheckedAt: Date.now(), detail: boundedText(error.message, 240) }
    }
  }

  async runLeakTest(preferencesValue) {
    const preferences = preferencesValue || await this.preferences()
    const mode = modeOf(preferences)
    if (this.stateValue.leakTest.running) return this.stateValue.leakTest
    this.stateValue.leakTest = { ...this.stateValue.leakTest, running: true, status: 'running', summary: 'Controlled probes are running.' }
    this.emit()
    let tcp
    let dnsResult
    let udp
    if (mode === 'paused') {
      tcp = blockedProbe('tcp', mode)
      dnsResult = blockedProbe('dns', mode)
      udp = blockedProbe('udp', mode)
    } else if (mode === 'tor') {
      ;[tcp, dnsResult] = await Promise.all([
        safeProbe(() => this.probes.torTcp({ socksHost: preferences.torSocksHost, socksPort: preferences.torSocksPort, host: 'example.com', port: 443 }), 'tor', 'tcp'),
        safeProbe(() => this.probes.torDns({ socksHost: preferences.torSocksHost, socksPort: preferences.torSocksPort }), 'tor', 'dns'),
      ])
      udp = blockedProbe('udp', mode)
    } else {
      ;[tcp, dnsResult, udp] = await Promise.all([
        safeProbe(() => this.probes.directTcp('example.com', 443, 7000), 'direct', 'tcp'),
        safeProbe(() => this.probes.directDns('example.com', 7000), 'direct', 'dns'),
        safeProbe(() => this.probes.directUdp('example.com', 5000), 'direct', 'udp'),
      ])
    }
    const policyCompliant = mode === 'paused'
      ? [tcp, dnsResult, udp].every(item => item.status === 'blocked')
      : mode === 'tor'
        ? tcp.route === 'tor' && tcp.status === 'reachable' && dnsResult.route === 'tor' && dnsResult.status === 'reachable' && udp.status === 'blocked'
        : [tcp, dnsResult, udp].every(item => item.route === 'direct' && item.status !== 'blocked')
    const connectivityWarning = mode === 'direct' && [tcp, dnsResult, udp].some(item => item.status !== 'reachable')
    const lastRunAt = Date.now()
    this.stateValue.leakTest = {
      running: false,
      status: policyCompliant ? connectivityWarning ? 'warning' : 'passed' : 'failed',
      policyCompliant,
      lastRunAt,
      nextRunAt: this.stateValue.continuousLeakTest ? lastRunAt + this.stateValue.intervalMs : 0,
      tcp,
      dns: dnsResult,
      udp,
      summary: policyCompliant
        ? mode === 'tor'
          ? 'TCP and DNS used Tor; UDP was blocked before socket creation.'
          : mode === 'paused'
            ? 'TCP, DNS, and UDP were blocked before socket creation.'
            : connectivityWarning
              ? 'Direct-route policy was obeyed, but one or more controlled probes could not reach the network.'
              : 'TCP, DNS, and UDP used the explicitly enabled direct or own-VPN route.'
        : 'The controlled probes did not match the selected network policy.',
    }
    await this.options.onDiagnostic?.('network_privacy_leak_test', { mode, status: this.stateValue.leakTest.status, policyCompliant, tcp: tcp.status, dns: dnsResult.status, udp: udp.status })
    this.emit()
    return structuredClone(this.stateValue.leakTest)
  }
}

export const networkPrivacyConstants = Object.freeze({
  minimumIntervalMs,
  maximumIntervalMs,
  staleRouteMs,
  maximumRelays,
})
