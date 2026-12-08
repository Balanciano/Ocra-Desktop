const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const transferEvents = new Map()

export function safeTransferId(value) {
  const id = String(value || '')
  return uuidPattern.test(id) ? id.toLowerCase() : ''
}

export function safeTransferError(value) {
  const message = String(value?.message || value || 'Unknown error')
  return message
    .replace(/(?:[A-Za-z]:\\|\\\\|\/(?:home|Users|var|tmp|mnt)\/)[^\s"'<>]+/gi, '[path]')
    .replace(/\b[a-z2-7]{56}\.onion\b/gi, '[onion-address]')
    .replace(/\b[0-9a-f]{64,}\b/gi, '[secret-or-hash]')
    .replace(/\b[A-Za-z0-9+/_=-]{80,}\b/g, '[token]')
    .slice(0, 320)
}

export function safeTransferBytes(value) {
  const count = Number(value)
  return Number.isSafeInteger(count) && count >= 0 ? count : 0
}

export function createTransferEventObserver(record, options = {}) {
  const clock = options.clock || (() => Date.now())
  const interval = options.intervalMs || 10000
  const block = options.blockBytes || 1024 * 1024
  const records = options.records || transferEvents
  function mark(kind, details = {}) {
    const id = safeTransferId(details.transferId)
    if (!id) return false
    const data = { transferId: id, side: details.sending === true ? 'sender' : details.sending === false ? 'receiver' : 'unknown', ...(details.nativeSessionId ? { session: 'pooled' } : { session: 'primary' }) }
    if (details.transport) data.transport = ['tor-onion-tcp', 'direct-webrtc', 'unknown'].includes(details.transport) ? details.transport : 'unknown'
    if (details.stage) data.stage = String(details.stage).slice(0, 64)
    if (details.result) data.result = String(details.result).slice(0, 48)
    if (details.size !== undefined) data.size = safeTransferBytes(details.size)
    if (details.completed !== undefined) data.completed = safeTransferBytes(details.completed)
    if (details.total !== undefined) data.total = safeTransferBytes(details.total)
    if (details.wireBytes !== undefined) data.wireBytes = safeTransferBytes(details.wireBytes)
    if (details.verified !== undefined) data.verified = Boolean(details.verified)
    if (details.paused !== undefined) data.paused = Boolean(details.paused)
    if (details.detail) data.detail = safeTransferError(details.detail)
    record(`file_transfer_${kind}`, data)
    return true
  }
  function observe(name, payload = {}) {
    if (!payload || typeof payload !== 'object') return false
    const id = safeTransferId(payload.transferId)
    if (!id) return false
    const now = clock()
    const side = payload.sending === true ? 'sender' : payload.sending === false ? 'receiver' : 'receiver'
    const key = `${id}:${side}`
    const previous = records.get(key) || { lastProgressAt: 0, lastCompleted: 0, lastState: '', lastSeenAt: 0 }
    const common = { transferId: id, sending: payload.sending, nativeSessionId: payload.nativeSessionId }
    if (name === 'incomingFile') {
      mark('incoming_offer', { ...common, sending: false, size: payload.size, stage: 'offer_received' })
    } else if (name === 'transferState') {
      const state = `${Boolean(payload.paused)}:${String(payload.detail || '')}`
      if (state !== previous.lastState) mark('state', { ...common, paused: payload.paused, detail: payload.detail, stage: payload.paused ? 'paused' : 'peer_response' })
      previous.lastState = state
    } else if (name === 'transferProgress') {
      const completed = safeTransferBytes(payload.completed)
      const first = previous.lastProgressAt === 0
      if (first || completed < previous.lastCompleted || completed - previous.lastCompleted >= block || now - previous.lastProgressAt >= interval || (payload.total && completed === safeTransferBytes(payload.total))) {
        mark('progress', { ...common, completed, total: payload.total, wireBytes: payload.wireBytes, stage: completed ? 'pieces_acked_or_received' : 'waiting_for_first_piece' })
        previous.lastProgressAt = now
        previous.lastCompleted = completed
      }
    } else if (name === 'transferFinished') {
      mark('finished', { ...common, verified: payload.verified, result: payload.verified ? 'verified' : 'failed', detail: payload.detail, stage: payload.verified ? 'sha256_verified' : 'transfer_failed' })
      records.delete(key)
      return true
    } else return false
    previous.lastSeenAt = now
    records.set(key, previous)
    if (records.size > 256) records.delete(records.keys().next().value)
    return true
  }
  return { mark, observe }
}

export function summarizeTransferTrace(events, now = Date.now()) {
  const transfers = new Map()
  for (const event of events || []) {
    if (!String(event?.kind || '').startsWith('file_transfer_')) continue
    const id = safeTransferId(event?.details?.transferId)
    if (!id) continue
    const current = transfers.get(id) || { transferId: id, stages: [], lastAt: '', status: 'Unknown' }
    current.stages.push({ timestamp: event.timestamp || '', event: event.kind.replace('file_transfer_', ''), ...event.details })
    current.lastAt = event.timestamp || current.lastAt
    current.status = event.kind === 'file_transfer_finished' ? (event.details?.verified ? 'Verified' : 'Failed') : (event.details?.stage || event.kind.replace('file_transfer_', ''))
    transfers.set(id, current)
  }
  return [...transfers.values()].map(item => {
    const last = item.stages.at(-1)
    const elapsed = Date.parse(item.lastAt)
    const stalled = item.status !== 'Verified' && item.status !== 'Failed' && Number.isFinite(elapsed) && now - elapsed > 30000
    const stageNames = new Set(item.stages.map(stage => stage.event))
    let diagnosis = ''
    if (item.status === 'Failed') diagnosis = last?.detail || 'Native transfer reported failure. Inspect the preceding stages.'
    else if (stalled && !stageNames.has('incoming_offer') && last?.side === 'sender' && !stageNames.has('state')) diagnosis = 'Offer was issued but no acceptance was seen. Check the receiving client for an incoming offer.'
    else if (stalled && stageNames.has('incoming_offer') && !stageNames.has('command_completed')) diagnosis = 'Receiver saw an offer; check whether Accept was clicked and accepted by the native backend.'
    else if (stalled && !stageNames.has('progress')) diagnosis = 'No encrypted piece progress for 30 seconds. Check native session and sender/receiver transport.'
    else if (stalled) diagnosis = 'Piece progress stopped for 30 seconds. Inspect the last acknowledged byte counts and peer logs.'
    return { ...item, stalled, diagnosis, stages: item.stages.slice(-80) }
  }).sort((a, b) => String(b.lastAt).localeCompare(String(a.lastAt))).slice(0, 30)
}
