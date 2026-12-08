import React, { useCallback, useEffect, useMemo, useState } from 'react'

const labels = {
  command_started: 'Native request started',
  command_completed: 'Native request accepted',
  command_failed: 'Native request rejected',
  incoming_offer: 'Offer reached this client',
  receiver_accept_required: 'Waiting for you to accept the incoming file',
  state: 'Peer state or approval changed',
  progress: 'Encrypted file bytes progressed',
  finished: 'Transfer completed or failed'
}

function formatEvent(event) {
  const detail = event.details || {}
  const name = String(event.kind || '').replace(/^file_transfer_/, '')
  const parts = [labels[name] || name]
  if (detail.side) parts.push(detail.side)
  if (detail.transport) parts.push(detail.transport)
  if (detail.stage) parts.push(`stage: ${detail.stage}`)
  if (detail.completed !== undefined) parts.push(`${detail.completed}/${detail.total || '?'} bytes`)
  if (detail.verified !== undefined) parts.push(detail.verified ? 'SHA-256 verified' : 'verification or transfer failed')
  if (detail.paused) parts.push('paused')
  if (detail.detail) parts.push(detail.detail)
  return parts.join(' · ')
}

function explain(item, events, now) {
  const record = events.filter(event => event.details?.transferId === item.id)
  const last = record.at(-1)
  const lastTime = Date.parse(last?.timestamp || '')
  const stale = ['offered', 'waiting', 'active', 'transferring', 'offering'].includes(item.status) && (!Number.isFinite(lastTime) || now - lastTime > 30000)
  if (item.status === 'failed' || item.status === 'peer-mismatch') return item.error || item.detail || 'The transfer failed. Check the request and native events below.'
  if (item.status === 'queued') return 'Queued locally. The sender needs a verified connection to the original peer before it calls the native file sender.'
  if (item.status === 'hashing') return 'Inspecting the local source and computing its SHA-256. If this does not finish, check file access and disk health.'
  if (item.status === 'offering' && stale) return 'The native file offer did not finish. Look for command_failed, policy denial, or backend timeout.'
  if (stale && !item.sending && item.status === 'offered') return 'This file reached your client and requires approval. Press Accept file above to begin delivery.'
  if (stale && !record.some(entry => entry.kind === 'file_transfer_incoming_offer') && !record.some(entry => entry.kind === 'file_transfer_state')) return 'No peer response for 30 seconds. Export diagnostics from both clients and compare this transfer ID.'
  if (stale && !record.some(entry => entry.kind === 'file_transfer_progress')) return 'No encrypted chunk progress for 30 seconds. Check whether the peer accepted and which transport is active.'
  if (stale) return 'File progress stopped for more than 30 seconds. Compare last byte counts on each side.'
  return item.detail || item.error || 'Trace is being collected while the transfer runs.'
}

export default function FileTransferDebugging({ items }) {
  const [events, setEvents] = useState([])
  const [networkMode, setNetworkMode] = useState('unknown')
  const [error, setError] = useState('')
  const [exportState, setExportState] = useState('')
  const [expanded, setExpanded] = useState(false)
  const [now, setNow] = useState(Date.now())
  const refresh = useCallback(async () => {
    try {
      const result = await window.gpq.diagnosticsSummary()
      setEvents((result.events || []).filter(entry => entry.kind?.startsWith('file_transfer_')).slice(-140))
      setNetworkMode(result.networkMode || 'unknown')
      setError('')
      setNow(Date.now())
    } catch (failure) {
      setError(String(failure?.message || failure))
    }
  }, [])
  useEffect(() => {
    if (!expanded) return;
    void refresh()
    const timer = setInterval(() => void refresh(), 3000)
    return () => clearInterval(timer)
  }, [refresh, expanded])
  const sessions = useMemo(() => {
    const ids = [...new Set([...items.map(item => item.id), ...events.map(event => event.details?.transferId)])].filter(Boolean)
    return ids.map(id => ({
      id,
      item: items.find(item => item.id === id),
      events: events.filter(event => event.details?.transferId === id)
    })).sort((a, b) => (b.events.at(-1)?.timestamp || '').localeCompare(a.events.at(-1)?.timestamp || '')).slice(0, 12)
  }, [events, items])
  const exportReport = async () => {
    try {
      const result = await window.gpq.exportDiagnostics()
      setExportState(result ? 'Report saved. Repeat on the other client and compare the transfer IDs.' : 'Export canceled.')
    } catch (failure) {
      setExportState(`Export failed: ${failure?.message || String(failure)}`)
    }
  }
  return <section className="transfer-debug-panel" aria-label="File transfer debugging">
    <div className="transfer-debug-heading">
      <div>
        <h2>Transfer diagnostics</h2>
        {expanded && <p>Native sender and receiver trace · Mode: {networkMode} · Refreshes every 3 seconds</p>}
      </div>
      <div className="heading-actions">
        {expanded && <button onClick={() => void refresh()}>Refresh trace</button>}
        {expanded && <button onClick={() => void exportReport()}>Export diagnostic report</button>}
        <button aria-expanded={expanded} onClick={() => setExpanded(value => !value)}>{expanded ? 'Hide diagnostics' : 'Show diagnostics'}</button>
      </div>
    </div>
    {expanded && <p>Send a small text file and check the stages below on both clients. Export a report from each client immediately after the failure. Reports exclude file contents, cryptographic keys and full paths. Review reports before sharing.</p>}
    {error && <p role="alert">Diagnostics could not load: {error}</p>}
    {exportState && <p role="status">{exportState}</p>}
    {expanded && <div className="transfer-debug-list">
      {sessions.length ? sessions.map(session => <article key={session.id} className="transfer-debug-entry">
        <strong>Transfer ID: <code>{session.id}</code></strong>
        <p>Status: {session.item?.status || session.events.at(-1)?.details?.stage || 'Native trace only'}</p>
        {session.item && <p>{explain(session.item, session.events, now)}</p>}
        {!session.events.length && <p>No native transfer events for this file. It may still be queued, or the request may have failed before reaching the native backend.</p>}
        {session.events.length > 0 && <ol>
          {session.events.slice(-24).map((event, index) => <li key={`${event.timestamp}-${index}`}><time>{new Date(event.timestamp).toLocaleTimeString()}</time> — {formatEvent(event)}</li>)}
        </ol>}
      </article>) : <p>No native file-transfer trace yet. Add a file to the queue, connect the peer, and retry.</p>}
    </div>}
  </section>
}
