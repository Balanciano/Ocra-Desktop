import React, { useEffect, useState } from 'react'
import FileTransferDebugging from './FileTransferDebugging.jsx'

export default function FilesView({ scope }) {
  const {
    Empty,
    TransferCard,
    acceptFile,
    rejectFile,
    messages,
    chooseFile,
    defender,
    pauseTransfer,
    prefs,
    retryTransfer,
    scanTransfer,
    transferQueue,
    transfers,
    ready,
  } = scope
  const queueStatuses = new Set(['queued', 'hashing', 'offering', 'failed', 'peer-mismatch'])
  const activeItems = new Map(transfers.map(item => [item.id, item]))
  for (const item of transferQueue) {
    const previous = activeItems.get(item.id)
    if (!previous || queueStatuses.has(item.status)) activeItems.set(item.id, { ...previous, ...item, detail: item.error || previous?.detail || '' })
  }
  const visibleTransfers = [...activeItems.values()]
  const pendingIncoming = visibleTransfers.filter(item => !item.sending && (item.status || item.state) === 'offered')
  const history = visibleTransfers.filter(item => !pendingIncoming.includes(item))
  const [pendingActions, setPendingActions] = useState({})
  const [now, setNow] = useState(Date.now())
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 2000); return () => clearInterval(timer) }, [])
  const incomingMessage = item => messages.find(message => message.kind === 'fileOffer' && message.direction === 'incoming' && message.transferId === item.id) || {
    id: `file-${item.id}`,
    transferId: item.id,
    name: item.fileName || item.name,
    size: item.total || item.size,
    transferKind: item.kind || 'file',
    nativeSessionId: item.nativeSessionId || '',
    peerFingerprint: item.peerFingerprint || '',
    direction: 'incoming'
  }
  const respond = async (item, accept) => {
    if (pendingActions[item.id]) return
    setPendingActions(previous => ({ ...previous, [item.id]: accept ? 'accept' : 'decline' }))
    try { await (accept ? acceptFile : rejectFile)(incomingMessage(item)) }
    finally { setPendingActions(previous => { const next = { ...previous }; delete next[item.id]; return next }) }
  }
  return <section className="page files-page">
      <div className="page-heading">
        <div>
          <h1>Files</h1>
          <p>
            Send and receive files over your verified connection.
          </p>
        </div>
        <button className="primary" onClick={chooseFile} disabled={!ready} title={!ready ? 'Connect and verify a peer before adding a file' : undefined}>
          Add file to queue
        </button>
      </div>
      <div className="queue-summary">
        <article>
          <span>Queued</span>
          <strong>
            {
              transferQueue.filter((item) =>
                ['queued', 'hashing', 'offering'].includes(item.status),
              ).length
            }
          </strong>
        </article>
        <article>
          <span>Active</span>
          <strong>
            {
              transfers.filter((item) =>
                [
                  'transferring',
                  'active',
                  'paused',
                  'waiting',
                  'offered',
                ].includes(item.status),
              ).length
            }
          </strong>
        </article>
        <article>
          <span>Saved</span>
          <strong>
            {transfers.filter((item) => item.path && item.verified).length}
          </strong>
        </article>
        <article>
          <span>Upload limit</span>
          <strong>
            {prefs.uploadLimitKbps
              ? `${prefs.uploadLimitKbps} Kbit/s`
              : 'Unlimited'}
          </strong>
        </article>
      </div>
      {pendingIncoming.length > 0 && <section className="incoming-transfer-offers" aria-label="Incoming files waiting for acceptance">
        <h2>Incoming files waiting for your approval ({pendingIncoming.length})</h2>
        <p>Choose which files to receive. Transfers begin after you accept.</p>
        {pendingIncoming.map(item => <article className="incoming-file-offer" key={item.id}>
          <div className="incoming-offer-copy">
            <strong>{item.fileName || item.name || 'Incoming file'}</strong>
            <small>{Number(item.total || item.size || 0).toLocaleString()} bytes</small>
            <details><summary>Transfer details</summary><code>{item.id}</code></details>
          </div>
          <div className="incoming-offer-actions" aria-busy={Boolean(pendingActions[item.id])}>
            <button className="primary" type="button" disabled={Boolean(pendingActions[item.id]) || !ready} onClick={() => void respond(item, true)}>{pendingActions[item.id] === 'accept' ? 'Accepting…' : 'Accept file'}</button>
            <button type="button" disabled={Boolean(pendingActions[item.id]) || !ready} onClick={() => void respond(item, false)}>{pendingActions[item.id] === 'decline' ? 'Declining…' : 'Decline'}</button>
          </div>
        </article>)}
      </section>}
      <div className="transfer-list">
        {history.length ? (
          history.map((item) => (
            <TransferCard
              key={item.id}
              item={item}
              now={now}
              onPause={pauseTransfer}
              onRetry={retryTransfer}
              onShow={(item) => window.gpq.showItem(item.path)}
              onScan={scanTransfer}
              defenderAvailable={defender.available}
            />
          ))
        ) : !pendingIncoming.length ? (
          <Empty
            icon="files"
            title="No transfer history"
            detail="Files accepted in chat and queued uploads appear here."
          />
        ) : null}
      </div>
      <FileTransferDebugging items={visibleTransfers} />
    </section>
}
