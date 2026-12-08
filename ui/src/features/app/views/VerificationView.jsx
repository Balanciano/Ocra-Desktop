import React from 'react'

export default function VerificationView({ scope }) {
  const {
    localVerified,
    peerVerified,
    safetyCode,
    secure,
    status,
    verify,
    onBack,
  } = scope
  const verificationReady = Boolean(secure && safetyCode)
  return <main className="verify-view">
      <section className="verify-card">
        <button className="flow-back" onClick={onBack}>← Cancel and go back</button>
        <span className="eyebrow">AUTHENTICATE THE CONNECTION</span>
        <h1>Compare these numbers</h1>
        <p>
          Speak with the other person through a separate trusted channel. Both
          of you must see the same code.
        </p>
        <div className="safety-code">{verificationReady ? safetyCode : '------'}</div>
        {!verificationReady && (
          <p className="waiting">
            {status || 'Finishing the encrypted ML-KEM-768 + X25519 handshake…'}
          </p>
        )}
        <div className="verify-status">
          <span className={localVerified ? 'done' : ''}>
            {localVerified ? '✓' : '1'} You confirmed
          </span>
          <span className={peerVerified ? 'done' : ''}>
            {peerVerified ? '✓' : '2'} Peer confirmed
          </span>
        </div>
        <div className="button-row">
          <button className="secondary" onClick={() => verify(false)} disabled={!verificationReady}>
            Numbers do not match
          </button>
          <button
            className="primary"
            onClick={() => verify(true)}
            disabled={!verificationReady || localVerified}
          >
            Numbers match
          </button>
        </div>
        {localVerified && !peerVerified && (
          <p className="waiting">Waiting for the peer to confirm…</p>
        )}
      </section>
    </main>
}
