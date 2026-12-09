import NavIcon from '../../../visuals/NavIcon.jsx';
import React from 'react'

export default function CompromiseLockView({ scope }) {
  const {
    Field,
    compromiseAuth,
    compromiseStatus,
    setCompromiseAuth,
    unlockCompromise,
  } = scope
  return <main className="compromise-lock-view">
      <section className="compromise-lock-card">
        <span className="compromise-lock-icon"><NavIcon name="lock" /></span>
        <span>LOCAL EMERGENCY LOCK</span>
        <h1>Compromise mode is active</h1>
        <p>
          Networking, calls, transfers, volatile history, temporary media, managed
          Tor, and access to encrypted local vaults are closed. Enter the local
          password to reopen this device. Networking remains paused after unlock.
        </p>
        <Field label="Local unlock password">
          <input
            autoFocus
            type="password"
            autoComplete="current-password"
            value={compromiseAuth.unlockPassword}
            onChange={(event) =>
              setCompromiseAuth((previous) => ({
                ...previous,
                unlockPassword: event.target.value,
              }))
            }
            onKeyDown={(event) => {
              if (event.key === 'Enter' && compromiseAuth.unlockPassword)
                void unlockCompromise();
            }}
          />
        </Field>
        {compromiseStatus.backoffUntil > Date.now() && (
          <p className="compromise-backoff">
            Authentication is delayed until{' '}
            {new Date(compromiseStatus.backoffUntil).toLocaleTimeString()} after
            repeated failures.
          </p>
        )}
        <button
          className="primary"
          disabled={compromiseAuth.busy || !compromiseAuth.unlockPassword}
          onClick={() => void unlockCompromise()}
        >
          Authenticate and reopen
        </button>
      </section>
    </main>
}
