import React, { useEffect, useState } from 'react'
import NavIcon from '../../../visuals/NavIcon.jsx'

const ignoredUpdateKey = 'ocra.ignoredStartupUpdate'

export function StartupUpdateNotice({ enabled }) {
  const [available, setAvailable] = useState(null)
  const [dismissed, setDismissed] = useState(false)
  const [installing, setInstalling] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!enabled || dismissed) return
    let active = true
    void window.gpq.checkForStartupUpdate().then(version => {
      if (!active || !version) return
      let ignored
      try { ignored = window.localStorage.getItem(ignoredUpdateKey) } catch {}
      if (version !== ignored) setAvailable(version)
    }).catch(() => {})
    return () => { active = false }
  }, [enabled, dismissed])

  function ignoreUpdate() {
    try {
      window.localStorage.setItem(ignoredUpdateKey, available)
      setDismissed(true)
    } catch {
      setError('Ocra couldn’t save your reminder preference. You can close this notice for now.')
    }
  }

  async function install() {
    setInstalling(true)
    setError('')
    try {
      await window.gpq.installUpdate()
    } catch (failure) {
      setError(String(failure.message || failure).replace(/^Error invoking remote method '[^']+': (?:Error: )?/, ''))
    } finally {
      setInstalling(false)
    }
  }

  if (!enabled || !available || dismissed) return null
  return (
    <section className="startup-update" aria-labelledby="startup-update-title">
      <NavIcon name="download" />
      <div className="startup-update-copy">
        <strong id="startup-update-title" role="status">Ocra {available} is available</strong>
        {error && <p role="alert">{error}</p>}
      </div>
      <div className="startup-update-actions">
        <button type="button" className="primary" disabled={installing} onClick={install}>{installing ? 'Preparing setup…' : 'Install update'}</button>
        <button type="button" disabled={installing} onClick={ignoreUpdate}>Don’t remind again</button>
        <button type="button" className="startup-update-close" title="Close reminder" aria-label="Close reminder" onClick={() => setDismissed(true)}>
          <NavIcon name="close" />
        </button>
      </div>
    </section>
  )
}
