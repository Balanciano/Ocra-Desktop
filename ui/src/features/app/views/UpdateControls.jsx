import React, { useEffect, useState } from 'react'

export default function UpdateControls({ networkPaused, dirty, openNetworkSettings }) {
  const [info, setInfo] = useState(null)
  const [available, setAvailable] = useState(null)
  const [pending, setPending] = useState('')
  const [feedback, setFeedback] = useState('')
  const [failed, setFailed] = useState(false)
  const [pausedByPolicy, setPausedByPolicy] = useState(false)

  useEffect(() => {
    let mounted = true
    window.gpq?.updateInfo?.().then(value => { if (mounted) setInfo(value) }).catch(() => {
      if (mounted) setInfo({ supported: false })
    })
    return () => { mounted = false }
  }, [])

  async function update(install) {
    if (networkPaused) return
    setPending(install ? 'Preparing verified setup…' : 'Checking GitHub…')
    setFeedback('')
    setFailed(false)
    setPausedByPolicy(false)
    try {
      if (install) {
        const version = await window.gpq.installUpdate()
        setFeedback(version ? 'Windows setup is opening.' : 'No setup was opened.')
      } else {
        const version = await window.gpq.checkForUpdates()
        setAvailable(version)
        setFeedback(version ? `Ocra ${version} is available.` : 'You already have the latest version.')
      }
    } catch (error) {
      const detail = String(error.message || error).replace(/^Error invoking remote method '[^']+': (?:Error: )?/, '')
      if (/not allowed in paused network mode|^Networking is paused\.|^Enable Tor or direct networking before checking for updates/.test(detail)) {
        setPausedByPolicy(true)
        return
      }
      setFeedback(detail)
      setFailed(true)
    } finally {
      setPending('')
    }
  }

  return <>
    {info?.version && <p className="setting-note">Installed version {info.version}</p>}
    {info?.supported === false && <p className="setting-note">In-app updates are available in the packaged Windows x64 app.</p>}
    {info?.supported && <>
      <button type="button" disabled={networkPaused || Boolean(pending)} onClick={() => update(false)}>Check for updates</button>
      {available && <button type="button" disabled={networkPaused || dirty || Boolean(pending)} onClick={() => update(true)}>Install Ocra {available}</button>}
      {(networkPaused || pausedByPolicy) && <>
        <p className="setting-note" role="status">Networking is paused. Enable Tor or Direct in Network settings and confirm the change to check for updates. You can also run the Windows setup from GitHub while Ocra stays paused.</p>
        <button type="button" onClick={() => openNetworkSettings('network', 'network-mode')}>Open network settings</button>
      </>}
      {available && dirty && <p className="setting-note">Save your settings before installing the update.</p>}
    </>}
    <p className="setting-note" role={failed ? 'alert' : 'status'} hidden={!pending && !feedback}>{pending || feedback}</p>
  </>
}
