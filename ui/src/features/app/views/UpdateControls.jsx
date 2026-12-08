import React, { useEffect, useState } from 'react'

export default function UpdateControls({ networkPaused, dirty }) {
  const [info, setInfo] = useState(null)
  const [available, setAvailable] = useState(null)
  const [pending, setPending] = useState('')
  const [feedback, setFeedback] = useState('')
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let mounted = true
    window.gpq?.updateInfo?.().then(value => { if (mounted) setInfo(value) }).catch(() => {
      if (mounted) setInfo({ supported: false })
    })
    return () => { mounted = false }
  }, [])

  async function update(install) {
    setPending(install ? 'Preparing verified setup…' : 'Checking GitHub…')
    setFeedback('')
    setFailed(false)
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
      setFeedback(String(error.message || error).replace(/^Error invoking remote method '[^']+': (?:Error: )?/, ''))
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
      {networkPaused && <p className="setting-note">Enable Tor or direct networking to check for updates.</p>}
      {available && dirty && <p className="setting-note">Save your settings before installing the update.</p>}
    </>}
    <p className="setting-note" role={failed ? 'alert' : 'status'} hidden={!pending && !feedback}>{pending || feedback}</p>
  </>
}
