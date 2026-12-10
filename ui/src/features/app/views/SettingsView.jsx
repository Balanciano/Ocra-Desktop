import React, { useRef, useState } from 'react'
import { torControlRequest } from '../../../torControlRequest.js'
import SettingsSections from './SettingsSections.jsx';
import { appearanceValues, sameSettingsValues } from '../../../settingsValues.js';
import { estimateHighPrivacyGroupBandwidth } from '../../../highPrivacyGroupCall.js'
import { estimateHighPrivacyRelayBandwidth } from '../../../highPrivacyRelayProtocol.js'
import UpdateControls from './UpdateControls.jsx'

export default function SettingsView({ scope }) {
  const {
    settingsNavigation,
    openSettings,
    Field,
    Toggle,
    clearSavedConnections,
    savedConnectionCount,
    savedTrustedDeviceCount,
    chooseNetworkMode,
    createOrRestoreManagedOnion,
    currentNetworkMode,
    defender,
    deviceList,
    directNetworkEnabled,
    discoverTorRuntime,
    installTorRuntime,
    localRendezvous,
    managedOnion,
    networkPaused,
    normalizeUsername,
    onionLocalPort,
    onionVirtualPort,
    playTestTone,
    prefsDraft,
    prefs,
    repairTorRuntime,
    runDhtTest,
    runTorControlTest,
    runTorTest,
    saveAllSettings,
    setOnionLocalPort,
    setOnionVirtualPort,
    setPrefsDraft,
    setSettingsDraft,
    settingsDraft,
    settings,
    startTorRuntime,
    stopManagedOnionService,
    stopTorRuntime,
    torNetworkEnabled,
    torRuntime,
    torRuntimeBusy,
    torTest,
  } = scope
  const highPrivacyGroupEstimate = estimateHighPrivacyGroupBandwidth(prefsDraft, 4)
  const highPrivacyRelayEstimate = estimateHighPrivacyRelayBandwidth(prefsDraft, 4)
  const [confirmClearConnections, setConfirmClearConnections] = useState(false)
  const [clearingConnections, setClearingConnections] = useState(false)
  const [clearConnectionsError, setClearConnectionsError] = useState('')
  const [connectionCheckBusy, setConnectionCheckBusy] = useState(false)
  const [connectionCheck, setConnectionCheck] = useState([])
  const [discoveringTor, setDiscoveringTor] = useState(false)
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState('');
  const [saveFeedback, setSaveFeedback] = useState('');
  const savingRef = useRef(false);
  const dirty = !sameSettingsValues(prefsDraft, prefs) || !sameSettingsValues(settingsDraft, settings);
  const appearanceChanged = !sameSettingsValues(appearanceValues(prefsDraft), appearanceValues(prefs));
  const save = async () => {
    if (savingRef.current || !dirty) return;
    savingRef.current = true; setSaving(true); setSaveError(''); setSaveFeedback('');
    try {
      const result = await saveAllSettings();
      if (!result?.ok) throw new Error(result?.error || 'The preferences could not be applied.');
      setSaveFeedback('Settings saved');
    } catch (error) { setSaveError(`Could not finish saving. Some preferences may already be saved. ${error.message || 'Try again.'}`); }
    finally { savingRef.current = false; setSaving(false); }
  };
  const runConnectionCheck = async () => {
    if (connectionCheckBusy) return
    setConnectionCheckBusy(true)
    const checks = []
    const record = (name, ok, detail) => {
      checks.push({ name, ok, detail })
      setConnectionCheck([...checks])
    }
    try {
      const mode = await window.gpq.getNetworkMode()
      if (mode.networkMode === 'paused') {
        record('Network mode', false, 'Networking is paused. Enable Tor in Settings on both clients, or explicitly select direct or own-VPN networking.')
        return
      }
      record('Network mode', true, `${mode.networkMode === 'tor' ? 'Tor' : 'Direct'} mode is enabled.`)
      try {
        const backend = await window.gpq.nativeGetState()
        record('Secure backend', Boolean(backend.identity?.available), backend.identity?.available ? 'The secure native backend and local identity are ready.' : 'The local cryptographic identity is unavailable.')
      } catch (error) {
        record('Secure backend', false, error?.message || String(error))
      }
      if (mode.networkMode === 'tor') {
        try {
          const socks = await window.gpq.testTor(String(prefsDraft.torSocksHost || '127.0.0.1'), Number(prefsDraft.torSocksPort || 9050))
          record('Tor SOCKS5 listener', true, `${socks.detail} ${socks.latencyMs} ms.`)
        } catch (error) {
          record('Tor SOCKS5 listener', false, `${error?.message || error}. Start or repair Tor in Settings.`)
        }
        try {
          const control = await window.gpq.testTorControl(torControlRequest({
            host: String(prefsDraft.torControlHost || '127.0.0.1'),
            port: Number(prefsDraft.torControlPort || 9051),
            cookiePath: prefsDraft.torControlCookiePath !== prefs.torControlCookiePath ? prefsDraft.torControlCookiePath : undefined,
            virtualPort: Number(onionVirtualPort || 443),
            localPort: Number(onionLocalPort || 17654),
          }))
          record('Tor ControlPort', true, `${control.detail}${control.version ? ` Tor ${control.version}.` : ''}`)
        } catch (error) {
          record('Tor ControlPort', false, `${error?.message || error}. Start or repair the managed Tor service before hosting.`)
        }
      } else {
        record('Direct transport', true, 'Local prerequisites are enabled. Google STUN and peer-to-peer reachability still require a live two-client handshake.')
      }
    } catch (error) {
      record('Connection check', false, error?.message || String(error))
    } finally {
      setConnectionCheckBusy(false)
    }
  }
  const doClearSavedConnections = async () => {
    setClearingConnections(true)
    setClearConnectionsError('')
    try {
      await clearSavedConnections()
      setConfirmClearConnections(false)
    } catch (error) {
      setClearConnectionsError(error?.message || String(error))
    } finally {
      setClearingConnections(false)
    }
  }
  return <section className="page settings-page" onKeyDown={event => { if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); void save(); } }}>
      <div className="page-heading">
        <div>
          <h1>Settings</h1>
          <p>Audio, calls, transfer scheduling, themes, and accessibility.</p>
        </div>
        <div className="settings-save"><span role="status">{saving ? 'Saving…' : dirty ? 'Unsaved changes' : saveFeedback || 'All changes saved'}</span><button className="primary" onClick={() => void save()} disabled={saving || !dirty} aria-keyshortcuts="Control+s Meta+s">{saving ? 'Saving…' : 'Save settings'}</button></div>
      </div>
      {saveError && <p className="settings-save-error" role="alert">{saveError}</p>}
      <SettingsSections navigationRequest={settingsNavigation}>
        <article className="connection-diagnostics-card" data-settings-section="network">
          <h2>Connection readiness</h2>
          <p>Check the local backend, selected network mode, and Tor ports before trying to connect two clients. These checks do not replace an authenticated peer handshake.</p>
          <button disabled={connectionCheckBusy} onClick={() => void runConnectionCheck()}>{connectionCheckBusy ? 'Checking connection…' : 'Test connection readiness'}</button>
          {connectionCheck.map((check) => <div className="connection-check-result" key={check.name}>
            <strong>{check.ok ? '✓' : '✕'} {check.name}</strong>
            <span>{check.detail}</span>
          </div>)}
          <details className="connection-advanced"><summary>Connect two clients through Tor</summary><p>Enable Tor on both clients. On the first client, choose Add connection → Tor onion → Create an invite, create the onion service, and copy the invite. On the second client, choose Use an invite, paste it, and connect through Tor. Keep both clients open and compare their safety codes.</p></details>
        </article>
        <article className="saved-connections-settings-card" data-settings-section="profile">
          <h2>Saved connections</h2>
          <p>{savedConnectionCount} saved connection{savedConnectionCount === 1 ? '' : 's'} and {savedTrustedDeviceCount} trusted device{savedTrustedDeviceCount === 1 ? '' : 's'} on this client.</p>
          <p>Clear contact cards, saved rendezvous addresses and capabilities, trusted-device records, and stored peer identity history. Keep this client's identity, settings, groups, and chat history.</p>
          {confirmClearConnections ? (
            <div className="saved-connections-confirm">
              <p className="setting-note failed">This action disconnects the current peer. You will need new invitations or contact details to connect again. This action cannot be undone.</p>
              <div className="button-row">
                <button className="danger" disabled={clearingConnections} onClick={() => void doClearSavedConnections()}>{clearingConnections ? 'Clearing…' : 'Confirm: clear all saved connections'}</button>
                <button disabled={clearingConnections} onClick={() => { setConfirmClearConnections(false); setClearConnectionsError('') }}>Cancel</button>
              </div>
            </div>
          ) : (
            <button className="danger" disabled={clearingConnections} onClick={() => { setClearConnectionsError(''); setConfirmClearConnections(true) }}>Clear all saved connections</button>
          )}
          {clearConnectionsError && <p className="setting-note failed" role="alert">Clear failed: {clearConnectionsError}</p>}
        </article>
        <article className="network-mode-card" data-settings-section="network">
          <h2>Client network mode</h2>
          <div className={`network-mode-state ${currentNetworkMode}`}>
            <strong>
              {torNetworkEnabled
                ? 'Tor enforced'
                : directNetworkEnabled
                  ? 'Direct or own VPN'
                  : 'Networking paused'}
            </strong>
            <span>
              {torNetworkEnabled
                ? 'Supported external connections are forced through Tor.'
                : directNetworkEnabled
                  ? 'UDP and direct transports are available.'
                  : 'No client connection may start.'}
            </span>
          </div>
          <Toggle
            checked={torNetworkEnabled}
            onChange={(value) =>
              value ? chooseNetworkMode('tor') : chooseNetworkMode('paused')
            }
            label="Route all client connections through Tor"
            hint="Nostr and application WebSockets use SOCKS5 with proxy-side hostname resolution. Onion sessions use Tor. UDP DHT, Google STUN, direct group WebRTC, non-loopback Local Links, and Defender cloud scanning are disabled."
          />
          <Toggle
            checked={directNetworkEnabled}
            onChange={(value) =>
              value ? chooseNetworkMode('direct') : chooseNetworkMode('paused')
            }
            label="Use with my own VPN/without TOR (not using any proxy/VPN is not advised)"
            hint="Explicitly enables UDP, Magnet DHT, Google STUN, direct WebRTC, and LAN Local Links. Turning this off immediately pauses and terminates all networking."
          />
          {networkPaused && (
            <p className="setting-note failed">
              All active sessions were terminated. Select one of the two modes
              above to reconnect.
            </p>
          )}
        </article>
        <article className="offline-delivery-card" data-settings-section="messaging">
          <h2>Offline delivery and bonded transfers</h2>
          <Toggle
            checked={prefsDraft.allowSealedOfflineDelivery !== false}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, allowSealedOfflineDelivery: value })
            }
            label="Accept sealed offline delivery"
            hint="Allows temporary ciphertext-only pending bundles on configured Nostr or DHT routes. Plaintext is not saved to disk, and accepted bundles are acknowledged and removed."
          />
          <div className="field-grid">
            <Field label="Direct-contact retention">
              <select
                value={Number(prefsDraft.offlineRetentionHours || 24)}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    offlineRetentionHours: Number(event.target.value),
                  })
                }
              >
                <option value={1}>1 hour</option>
                <option value={6}>6 hours</option>
                <option value={24}>24 hours</option>
                <option value={72}>3 days</option>
                <option value={168}>7 days</option>
              </select>
            </Field>
            <Field label="Maximum group retention">
              <select
                value={Number(prefsDraft.groupOfflineRetentionHours || 6)}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    groupOfflineRetentionHours: Number(event.target.value),
                  })
                }
              >
                <option value={1}>1 hour</option>
                <option value={6}>6 hours</option>
                <option value={24}>24 hours</option>
                <option value={72}>3 days</option>
                <option value={168}>7 days</option>
              </select>
            </Field>
          </div>
          <Toggle
            checked={Boolean(prefsDraft.allowBondedWebRtc)}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, allowBondedWebRtc: value })
            }
            label="Permit direct WebRTC pieces in bonded transfers"
            hint="Off by default. Onion remains the authenticated control route. Enabling this may expose peer-facing network metadata and is available only in direct/own-VPN mode."
          />
          <p className="setting-note">
            Bonded transfers use independent per-transfer piece hashes and do not perform cross-contact deduplication.
          </p>
        </article>
        <article className="tor-settings-card" data-settings-section="network">
          <h2>Tor connection and onion service</h2>
          <div className="tor-runtime-panel">
            <div className="status-strip">
              <span className={torRuntime.running ? 'ok' : ''}>
                {torRuntime.running
                  ? `● Managed Tor ${torRuntime.version || ''} running`
                  : torRuntime.installed
                    ? `○ Managed Tor ${torRuntime.version || ''} installed`
                    : torRuntime.discovered?.length
                      ? '○ Existing Tor located; verified app installation recommended'
                      : '○ Managed Tor not installed'}
              </span>
              {torRuntime.binaryPath && <code>{torRuntime.binaryPath}</code>}
              <small>{torRuntime.detail}</small>
              <small>First install uses a signed direct Tor Project bootstrap. Updates use Tor whenever the managed runtime is already running.</small>
              {torRuntimeBusy && (
                <div className="progress">
                  <span
                    style={{
                      width: `${Math.max(2, Math.round(Number(torRuntime.progress || 0) * 100))}%`,
                    }}
                  />
                </div>
              )}
            </div>
            <div className="button-row">
              <button
                disabled={torRuntimeBusy}
                onClick={() => void installTorRuntime(false)}
              >
                Install or repair
              </button>
              <button
                disabled={torRuntimeBusy}
                onClick={() => void repairTorRuntime()}
              >
                Repair
              </button>
              <button
                disabled={discoveringTor}
                onClick={async () => { setDiscoveringTor(true); try { await discoverTorRuntime(); } finally { setDiscoveringTor(false) } }}
              >
                Find existing Tor
              </button>
              <button
                disabled={torRuntimeBusy}
                onClick={() => void installTorRuntime(true)}
              >
                Reinstall verified bundle
              </button>
              {torRuntime.state === 'starting' ? (
                <button onClick={() => void stopTorRuntime()}>Cancel startup</button>
              ) : torRuntime.running ? (
                <button
                  disabled={torRuntimeBusy || torNetworkEnabled}
                  onClick={() => void stopTorRuntime()}
                >
                  Stop Tor
                </button>
              ) : (
                <button
                  disabled={torRuntimeBusy}
                  onClick={() => void startTorRuntime()}
                >
                  Start Tor
                </button>
              )}
            </div>
          </div>
          <div className="field-grid">
            <Field label="Tor SOCKS host">
              <select
                value={prefsDraft.torSocksHost}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    torSocksHost: event.target.value,
                  })
                }
              >
                <option value="127.0.0.1">127.0.0.1</option>
                <option value="127.1.0.1">127.1.0.1</option>
                <option value="::1">::1</option>
                <option value="localhost">localhost</option>
              </select>
            </Field>
            <Field label="Tor SOCKS port">
              <input
                type="number"
                min="1"
                max="65535"
                value={prefsDraft.torSocksPort}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    torSocksPort: Number(event.target.value),
                  })
                }
              />
            </Field>
          </div>
          <h4>Managed onion ControlPort</h4>
          <div className="field-grid">
            <Field label="Control host">
              <select
                value={prefsDraft.torControlHost || '127.0.0.1'}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    torControlHost: event.target.value,
                  })
                }
              >
                <option value="127.0.0.1">127.0.0.1</option>
                <option value="127.1.0.1">127.1.0.1</option>
                <option value="::1">::1</option>
                <option value="localhost">localhost</option>
              </select>
            </Field>
            <Field label="Control port">
              <input
                type="number"
                min="1"
                max="65535"
                value={prefsDraft.torControlPort || 9051}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    torControlPort: Number(event.target.value),
                  })
                }
              />
            </Field>
          </div>
          <Field
            label="Cookie-authentication file"
            hint="Managed Tor selects its SAFECOOKIE file automatically. For an external Tor service, select its cookie file using Browse."
          >
            <input
              readOnly
              value={prefsDraft.torControlCookiePath ? 'Cookie file configured' : 'Automatic managed cookie'}
            />
            <div className="button-row">
              <button onClick={async () => { const file = await window.gpq.selectFile(); if (file) setPrefsDraft(previous => ({ ...previous, torControlCookiePath: file })); }}>Browse cookie file</button>
              <button onClick={() => setPrefsDraft(previous => ({ ...previous, torControlCookiePath: '' }))}>Use managed cookie</button>
            </div>
          </Field>
          <div className="field-grid">
            <Field label="Onion virtual port">
              <input
                type="number"
                min="1"
                max="65535"
                value={onionVirtualPort}
                onChange={(event) => {
                  const value = Number(event.target.value);
                  setOnionVirtualPort(value);
                  setPrefsDraft((previous) => ({
                    ...previous,
                    onionVirtualPort: value,
                  }));
                }}
              />
            </Field>
            <Field label="Local application port">
              <input
                type="number"
                min="1"
                max="65535"
                value={onionLocalPort}
                onChange={(event) => {
                  const value = Number(event.target.value);
                  setOnionLocalPort(value);
                  setPrefsDraft((previous) => ({
                    ...previous,
                    onionLocalPort: value,
                  }));
                }}
              />
            </Field>
          </div>
          <Toggle
            checked={prefsDraft.onionAutoStart !== false}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, onionAutoStart: value })
            }
            label="Restore managed onion when Ocra starts"
          />
          <div className="status-strip">
            <span className={managedOnion.active ? 'ok' : ''}>
              {managedOnion.active
                ? '● Active'
                : managedOnion.configured
                  ? '○ Key stored'
                  : '○ Not configured'}
            </span>
            {managedOnion.onionAddress && (
              <code>{managedOnion.onionAddress}</code>
            )}
          </div>
          <div className="button-row onion-service-actions">
            <button onClick={runTorTest}>Test SOCKS</button>
            <button onClick={runTorControlTest}>Test ControlPort</button>
            <button
              disabled={networkPaused}
              onClick={() => void createOrRestoreManagedOnion(false)}
            >
              {managedOnion.configured ? 'Restore onion' : 'Create onion'}
            </button>
            <button
              onClick={() => void stopManagedOnionService(false)}
              disabled={!managedOnion.active}
            >
              Stop
            </button>
            <button
              className="danger"
              onClick={() => void stopManagedOnionService(true)}
              disabled={!managedOnion.configured}
            >
              Destroy onion key
            </button>
          </div>
          {torTest.detail && (
            <p className={`tor-test ${torTest.state}`}>{torTest.detail}</p>
          )}
          <p className="setting-note">
            The reusable Tor v3 key is encrypted with the operating-system
            credential store. Destroying it permanently changes the onion
            address.
          </p>
        </article>
        <article data-settings-section="privacy">
          <h2>Identity, rendezvous, and capture privacy</h2>
          <Field label="Username">
            <input
              maxLength={20}
              value={prefsDraft.username || ''}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  username: normalizeUsername(event.target.value),
                })
              }
            />
          </Field>
          <Field
            label="Permanent onion address"
            hint="Created automatically through Tor ControlPort or entered for an externally managed Tor v3 service"
          >
            <input
              value={prefsDraft.onionAddress || ''}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  onionAddress: event.target.value
                    .trim()
                    .toLowerCase()
                    .slice(0, 128),
                })
              }
              placeholder="56-character-v3-address.onion"
            />
          </Field>
          <Field
            label="Nostr transport relays"
            hint="One wss:// relay per line. Automatic reconnection uses relay.primal.net and offchain.pub when this list is empty. Invitations and mailbox content remain encrypted."
          >
            <textarea
              id="nostr-relays-settings"
              value={(prefsDraft.nostrRelays || []).join('\n')}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  nostrRelays: event.target.value
                    .split(/[\r\n,]+/)
                    .map((item) => item.trim())
                    .filter(Boolean)
                    .slice(0, 8),
                })
              }
            />
          </Field>
          <p className="setting-note">
            Local Nostr transport author:{' '}
            <code>
              {localRendezvous.nostrPubkey
                ? `${localRendezvous.nostrPubkey.slice(0, 16)}…`
                : 'created after setup'}
            </code>
            . The private author key and 256-bit rendezvous capability are
            protected by the operating-system credential store.
          </p>
          <Field
            label="My unrestricted Magnet DHT capability"
            hint="Per-contact capabilities are derived automatically when permanent routes are exchanged."
          >
            <textarea
              readOnly
              value={
                localRendezvous.magnetDht ||
                'Created after protected storage is available'
              }
            />
          </Field>
          <div className="button-row">
            <button
              disabled={!localRendezvous.magnetDht}
              onClick={() =>
                void window.gpq.copyText(localRendezvous.magnetDht)
              }
            >
              Copy DHT capability
            </button>
            <button
              disabled={!localRendezvous.magnetDht || !directNetworkEnabled}
              onClick={() => void runDhtTest(localRendezvous.magnetDht)}
            >
              Test BEP44 discovery
            </button>
          </div>
          <Field label="Traffic camouflage">
            <select
              value={prefsDraft.trafficCamouflage || 'maximum'}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  trafficCamouflage: event.target.value,
                })
              }
            >
              <option value="off">Off</option>
              <option value="balanced">
                Balanced fixed-size cells + sparse cover traffic
              </option>
              <option value="maximum">
                Maximum fixed-size cells + frequent cover traffic
              </option>
              <option value="constant">
                Constant cadence · target interval 500 ms
              </option>
              <option value="high-privacy">
                High privacy · configurable fixed records + continuous cover
              </option>
            </select>
          </Field>
          {prefsDraft.trafficCamouflage === 'high-privacy' && (
            <>
              <div className="field-grid">
                <Field label="Fixed transport record">
                  <select
                    value={Number(prefsDraft.highPrivacyRecordBytes || 262144)}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyRecordBytes: Number(event.target.value),
                      })
                    }
                  >
                    <option value={65536}>64 KiB</option>
                    <option value={262144}>256 KiB</option>
                    <option value={1048576}>1 MiB</option>
                  </select>
                </Field>
                <Field label="Constant send interval">
                  <select
                    value={Number(prefsDraft.highPrivacyIntervalMs || 100)}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyIntervalMs: Number(event.target.value),
                      })
                    }
                  >
                    <option value={50}>Every 50 ms</option>
                    <option value={100}>Every 100 ms</option>
                    <option value={250}>Every 250 ms</option>
                    <option value={500}>Every 500 ms</option>
                  </select>
                </Field>
                <Field label="Maximum random delivery delay">
                  <select
                    value={Number(
                      prefsDraft.highPrivacyMaxDeliveryDelayMs ?? 350,
                    )}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyMaxDeliveryDelayMs: Number(event.target.value),
                      })
                    }
                  >
                    <option value={0}>No additional delay</option>
                    <option value={100}>Up to 100 ms</option>
                    <option value={350}>Up to 350 ms</option>
                    <option value={750}>Up to 750 ms</option>
                    <option value={1500}>Up to 1.5 seconds</option>
                    <option value={2000}>Up to 2 seconds</option>
                  </select>
                </Field>
                <Field label="File-completion padding">
                  <select
                    value={Number(
                      prefsDraft.highPrivacyFilePaddingRecords || 8,
                    )}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyFilePaddingRecords: Number(event.target.value),
                      })
                    }
                  >
                    <option value={4}>Up to 4 records</option>
                    <option value={8}>Up to 8 records</option>
                    <option value={16}>Up to 16 records</option>
                    <option value={32}>Up to 32 records</option>
                    <option value={64}>Up to 64 records</option>
                  </select>
                </Field>
                <Field label="Session-start padding">
                  <select
                    value={Number(
                      prefsDraft.highPrivacyStartPaddingRecords || 12,
                    )}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyStartPaddingRecords: Number(event.target.value),
                      })
                    }
                  >
                    <option value={4}>Random 2–4 records</option>
                    <option value={8}>Random 4–8 records</option>
                    <option value={12}>Random 6–12 records</option>
                    <option value={16}>Random 8–16 records</option>
                    <option value={32}>Random 16–32 records</option>
                  </select>
                </Field>
                <Field label="Session-stop padding">
                  <select
                    value={Number(
                      prefsDraft.highPrivacyStopPaddingRecords || 12,
                    )}
                    onChange={(event) =>
                      setPrefsDraft({
                        ...prefsDraft,
                        highPrivacyStopPaddingRecords: Number(event.target.value),
                      })
                    }
                  >
                    <option value={4}>Random 2–4 records</option>
                    <option value={8}>Random 4–8 records</option>
                    <option value={12}>Random 6–12 records</option>
                    <option value={16}>Random 8–16 records</option>
                    <option value={32}>Random 16–32 records</option>
                  </select>
                </Field>
                <Field label="High-privacy group route">
                  <select
                    value={prefsDraft.highPrivacyGroupRelayMode || 'one-relay'}
                    onChange={(event) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupRelayMode: event.target.value })}
                  >
                    <option value="one-relay">One privacy relay</option>
                    <option value="split-trust">Two-relay split trust</option>
                    <option value="onion-mesh">Pairwise onion mesh</option>
                  </select>
                </Field>
                <Field label="Fixed relay batch slots">
                  <select
                    value={Number(prefsDraft.highPrivacyGroupBatchSlots || 8)}
                    onChange={(event) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupBatchSlots: Number(event.target.value) })}
                    disabled={prefsDraft.highPrivacyGroupRelayMode === 'onion-mesh'}
                  >
                    <option value={4}>4 sender slots</option>
                    <option value={6}>6 sender slots</option>
                    <option value={8}>8 sender slots</option>
                    <option value={12}>12 sender slots</option>
                    <option value={16}>16 sender slots</option>
                  </select>
                </Field>
                <Field label="Sender identifier rotation">
                  <select
                    value={Number(prefsDraft.highPrivacyGroupIdentifierEpochs || 4)}
                    onChange={(event) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupIdentifierEpochs: Number(event.target.value) })}
                    disabled={prefsDraft.highPrivacyGroupRelayMode === 'onion-mesh'}
                  >
                    <option value={1}>Every lifecycle epoch</option>
                    <option value={2}>Every 2 lifecycle epochs</option>
                    <option value={4}>Every 4 lifecycle epochs</option>
                    <option value={8}>Every 8 lifecycle epochs</option>
                    <option value={16}>Every 16 lifecycle epochs</option>
                  </select>
                </Field>
                <Field label="Group lifecycle epoch">
                  <select
                    value={Number(prefsDraft.highPrivacyGroupEpochMs || 2000)}
                    onChange={(event) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupEpochMs: Number(event.target.value) })}
                  >
                    <option value={1000}>1 second</option>
                    <option value={2000}>2 seconds</option>
                    <option value={4000}>4 seconds</option>
                  </select>
                </Field>
                <Field label="Group-call stop padding">
                  <select
                    value={Number(prefsDraft.highPrivacyGroupStopPaddingEpochs || 2)}
                    onChange={(event) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupStopPaddingEpochs: Number(event.target.value) })}
                  >
                    <option value={1}>1 lifecycle epoch</option>
                    <option value={2}>2 lifecycle epochs</option>
                    <option value={3}>3 lifecycle epochs</option>
                    <option value={4}>4 lifecycle epochs</option>
                  </select>
                </Field>
              </div>
              <Toggle
                checked={prefsDraft.highPrivacyGroupCalls === true}
                onChange={(value) => setPrefsDraft({ ...prefsDraft, highPrivacyGroupCalls: value })}
                label="Enable high-privacy group calls"
                hint="Uses fixed sender records, fixed shuffled relay batches, authenticated empty slots, padded lifecycle changes, rotating sender identifiers, and optional two-relay split trust. Pairwise onion mesh remains available as a compatibility mode."
              />
              <p className="setting-note warning">
                Four-participant comparison: pairwise onion uses {highPrivacyRelayEstimate.pairwise.outgoingMbps.toFixed(2)} Mbps outbound and {highPrivacyRelayEstimate.pairwise.incomingMbps.toFixed(2)} Mbps inbound per device. One-relay and split-trust each use {highPrivacyRelayEstimate.oneRelay.outgoingMbps.toFixed(2)} Mbps outbound and {highPrivacyRelayEstimate.oneRelay.incomingMbps.toFixed(2)} Mbps inbound per device with {highPrivacyRelayEstimate.batchSlots} fixed batch slots. Split trust additionally carries {highPrivacyRelayEstimate.splitTrust.interRelayMbps.toFixed(2)} Mbps between independently operated relays. The legacy onion estimator reports {highPrivacyGroupEstimate.outgoingMbps.toFixed(2)} Mbps outbound for the selected record profile.
              </p>
              <p className="setting-note warning">
                This profile targets approximately{' '}
                {(
                  (Number(prefsDraft.highPrivacyRecordBytes || 262144) *
                    8 *
                    1000) /
                  (Number(prefsDraft.highPrivacyIntervalMs || 100) * 1000000)
                ).toFixed(2)}{' '}
                Mbps in each direction before transport overhead. Congestion can
                delay records; a slower interval or smaller record reduces the
                bandwidth required. Messages,
                deletion events, acknowledgements, file blocks, metadata batches,
                and idle cover use the same encrypted outer record type and exact
                record size. One-to-one voice and video are permitted only through
                Tor onion media so silence uses the same padded
                stream. Group calls use the same fixed-record scheduler only when the explicit group-call option above is enabled.
              </p>
            </>
          )}
          <p className="setting-note">
            Balanced mode uses random-looking size buckets. Maximum mode uses 1
            MiB application cells on direct connections; Tor uses size buckets.
            Optional balanced and maximum cover pauses during file transfers.
            Constant cadence targets one cell every 500 ms, with 1 MiB cells on
            direct connections and size buckets on Tor. Congestion can delay
            transmission. High privacy adds configurable fixed records,
            continuous authenticated cover, bounded delivery jitter, metadata
            batching, and randomized session/file padding. Network endpoints,
            connection existence, TCP/Tor packetization, packet loss, and a
            session's padded duration remain observable.
          </p>
          <Toggle
            checked={prefsDraft.networkPrivacyContinuousTest !== false}
            onChange={(value) =>
              setPrefsDraft({
                ...prefsDraft,
                networkPrivacyContinuousTest: value,
              })
            }
            label="Continuous network policy probes"
            hint="Runs controlled TCP, DNS, and UDP checks. Tor mode blocks direct UDP before socket creation."
          />
          <Field label="Network privacy test interval">
            <select
              value={String(
                prefsDraft.networkPrivacyTestIntervalSeconds || 300,
              )}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  networkPrivacyTestIntervalSeconds: Number(
                    event.target.value,
                  ),
                })
              }
            >
              <option value="60">Every minute</option>
              <option value="300">Every 5 minutes</option>
              <option value="900">Every 15 minutes</option>
              <option value="3600">Every hour</option>
            </select>
          </Field>
          <Toggle
            checked={prefsDraft.screenCaptureProtection !== false}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, screenCaptureProtection: value })
            }
            label="Windows capture exclusion"
            hint="Best-effort exclusion from ordinary screenshots, Discord, OBS, and Windows capture APIs. Administrator, driver, plugin, or external-camera capture cannot be guaranteed."
          />
        </article>
        <article data-settings-section="profile">
          <h2>Profile and files</h2>
          <Field label="Local display name">
            <input
              value={settingsDraft.displayName || ''}
              maxLength="64"
              onChange={(event) =>
                setSettingsDraft({
                  ...settingsDraft,
                  displayName: event.target.value,
                })
              }
            />
          </Field>
          <Toggle
            checked={Boolean(settingsDraft.shareDisplayName)}
            onChange={(value) =>
              setSettingsDraft({ ...settingsDraft, shareDisplayName: value })
            }
            label="Share display name"
            hint="Off by default to minimize identity leakage."
          />
          <Field label="Receive folder" hint="Choose to view or change the selected folder.">
            <div className="input-action">
              <input readOnly value={settingsDraft.receiveDirectoryLabel || (settingsDraft.receiveDirectory?.startsWith('gpqdir:') ? 'Selected receive folder' : settingsDraft.receiveDirectory || 'Default receive folder')} />
              <button
                onClick={async () => {
                  const folder = await window.gpq.selectFolder(
                    settingsDraft.receiveDirectory,
                  );
                  if (folder)
                    setSettingsDraft({
                      ...settingsDraft,
                      receiveDirectory: folder,
                      receiveDirectoryLabel: '',
                    });
                }}
              >
                Choose
              </button>
            </div>
          </Field>
          {defender.available && (
            <Field label="Windows Defender scanning">
              <select
                value={prefsDraft.defenderMode}
                onChange={(event) =>
                  setPrefsDraft({
                    ...prefsDraft,
                    defenderMode: event.target.value,
                  })
                }
              >
                <option value="off">Off</option>
                <option value="ask">Offer scan after download</option>
                <option value="auto">
                  Scan automatically after verified download
                </option>
              </select>
            </Field>
          )}
        </article>
        <article data-settings-section="messaging">
          <h2>Transfer queue</h2>
          <Field
            label="Upload bandwidth limit (Kbit/s)"
            hint="0 means unlimited"
          >
            <input
              type="number"
              min="0"
              value={prefsDraft.uploadLimitKbps}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  uploadLimitKbps: Number(event.target.value),
                })
              }
            />
          </Field>
          <Field
            label="Download bandwidth limit (Kbit/s)"
            hint="0 means unlimited"
          >
            <input
              type="number"
              min="0"
              value={prefsDraft.downloadLimitKbps}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  downloadLimitKbps: Number(event.target.value),
                })
              }
            />
          </Field>
          <Field label="Queue concurrency">
            <select
              value={prefsDraft.concurrentTransfers}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  concurrentTransfers: Number(event.target.value),
                })
              }
            >
              <option value="1">1 active transfer</option>
              <option value="2">2 queued priorities</option>
              <option value="3">3 queued priorities</option>
              <option value="4">4 queued priorities</option>
            </select>
          </Field>
          <p className="setting-note">
            A direct peer session sends one verified piece stream at a time.
            Higher values reserve future queue priorities while calls always
            receive network priority.
          </p>
        </article>
        <article data-settings-section="media">
          <h2>Microphone</h2>
          <Field label="Input device">
            <select
              value={prefsDraft.audioinput}
              onChange={(event) =>
                setPrefsDraft({ ...prefsDraft, audioinput: event.target.value })
              }
            >
              <option value="">System default</option>
              {deviceList.audioinput.map((item, index) => (
                <option key={item.deviceId} value={item.deviceId}>
                  {item.label || `Microphone ${index + 1}`}
                </option>
              ))}
            </select>
          </Field>
          <Field label={`Microphone gain · ${prefsDraft.microphoneVolume}%`}>
            <input
              type="range"
              min="0"
              max="200"
              value={prefsDraft.microphoneVolume}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  microphoneVolume: Number(event.target.value),
                })
              }
            />
          </Field>
          <Toggle
            checked={prefsDraft.pushToTalk}
            onChange={(value) =>
              setPrefsDraft({
                ...prefsDraft,
                pushToTalk: value,
                voiceActivation: value ? false : prefsDraft.voiceActivation,
              })
            }
            label="Push-to-talk"
          />
          <Field label="Push-to-talk key">
            <input
              value={prefsDraft.pushToTalkKey}
              onKeyDown={(event) => {
                event.preventDefault();
                setPrefsDraft({
                  ...prefsDraft,
                  pushToTalkKey: event.code || event.key,
                });
              }}
              readOnly
            />
          </Field>
          <Toggle
            checked={prefsDraft.voiceActivation}
            onChange={(value) =>
              setPrefsDraft({
                ...prefsDraft,
                voiceActivation: value,
                pushToTalk: value ? false : prefsDraft.pushToTalk,
              })
            }
            label="Voice activation"
          />
          <Field
            label={`Activation threshold · ${prefsDraft.voiceActivationThreshold}`}
          >
            <input
              type="range"
              min="1"
              max="100"
              value={prefsDraft.voiceActivationThreshold}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  voiceActivationThreshold: Number(event.target.value),
                })
              }
            />
          </Field>
        </article>
        <article data-settings-section="media">
          <h2>Speaker and camera</h2>
          <Field label="Output device">
            <select
              value={prefsDraft.audiooutput}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  audiooutput: event.target.value,
                })
              }
            >
              <option value="">System default</option>
              {deviceList.audiooutput.map((item, index) => (
                <option key={item.deviceId} value={item.deviceId}>
                  {item.label || `Speaker ${index + 1}`}
                </option>
              ))}
            </select>
          </Field>
          <Field label={`Peer volume · ${prefsDraft.outputVolume}%`}>
            <input
              type="range"
              min="0"
              max="100"
              value={prefsDraft.outputVolume}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  outputVolume: Number(event.target.value),
                })
              }
            />
          </Field>
          <button onClick={playTestTone}>Play test tone</button>
          <Field label="Camera">
            <select
              value={prefsDraft.videoinput}
              onChange={(event) =>
                setPrefsDraft({ ...prefsDraft, videoinput: event.target.value })
              }
            >
              <option value="">System default</option>
              {deviceList.videoinput.map((item, index) => (
                <option key={item.deviceId} value={item.deviceId}>
                  {item.label || `Camera ${index + 1}`}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Call quality">
            <select
              value={prefsDraft.callQuality}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  callQuality: event.target.value,
                })
              }
            >
              <option value="auto">Adaptive</option>
              <option value="data-saver">Data saver</option>
              <option value="balanced">Balanced</option>
              <option value="high">High</option>
            </select>
          </Field>
          <Field label="Group media transport">
            <select
              value={prefsDraft.groupMediaTransport || 'auto'}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  groupMediaTransport: event.target.value,
                })
              }
            >
              <option value="auto">Automatic · approved scalable relay, otherwise onion or WebRTC</option>
              <option value="scalable-relay">Scalable untrusted encrypted media relays</option>
              <option value="relay">Nostr or Magnet DHT encrypted stream</option>
              <option value="onion">Tor onion pair mesh</option>
              <option value="direct">Direct WebRTC pair mesh</option>
            </select>
          </Field>
          <Field label="Candidate scalable media relays">
            <textarea
              rows="4"
              value={(prefsDraft.mediaRelayUrls || []).join('\n')}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  mediaRelayUrls: event.target.value
                    .split(/\r?\n/)
                    .map((value) => value.trim())
                    .filter(Boolean)
                    .slice(0, 4),
                })
              }
              placeholder="wss://relay.example.org\nws://127.1.0.1:17656"
            />
            <small>
              Up to four ordered relay candidates. A group must approve its relay list through quorum governance before calls use it.
            </small>
          </Field>
          <Toggle
            checked={prefsDraft.preferHardwareMedia}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, preferHardwareMedia: value })
            }
            label="Prefer hardware video acceleration"
            hint="Uses the local GPU for encoding, decoding, scaling, and compositing when Chromium reports a power-efficient path. GPQ-Media/2 encryption remains mandatory afterward."
          />
          <Field label="Direct-call video codec">
            <select value="vp9" disabled>
              <option value="vp9">VP9 · encrypted video</option>
            </select>
            <small>Direct calls negotiate VP9 to preserve the encrypted frame format. Hardware acceleration is used when supported.</small>
          </Field>
        </article>
        <article data-settings-section="media">
          <h2>Screen sharing</h2>
          <Field label="Quality">
            <select
              value={prefsDraft.screenQuality}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  screenQuality: event.target.value,
                })
              }
            >
              <option value="auto">Adaptive</option>
              <option value="data-saver">720p</option>
              <option value="balanced">1080p</option>
              <option value="high">Up to native</option>
            </select>
          </Field>
          <Field label={`Frame rate · ${prefsDraft.screenFrameRate} FPS`}>
            <input
              type="range"
              min="5"
              max="60"
              step="5"
              value={prefsDraft.screenFrameRate}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  screenFrameRate: Number(event.target.value),
                })
              }
            />
          </Field>
          <Field label="Cursor">
            <select
              value={prefsDraft.screenCursor}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  screenCursor: event.target.value,
                })
              }
            >
              <option value="always">Always</option>
              <option value="motion">Only while moving</option>
              <option value="never">Never</option>
            </select>
          </Field>
          <Toggle
            checked={prefsDraft.shareSystemAudio}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, shareSystemAudio: value })
            }
            label="Request system audio"
            hint="Availability depends on the operating system and selected source."
          />
          <Field label="Screen content optimization">
            <select
              value={prefsDraft.screenContentMode}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  screenContentMode: event.target.value,
                })
              }
            >
              <option value="detail">Text/detail</option>
              <option value="motion">Video/motion</option>
            </select>
          </Field>
        </article>
        <article data-settings-section="appearance">
          <h2>Theme and accessibility</h2>
          {appearanceChanged && <>
            <p className="setting-note">Preview. Save settings to keep these changes.</p>
            <button disabled={saving} onClick={() => setPrefsDraft(previous => ({ ...previous, ...appearanceValues(prefs) }))}>Discard appearance changes</button>
          </>}
          <Field label="Theme">
            <select
              value={prefsDraft.theme}
              onChange={(event) =>
                setPrefsDraft({ ...prefsDraft, theme: event.target.value })
              }
            >
              <option value="midnight">Dark</option>
              <option value="crimson">Crimson classic</option>
              <option value="graphite">Graphite</option>
              <option value="ocean">Ocean</option>
              <option value="forest">Forest</option>
              <option value="light">Light</option>
              <option value="high-contrast">High contrast</option>
            </select>
          </Field>
          <Field label="Message density">
            <select
              value={prefsDraft.density}
              onChange={(event) =>
                setPrefsDraft({ ...prefsDraft, density: event.target.value })
              }
            >
              <option value="cozy">Cozy</option>
              <option value="compact">Compact</option>
            </select>
          </Field>
          <Field label={`Font size · ${prefsDraft.fontScale}%`}>
            <input
              type="range"
              min="80"
              max="160"
              step="5"
              value={prefsDraft.fontScale}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  fontScale: Number(event.target.value),
                })
              }
            />
          </Field>
          <Toggle
            checked={prefsDraft.reducedMotion}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, reducedMotion: value })
            }
            label="Reduced motion"
          />
          <Toggle
            checked={prefsDraft.highContrast}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, highContrast: value })
            }
            label="Extra contrast"
          />
          <Toggle
            checked={prefsDraft.colorBlindMode}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, colorBlindMode: value })
            }
            label="Color-blind-safe status shapes"
          />
          <Toggle
            checked={prefsDraft.underlineLinks}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, underlineLinks: value })
            }
            label="Underline links"
          />
        </article>
        <article data-settings-section="messaging">
          <h2>Chat behavior</h2>
          <Toggle
            checked={prefsDraft.readReceipts}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, readReceipts: value })
            }
            label="Read receipts"
          />
          <Toggle
            checked={prefsDraft.typingIndicators}
            onChange={(value) =>
              setPrefsDraft({ ...prefsDraft, typingIndicators: value })
            }
            label="Typing indicators"
          />
          <Field label="Emoji skin tone">
            <select
              value={prefsDraft.emojiSkinTone}
              onChange={(event) =>
                setPrefsDraft({
                  ...prefsDraft,
                  emojiSkinTone: event.target.value,
                })
              }
            >
              <option value="default">Default</option>
              <option value="light">Light</option>
              <option value="medium-light">Medium light</option>
              <option value="medium">Medium</option>
              <option value="medium-dark">Medium dark</option>
              <option value="dark">Dark</option>
            </select>
          </Field>
          <p className="setting-note">
            Markdown-lite supports **bold**, *italic*, `code`, code blocks,
            quotes, __underline__, ~~strikethrough~~, and ||spoilers||. Click a spoiler to reveal or hide it.
            In an empty live chat composer, press ↑ to edit your last message. Escape cancels an edit or reply.
          </p>
        </article>
        <article data-settings-section="updates">
          <h2>Ocra updates</h2>
          <p className="setting-note">Check GitHub for a newer Windows installer using your current network mode.</p>
          <UpdateControls networkPaused={networkPaused} dirty={dirty} openNetworkSettings={openSettings} />
        </article>
      </SettingsSections>
    </section>
}
