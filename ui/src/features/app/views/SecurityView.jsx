import React from 'react'

export default function SecurityView({ scope }) {
  const {
    Field,
    Toggle,
    activateCompromise,
    chooseIdentityRecoveryKit,
    compromiseAuth,
    compromiseStatus,
    configureCompromiseAuthentication,
    copyRecoveryCodes,
    exportIdentityRecovery,
    identity,
    peerDevice,
    proposeRotation,
    recoveryState,
    removeTrusted,
    request,
    restoreIdentityRecoveryKit,
    rotation,
    rotationChoice,
    rotationOptions,
    safetyCode,
    savePrintableRecoveryCodes,
    secure,
    setCompromiseAuth,
    setIdentity,
    setPanicConfirm,
    setRotationChoice,
    setTrustDialog,
    setTrustLabel,
    toast,
    trustedPeers,
    updateRecoveryState,
    verifyIdentityRecoveryKit,
  } = scope
  return <section className="page security-page">
      <div className="page-heading">
        <div>
          <span>DEVICE TRUST AND KEY POLICY</span>
          <h1>Security</h1>
          <p>
            Device labels and trust decisions are local. File offers do not
            include sender identity metadata.
          </p>
        </div>
        <div className="safety-chip">
          <span>Safety code</span>
          <strong>{safetyCode}</strong>
        </div>
      </div>
      <div className="security-grid">
        <article>
          <span>Local device identity</span>
          <strong>{identity?.fingerprint || 'Unavailable'}</strong>
          <small>{identity?.algorithm || 'ML-DSA identity'}</small>
        </article>
        <article>
          <span>Current peer device</span>
          <strong>{peerDevice?.fingerprint || 'Not received'}</strong>
          <small>
            {peerDevice?.trusted
              ? 'Trusted locally'
              : peerDevice?.signatureValid
                ? 'Signature valid, not trusted'
                : 'Unverified'}
          </small>
          {peerDevice?.signatureValid && !peerDevice?.trusted && (
            <button
              onClick={() => {
                setTrustLabel('Trusted device');
                setTrustDialog(true);
              }}
            >
              Trust this device
            </button>
          )}
        </article>
        <article>
          <span>Session-key rotation</span>
          <strong>
            Every {rotation.hours || rotation.intervalHours || 1} hour(s)
          </strong>
          <small>Both peers must agree before changing the interval.</small>
          <div className="inline-controls">
            <select
            aria-label="Key rotation interval"
              value={rotationChoice}
              onChange={(event) =>
                setRotationChoice(Number(event.target.value))
              }
            >
              {rotationOptions.map((value) => (
                <option value={value} key={value}>
                  {value} hours
                </option>
              ))}
            </select>
            <button onClick={proposeRotation}>Propose</button>
          </div>
        </article>
        <article>
          <span>Application payload protection</span>
          <strong>GPQ-AEAD/3 AES-256-GCM + GPQ-Media/2</strong>
          <small>
            Chat, files, voice clips, control data, tunnels, and Tor onion
            MediaRecorder fragments use the native GPQ-AEAD/3 ratchet. Direct
            WebRTC calls additionally wrap every encoded frame with GPQ-Media/2
            before DTLS-SRTP. Onion calls do not use ICE, RTP, or direct WebRTC.
          </small>
        </article>
      </div>
      <section className="recovery-kit-panel">
        <div className="recovery-kit-heading">
          <div>
            <span>OFFLINE IDENTITY RECOVERY</span>
            <h3>Encrypted recovery kit</h3>
          </div>
          <strong>Argon2id · AES-256-GCM</strong>
        </div>
        <p>
          The kit contains the ML-DSA identity, trusted-device records,
          contacts and routes, autonomous group state, the managed onion
          identity, Nostr/DHT identity, and settings. It never contains chat
          history, transferred files, transfer queues, deletion records, or
          diagnostics.
        </p>
        <div className="recovery-kit-grid">
          <div>
            <h4>Create a recovery kit</h4>
            <Field label="Recovery password">
              <input
                type="password"
                autoComplete="new-password"
                value={recoveryState.exportPassword}
                onChange={(event) =>
                  updateRecoveryState({ exportPassword: event.target.value })
                }
                placeholder="At least 12 UTF-8 bytes"
              />
            </Field>
            <Field label="Confirm password">
              <input
                type="password"
                autoComplete="new-password"
                value={recoveryState.exportConfirm}
                onChange={(event) =>
                  updateRecoveryState({ exportConfirm: event.target.value })
                }
              />
            </Field>
            <Toggle
              checked={recoveryState.includeRecoveryCodes}
              onChange={(value) =>
                updateRecoveryState({ includeRecoveryCodes: value })
              }
              label="Generate three 2-of-3 recovery codes"
              hint="Any two codes unlock the kit without its password. Store them separately from each other and from the recovery file."
            />
            <button
              className="primary"
              disabled={recoveryState.busy}
              onClick={() => void exportIdentityRecovery()}
            >
              Export encrypted kit
            </button>
          </div>
          <div>
            <h4>Verify or restore</h4>
            <button
              disabled={recoveryState.busy}
              onClick={() => void chooseIdentityRecoveryKit()}
            >
              Select recovery kit
            </button>
            {recoveryState.selectedMetadata && (
              <div className="recovery-metadata">
                <strong>{recoveryState.selectedMetadata.recoveryId}</strong>
                <span>
                  Version {recoveryState.selectedMetadata.sourceVersion} ·{' '}
                  {new Date(
                    recoveryState.selectedMetadata.createdAt,
                  ).toLocaleString()}
                </span>
                <span>
                  {recoveryState.selectedMetadata.recoveryCodesEnabled
                    ? '2-of-3 recovery codes enabled'
                    : 'Password only'}
                </span>
              </div>
            )}
            <Field label="Password">
              <input
                type="password"
                autoComplete="current-password"
                value={recoveryState.unlockPassword}
                onChange={(event) =>
                  updateRecoveryState({ unlockPassword: event.target.value })
                }
                placeholder="Leave blank when using two codes"
              />
            </Field>
            <Field label="Two recovery codes">
              <textarea
                rows="5"
                value={recoveryState.recoveryCodes}
                onChange={(event) =>
                  updateRecoveryState({ recoveryCodes: event.target.value })
                }
                placeholder="Paste one GPQR2 code per line"
              />
            </Field>
            <div className="button-row">
              <button
                disabled={recoveryState.busy || !recoveryState.selectedPath}
                onClick={() => void verifyIdentityRecoveryKit()}
              >
                Verify backup
              </button>
              <button
                className="danger"
                disabled={recoveryState.busy || !recoveryState.selectedPath}
                onClick={() => void restoreIdentityRecoveryKit()}
              >
                Restore and replace
              </button>
            </div>
            {recoveryState.verification?.ok && (
              <div className="recovery-verification">
                <strong>Verified</strong>
                <span>
                  {recoveryState.verification.contacts} contacts ·{' '}
                  {recoveryState.verification.groups} groups
                </span>
                <code>{recoveryState.verification.fingerprint}</code>
              </div>
            )}
          </div>
        </div>
        {recoveryState.lastExport?.recoveryCodes?.length > 0 && (
          <div className="recovery-code-output">
            <div>
              <strong>2-of-3 recovery codes</strong>
              <span>
                Save each code in a different physical location, then clear
                them from this screen.
              </span>
            </div>
            <pre>{recoveryState.lastExport.recoveryCodes.join('\n\n')}</pre>
            <div className="button-row">
              <button onClick={() => void copyRecoveryCodes()}>
                Copy codes
              </button>
              <button onClick={() => void savePrintableRecoveryCodes()}>
                Save printable text
              </button>
              <button
                className="danger"
                onClick={() => updateRecoveryState({ lastExport: null })}
              >
                Clear codes
              </button>
            </div>
          </div>
        )}
      </section>
      <div className="trusted-list">
        <h3>Trusted devices stored on this computer</h3>
        {trustedPeers.length ? (
          trustedPeers.map((peer) => (
            <div key={peer.fingerprint}>
              <div>
                <strong>{peer.label || 'Trusted device'}</strong>
                <code>{peer.fingerprint}</code>
              </div>
              <button onClick={() => void removeTrusted(peer.fingerprint)}>
                Remove
              </button>
            </div>
          ))
        ) : (
          <p>No devices have been trusted locally.</p>
        )}
      </div>
      <section className="compromise-mode-panel">
        <div className="compromise-mode-heading">
          <div>
            <span>LOCAL EMERGENCY LOCK</span>
            <h3>Compromise mode</h3>
          </div>
          <strong>{compromiseStatus.configured ? 'Armed' : 'Not configured'}</strong>
        </div>
        <p>
          Activation pauses every network route, terminates calls and transfers,
          clears volatile history, destroys live session keys, closes the encrypted
          vault, stops managed Tor, and removes temporary media. Reopening requires
          the local memory-hard password.
        </p>
        <div className="compromise-auth-grid">
          {compromiseStatus.configured && (
            <Field label="Current local password">
              <input
                type="password"
                autoComplete="current-password"
                value={compromiseAuth.currentPassword}
                onChange={(event) =>
                  setCompromiseAuth((previous) => ({
                    ...previous,
                    currentPassword: event.target.value,
                  }))
                }
              />
            </Field>
          )}
          <Field label={compromiseStatus.configured ? 'New local password' : 'Local unlock password'}>
            <input
              type="password"
              autoComplete="new-password"
              value={compromiseAuth.password}
              onChange={(event) =>
                setCompromiseAuth((previous) => ({
                  ...previous,
                  password: event.target.value,
                }))
              }
              placeholder="At least 12 UTF-8 bytes"
            />
          </Field>
          <Field label="Confirm local password">
            <input
              type="password"
              autoComplete="new-password"
              value={compromiseAuth.confirm}
              onChange={(event) =>
                setCompromiseAuth((previous) => ({
                  ...previous,
                  confirm: event.target.value,
                }))
              }
            />
          </Field>
        </div>
        <div className="button-row">
          <button
            disabled={
              compromiseAuth.busy ||
              !compromiseAuth.password ||
              compromiseAuth.password !== compromiseAuth.confirm ||
              (compromiseStatus.configured && !compromiseAuth.currentPassword)
            }
            onClick={() => void configureCompromiseAuthentication()}
          >
            {compromiseStatus.configured ? 'Change local password' : 'Configure local password'}
          </button>
          <button
            className="danger"
            disabled={compromiseAuth.busy || !compromiseStatus.configured}
            onClick={() => void activateCompromise()}
          >
            Activate compromise mode now
          </button>
        </div>
        {compromiseStatus.activatedAt > 0 && (
          <small>
            Last activated {new Date(compromiseStatus.activatedAt).toLocaleString()}
            {compromiseStatus.unlockedAt > 0
              ? ` · last unlocked ${new Date(compromiseStatus.unlockedAt).toLocaleString()}`
              : ''}
          </small>
        )}
      </section>
      <div className="security-actions">
        <button
          onClick={async () => {
            if (secure)
              return toast(
                'Disconnect before regenerating the device identity',
                'danger',
              );
            const result = await request('regenerateDeviceIdentity');
            setIdentity(result.identity);
          }}
        >
          Regenerate local identity
        </button>
        <button className="danger" onClick={() => setPanicConfirm(true)}>
          Panic wipe session
        </button>
      </div>
    </section>
}
