import React from 'react'

export default function LocalLinksView({ scope }) {
  const {
    Field,
    Toggle,
    eligibleLocalLinkGroups,
    formatBytes,
    formatTime,
    isLoopbackTarget,
    linkAudit,
    links,
    networkPaused,
    prefsDraft,
    profileDraft,
    request,
    saveProfile,
    setProfileDraft,
    shareProfile,
    timeRemaining,
    torNetworkEnabled,
  } = scope
  return <section className="page links-page">
      <div className="page-heading">
        <div>
          <span>POLICY-CONTROLLED TUNNELS</span>
          <h1>Local Links</h1>
          <p>
            Share TCP or UDP services through the verified encrypted session. No
            payload data is written to audit events.
          </p>
        </div>
      </div>
      <details className="developer-card">
        <summary>Connect your apps · Local messaging API</summary>
        <p>Use Ocra as the messaging layer for scripts, desktop tools, and local services. Enable the API with OCRA_LOCAL_API=1 before starting Ocra. The app writes its loopback address and a fresh access token to local-api.json in your Ocra profile directory.</p>
        <pre>{'GET  /v1/status    Network and verified sessions\nPOST /v1/messages  { "text": "hello", "sessionId": "primary" }\nGET  /v1/events    Live server-sent message events'}</pre>
        <p>Requests require Authorization: Bearer &lt;token&gt;. Connect and verify the peer in Ocra first. For TCP and UDP services, create a Local Link below; remote apps connect through its local port. See LOCAL_API.md in the project for setup and SDK examples.</p>
      </details>
      <div className="profile-editor">
        {torNetworkEnabled && (
          <p className="setting-note">
            Tor mode allows Local Links only to loopback services on this
            device. UDP payloads are encapsulated inside the authenticated onion
            application stream; no direct UDP socket is opened to the peer.
          </p>
        )}
        {networkPaused && (
          <p className="setting-note failed">
            Networking is paused. Profiles can be edited, but offers cannot be
            sent.
          </p>
        )}
        <Field label="Profile name">
          <input
            value={profileDraft.name}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                name: event.target.value.slice(0, 64),
              })
            }
          />
        </Field>
        <Field label="Protocol">
          <select
            value={profileDraft.protocol}
            onChange={(event) =>
              setProfileDraft({ ...profileDraft, protocol: event.target.value })
            }
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
        </Field>
        <Field label="Destination address">
          <input
            value={profileDraft.targetAddress}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                targetAddress: event.target.value,
              })
            }
          />
        </Field>
        <Field label="Destination port">
          <input
            type="number"
            min="1"
            max="65535"
            value={profileDraft.targetPort}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                targetPort: Number(event.target.value),
              })
            }
          />
        </Field>
        <Field
          label="Allowed addresses"
          hint="Comma-separated numeric loopback or private addresses"
        >
          <input
            value={profileDraft.allowedAddresses}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                allowedAddresses: event.target.value,
              })
            }
          />
        </Field>
        <Field
          label="Allowed source"
          hint="Every capability is bound to the currently verified peer. Group scope additionally requires that peer to remain an approved group member."
        >
          <select
            value={profileDraft.sourceKind}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                sourceKind: event.target.value,
                sourceGroupId:
                  event.target.value === 'group'
                    ? profileDraft.sourceGroupId || eligibleLocalLinkGroups[0]?.id || ''
                    : '',
              })
            }
          >
            <option value="contact">Current verified contact</option>
            <option value="group" disabled={!eligibleLocalLinkGroups.length}>
              Approved member of a permanent group
            </option>
          </select>
        </Field>
        {profileDraft.sourceKind === 'group' && (
          <Field label="Source group">
            <select
              value={profileDraft.sourceGroupId}
              onChange={(event) =>
                setProfileDraft({
                  ...profileDraft,
                  sourceGroupId: event.target.value,
                })
              }
            >
              <option value="">Choose a group</option>
              {eligibleLocalLinkGroups.map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field
          label="Lifetime connection limit"
          hint="The capability is automatically revoked after this many successful TCP connections or UDP flows."
        >
          <input
            type="number"
            min="1"
            max="128"
            disabled={profileDraft.oneUse}
            value={profileDraft.oneUse ? 1 : profileDraft.maxConnections}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                maxConnections: Number(event.target.value),
              })
            }
          />
        </Field>
        <Field label="Bandwidth limit (Kbit/s)">
          <input
            type="number"
            min="0"
            value={profileDraft.bandwidthKbps}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                bandwidthKbps: Number(event.target.value),
              })
            }
          />
        </Field>
        <Field label="Idle timeout (seconds)">
          <input
            type="number"
            min="10"
            max="86400"
            value={profileDraft.idleTimeoutSeconds}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                idleTimeoutSeconds: Number(event.target.value),
              })
            }
          />
        </Field>
        <Field label="Expires after (minutes)">
          <input
            type="number"
            min="1"
            max="10080"
            value={profileDraft.expiresMinutes}
            onChange={(event) =>
              setProfileDraft({
                ...profileDraft,
                expiresMinutes: Number(event.target.value),
              })
            }
          />
        </Field>
        <Toggle
          checked={profileDraft.requireUserPresence !== false}
          onChange={(value) =>
            setProfileDraft({ ...profileDraft, requireUserPresence: value })
          }
          label="Require local approval for every connection"
          hint="Each TCP connection or new UDP flow waits up to 30 seconds for an approval on the host device."
        />
        <Toggle
          checked={profileDraft.oneUse}
          onChange={(value) =>
            setProfileDraft({
              ...profileDraft,
              oneUse: value,
              maxConnections: value ? 1 : Math.max(1, Number(profileDraft.maxConnections || 8)),
            })
          }
          label="One-use link"
          hint="Automatically revoke after the first completed use."
        />
        <div className="button-row">
          <button onClick={saveProfile}>Save profile</button>
          <button
            className="primary"
            disabled={
              networkPaused ||
              (torNetworkEnabled &&
                !isLoopbackTarget(profileDraft.targetAddress))
            }
            onClick={() => void shareProfile(profileDraft)}
          >
            Offer to peer
          </button>
        </div>
      </div>
      <div className="profile-list">
        {prefsDraft.serviceProfiles.map((profile) => (
          <article key={profile.id}>
            <div>
              <strong>{profile.name}</strong>
              <span>
                {profile.protocol.toUpperCase()} · {profile.targetAddress}:
                {profile.targetPort}
              </span>
            </div>
            <button
              onClick={() =>
                setProfileDraft({
                  ...profile,
                  allowedAddresses:
                    profile.allowedAddresses || '127.0.0.1, 127.1.0.1, ::1',
                })
              }
            >
              Edit
            </button>
            <button
              disabled={
                networkPaused ||
                (torNetworkEnabled && !isLoopbackTarget(profile.targetAddress))
              }
              onClick={() => void shareProfile(profile)}
            >
              Share
            </button>
          </article>
        ))}
      </div>
      <div className="link-list">
        {links.map((link) => (
          <article key={link.id}>
            <div>
              <strong>{link.label || 'Local service'}</strong>
              <span>
                {String(link.protocol || 'tcp').toUpperCase()} · {link.status}
              </span>
              <small>
                {link.localPort
                  ? `127.0.0.1:${link.localPort}`
                  : `${link.targetAddress}:${link.targetPort}`}{' '}
                · {link.sourceKind === 'group' ? 'group-scoped' : 'contact-scoped'} · expires{' '}
                {timeRemaining(Number(link.expiresAt || 0) - Date.now())}
              </small>
              <small>
                Connections {Number(link.connectionsOpened || 0)}/{Number(link.maxConnections || 0)} · active {Number(link.activeConnections || 0)} · denied {Number(link.connectionsDenied || 0)} · uploaded {formatBytes(Number(link.bytesUp || 0))} · downloaded {formatBytes(Number(link.bytesDown || 0))}
              </small>
            </div>
            <div>
              {link.localPort && link.protocol !== 'udp' && (
                <button
                  onClick={() =>
                    window.gpq.openLocalUrl(
                      `http://127.0.0.1:${link.localPort}`,
                    )
                  }
                >
                  Open
                </button>
              )}
              <button
                onClick={() =>
                  void request('revokeLocalLink', { shareId: link.id })
                }
              >
                Revoke
              </button>
            </div>
          </article>
        ))}
      </div>
      <div className="audit-list">
        <h3>Metadata-only audit events</h3>
        {linkAudit.map((event, index) => (
          <div key={`${event.time || event.at}-${index}`}>
            <time>{formatTime(event.time || event.at)}</time>
            <span>
              {event.action || event.event || 'link event'} · connections {Number(event.connectionsOpened || 0)} · {formatBytes(Number(event.bytesUp || 0) + Number(event.bytesDown || 0))}
            </span>
            <b>{event.protocol || ''}</b>
          </div>
        ))}
      </div>
    </section>
}
