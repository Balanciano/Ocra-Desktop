import React from 'react';

export function ContactOverlays({ scope }) {
  const {
    Modal,
    Field,
    request,
    networkPaused,
    profileContact,
    setProfileContact,
    contactDisplay,
    contactDraft,
    setContactDraft,
    runNostrTest,
    runDhtTest,
    directNetworkEnabled,
    toast,
    rendezvousTest,
    Toggle,
    SecurityPolicyEditor,
    strictestConversationPolicy,
    peerDevice,
    peerSecurityPolicy,
    identityTransparency,
    status,
    syncDirectMailboxContact,
    directMailboxMessages,
    formatTime,
    formatBytes,
    MarkdownLite,
    deleteDirectMailboxEvent,
    Empty,
    sendDirectMailboxFile,
    directMailboxDraft,
    MAX_CHAT_CODE_UNITS,
    setDirectMailboxDraft,
    sendDirectMailboxMessage,
    directMailboxStatus,
    requestContactRemoval,
    safeContactLinkPayload,
    connectContactAutomatically,
    connectContactViaNostr,
    connectViaDht,
    hostPermanentRoutes,
    ready,
    proposeRoutes,
    saveContactDraft,
    contactConsent,
    setContactConsent,
    normalizeUsername,
    answerContactConsent,
    routeProposal,
    answerRouteProposal,
    groupInvite,
    answerGroupInvite,
    identity,
  } = scope;
  return (
    <>
    {profileContact && (
      <Modal
        title="Connection profile"
        onClose={() => setProfileContact(null)}
        wide
      >
        <div className="contact-profile">
          <div className="profile-identity">
            <span className="avatar large">
              {contactDisplay(profileContact)[0]?.toUpperCase()}
            </span>
            <div>
              <h2>
                {profileContact.nickname ||
                  profileContact.username ||
                  'Saved connection'}
              </h2>
              <p>@{profileContact.username || 'unknown'}</p>
              <small>
                Added{' '}
                {new Date(
                  profileContact.dateAdded || Date.now(),
                ).toLocaleString()}
              </small>
            </div>
          </div>
          <div className="profile-fields">
            <Field label="Local nickname">
              <input
                value={contactDraft.nickname || ''}
                onChange={(event) =>
                  setContactDraft((previous) => ({
                    ...previous,
                    nickname: event.target.value.slice(0, 64),
                  }))
                }
              />
            </Field>
            <Field
              label="Verified username"
              hint="Learned once during the first safety-verified meeting; use the local nickname field to rename this connection."
            >
              <input
                value={contactDraft.username || ''}
                maxLength={20}
                readOnly
              />
            </Field>
            <Field label="Onion">
              <input
                value={contactDraft.onion || ''}
                onChange={(event) =>
                  setContactDraft((previous) => ({
                    ...previous,
                    onion: event.target.value,
                  }))
                }
              />
            </Field>
            <Field label="Nostr relays">
              <textarea
                value={contactDraft.nostrRelays || ''}
                onChange={(event) =>
                  setContactDraft((previous) => ({
                    ...previous,
                    nostrRelays: event.target.value,
                  }))
                }
              />
            </Field>
            <button
              disabled={networkPaused}
              onClick={() =>
                void runNostrTest(
                  String(contactDraft.nostrRelays || '')
                    .split(/[\r\n,]+/)
                    .find(Boolean) || '',
                )
              }
            >
              Test first Nostr relay
            </button>
            <p className="setting-note">
              Signed rendezvous and direct mailbox:{' '}
              {contactDraft.nostrPubkey && contactDraft.rendezvousSecret
                ? 'configured'
                : 'not exchanged yet'}
            </p>
            <Field label="Magnet DHT">
              <input
                value={contactDraft.magnetDht || ''}
                onChange={(event) =>
                  setContactDraft((previous) => ({
                    ...previous,
                    magnetDht: event.target.value,
                  }))
                }
              />
            </Field>
            <div className="button-row">
              <button
                onClick={() => void runDhtTest(contactDraft.magnetDht)}
                disabled={!contactDraft.magnetDht || !directNetworkEnabled}
              >
                Test BEP44 discovery
              </button>
              <button
                onClick={async () => {
                  const magnet = await window.gpq.generateMagnet({
                    targetFingerprint: profileContact.fingerprint || '',
                  });
                  await window.gpq.copyText(magnet);
                  toast(
                    'Your DHT capability for this peer was copied',
                    'success',
                  );
                }}
              >
                Copy my capability for this peer
              </button>
            </div>
            {rendezvousTest.detail && (
              <p className={`setting-note ${rendezvousTest.state}`}>
                {rendezvousTest.detail}
              </p>
            )}
            <Toggle
              checked={Boolean(contactDraft.googleStun)}
              disabled={!directNetworkEnabled}
              onChange={(value) =>
                setContactDraft((previous) => ({
                  ...previous,
                  googleStun: value,
                }))
              }
              label="Allow direct Google STUN rendezvous"
              hint={
                directNetworkEnabled
                  ? 'Uses UDP and direct WebRTC.'
                  : 'Unavailable unless direct or own-VPN networking is explicitly enabled.'
              }
            />
            <SecurityPolicyEditor
              value={contactDraft.securityPolicy}
              onChange={(securityPolicy) =>
                setContactDraft((previous) => ({
                  ...previous,
                  securityPolicy,
                }))
              }
              effective={strictestConversationPolicy(
                contactDraft.securityPolicy,
                profileContact.fingerprint === peerDevice?.fingerprint
                  ? peerSecurityPolicy
                  : profileContact.peerSecurityPolicy,
              )}
            />
            <p className="setting-note">
              Fingerprint: {profileContact.fingerprint || 'not learned'} ·{' '}
              {profileContact.mutualConsent ? 'mutually saved' : 'local only'}{' '}
              · route version {Number(profileContact.routeVersion || 0)}
            </p>
            <p className="setting-note">
              Username exchanged:{' '}
              {profileContact.peerUsernameReceivedAt
                ? new Date(
                    profileContact.peerUsernameReceivedAt,
                  ).toLocaleString()
                : 'not yet'}{' '}
              · your username shared:{' '}
              {profileContact.localUsernameSharedAt
                ? new Date(
                    profileContact.localUsernameSharedAt,
                  ).toLocaleString()
                : 'not yet'}
            </p>
          </div>
          {profileContact.fingerprint && (
            <section
              className={`identity-transparency-panel ${
                identityTransparency.peers?.[profileContact.fingerprint]?.status ||
                'unknown'
              }`}
            >
              <header>
                <div>
                  <h3>Signed identity transparency</h3>
                  <p>
                    Append-only ML-DSA identity records bind authorized devices
                    and route-key commitments. Contacts gossip only the latest
                    sequence and record hash for histories they have observed.
                  </p>
                </div>
                <span className="transparency-status">
                  {identityTransparency.peers?.[profileContact.fingerprint]
                    ?.status === 'verified'
                    ? 'Verified chain'
                    : identityTransparency.peers?.[profileContact.fingerprint]
                          ?.status === 'danger'
                      ? 'Warning'
                      : 'Not observed'}
                </span>
              </header>
              {identityTransparency.peers?.[profileContact.fingerprint] ? (
                <>
                  <div className="transparency-summary-grid">
                    <div>
                      <small>Latest sequence</small>
                      <strong>
                        {Number(
                          identityTransparency.peers[profileContact.fingerprint]
                            .sequence || 0,
                        )}
                      </strong>
                    </div>
                    <div>
                      <small>Latest record hash</small>
                      <code>
                        {identityTransparency.peers[profileContact.fingerprint]
                          .latestRecordHash || 'none'}
                      </code>
                    </div>
                    <div>
                      <small>Last verified</small>
                      <strong>
                        {identityTransparency.peers[profileContact.fingerprint]
                          .lastVerifiedAt
                          ? new Date(
                              identityTransparency.peers[
                                profileContact.fingerprint
                              ].lastVerifiedAt,
                            ).toLocaleString()
                          : 'Never'}
                      </strong>
                    </div>
                    <div>
                      <small>Authorized devices</small>
                      <strong>
                        {identityTransparency.peers[profileContact.fingerprint]
                          .deviceCertificates?.length || 0}
                        {' · '}
                        {identityTransparency.peers[profileContact.fingerprint]
                          .revokedDevices?.length || 0}{' '}
                        revoked
                      </strong>
                    </div>
                  </div>
                  {(identityTransparency.peers[profileContact.fingerprint]
                    .warnings || []
                  ).filter((item) => item.active !== false && item.severity !== 'notice').length ? (
                    <div className="transparency-warning-list">
                      {(identityTransparency.peers[profileContact.fingerprint]
                        .warnings || []
                      )
                        .filter((item) => item.active !== false && item.severity !== 'notice')
                        .map((item, index) => (
                          <article key={`${item.code}-${index}`}>
                            <strong>{item.code.replaceAll('_', ' ')}</strong>
                            <p>{item.message}</p>
                            <small>
                              First observed{' '}
                              {item.firstSeenAt
                                ? new Date(item.firstSeenAt).toLocaleString()
                                : 'unknown'}
                            </small>
                          </article>
                        ))}
                    </div>
                  ) : (
                    <p className="setting-note ok">
                      No conflicting histories, route gaps, retired-key reuse,
                      unauthorized devices, or identity resets have been observed.
                    </p>
                  )}
                  {identityTransparency.peers[profileContact.fingerprint]
                    .witnessAssessment?.status === 'witnesses-unavailable' && (
                    <p className="setting-note">
                      Signed identity history is verified. Independent transparency
                      witness quorum is pending ({Number(identityTransparency.peers[profileContact.fingerprint].witnessAssessment?.independentWitnesses || 0)}/{Number(identityTransparency.peers[profileContact.fingerprint].witnessAssessment?.requiredWitnesses || 0)}).
                    </p>
                  )}
                  <details>
                    <summary>Route history</summary>
                    <div className="transparency-history">
                      {(identityTransparency.peers[profileContact.fingerprint]
                        .routeHistory || []
                      )
                        .slice()
                        .reverse()
                        .map((entry) => (
                          <div key={entry.recordHash}>
                            <strong>Sequence {entry.sequence}</strong>
                            <span>
                              route v{Number(entry.routes?.routeVersion || 0)} ·{' '}
                              {entry.routes?.onionKeyIds?.length || 0} onion ·{' '}
                              {entry.routes?.nostrMailboxKeyHashes?.length || 0}{' '}
                              Nostr ·{' '}
                              {entry.routes?.dhtCapabilityHashes?.length || 0}{' '}
                              DHT
                            </span>
                            <code>{entry.recordHash}</code>
                          </div>
                        ))}
                    </div>
                  </details>
                </>
              ) : (
                <p className="setting-note">
                  Connect and complete safety verification to exchange and gossip
                  signed identity history.
                </p>
              )}
            </section>
          )}
          <section className="mailbox-panel">
            <header>
              <div>
                <h3>Live encrypted mailbox</h3>
                <p>
                  Nostr and BEP44 DHT carry authenticated messages plus
                  encrypted chunk manifests and streamed file objects. Files are
                  reconstructed to disk with SHA-256 verification; DHT objects
                  are reannounced while the sender remains active. Onion remains
                  the preferred low-latency route when available.
                </p>
              </div>
              <button
                disabled={networkPaused}
                onClick={() => void syncDirectMailboxContact(profileContact)}
              >
                Sync now
              </button>
            </header>
            <div className="mailbox-events">
              {(directMailboxMessages[profileContact.id] || []).filter(
                (item) => !['delete', 'receipt'].includes(item.kind),
              ).length ? (
                (directMailboxMessages[profileContact.id] || [])
                  .filter(
                    (item) => !['delete', 'receipt'].includes(item.kind),
                  )
                  .map((item) => (
                    <article
                      key={item.id}
                      className={
                        item.direction === 'outgoing' ? 'outgoing' : ''
                      }
                    >
                      <header>
                        <strong>
                          {item.direction === 'outgoing'
                            ? 'You'
                            : contactDisplay(profileContact)}
                        </strong>
                        <time>{formatTime(item.sentAt)}</time>
                      </header>
                      {item.kind === 'file' ? (
                        <div className="mailbox-file">
                          <b>{item.name}</b>
                          <span>{formatBytes(item.size)}</span>
                          {item.path && (
                            <button
                              onClick={() =>
                                void window.gpq.showItem(item.path)
                              }
                            >
                              Show file
                            </button>
                          )}
                        </div>
                      ) : (
                        <MarkdownLite text={item.text || ''} />
                      )}
                      <button
                        className="danger-text"
                        onClick={() =>
                          void deleteDirectMailboxEvent(profileContact, item)
                        }
                      >
                        Delete through mailbox
                      </button>
                    </article>
                  ))
              ) : (
                <Empty
                  icon="mail"
                  title="No live mailbox events"
                  detail="Messages are held in process memory and short-lived encrypted relay records, not durable local history."
                />
              )}
            </div>
            <div className="mailbox-composer">
              <button
                disabled={networkPaused}
                onClick={() => void sendDirectMailboxFile(profileContact)}
              >
                ＋
              </button>
              <textarea
                disabled={networkPaused}
                value={directMailboxDraft}
                maxLength={MAX_CHAT_CODE_UNITS}
                onChange={(event) =>
                  setDirectMailboxDraft(event.target.value)
                }
                placeholder={`Live mailbox message ${contactDisplay(profileContact)}`}
              />
              <button
                className="primary"
                disabled={
                  !directMailboxDraft.trim() ||
                  !profileContact.fingerprint ||
                  networkPaused
                }
                onClick={() => void sendDirectMailboxMessage(profileContact)}
              >
                Send
              </button>
            </div>
            {directMailboxStatus.detail && (
              <p className={`setting-note ${directMailboxStatus.state}`}>
                {directMailboxStatus.detail}
              </p>
            )}
          </section>
          <div className="button-row">
            <button
              className="danger"
              onClick={() => requestContactRemoval(profileContact)}
            >
              Delete local record
            </button>
            <button
              onClick={() =>
                void window.gpq.copyText(
                  safeContactLinkPayload(profileContact),
                )
              }
            >
              Copy card
            </button>
            {(profileContact.endpoints?.magnetDht ||
              (profileContact.endpoints?.nostrRelays?.length &&
                profileContact.endpoints?.nostrPubkey &&
                profileContact.endpoints?.rendezvousSecret)) && (
              <button
                className="primary"
                disabled={networkPaused}
                onClick={() =>
                  void connectContactAutomatically(profileContact)
                }
              >
                Auto connect through onion
              </button>
            )}
            {profileContact.endpoints?.nostrRelays?.length &&
              profileContact.endpoints?.nostrPubkey &&
              profileContact.endpoints?.rendezvousSecret && (
                <button
                  disabled={networkPaused}
                  onClick={() => void connectContactViaNostr(profileContact)}
                >
                  Connect via Nostr + onion
                </button>
              )}
            {profileContact.endpoints?.magnetDht && (
              <button
                disabled={!directNetworkEnabled}
                onClick={() => void connectViaDht(profileContact)}
              >
                Connect via DHT + onion
              </button>
            )}
            {profileContact.mutualConsent && (
              <button
                disabled={networkPaused}
                onClick={() => void hostPermanentRoutes(profileContact)}
              >
                Host permanent onion routes
              </button>
            )}
            {ready &&
              profileContact.fingerprint === peerDevice?.fingerprint && (
                <button onClick={() => void proposeRoutes(profileContact)}>
                  Propose route update
                </button>
              )}
            <button
              className="primary"
              onClick={() => void saveContactDraft()}
            >
              Save encrypted profile
            </button>
          </div>
        </div>
      </Modal>
    )}
    {contactConsent && (
      <Modal
        title="Permanent connection request"
        onClose={() => setContactConsent(null)}
      >
        <p>
          <b>@{normalizeUsername(contactConsent.username) || 'peer'}</b> wants
          both devices to store permanent rendezvous metadata. Onion is
          preferred; configured Nostr and DHT entries are backups. Nothing is
          accepted without your approval.
        </p>
        <div className="button-row">
          <button onClick={() => void answerContactConsent(false)}>
            Decline
          </button>
          <button
            className="primary"
            onClick={() => void answerContactConsent(true)}
          >
            Accept and save
          </button>
        </div>
      </Modal>
    )}
    {routeProposal && (
      <Modal title="Saved route update">
        <p>
          The verified peer proposes replacing the onion, Nostr, DHT, and
          direct-STUN routes for that peer stored on this device. The
          encrypted update applies only after your approval.
        </p>
        <div className="button-row">
          <button onClick={() => void answerRouteProposal(false)}>
            Decline
          </button>
          <button
            className="primary"
            onClick={() => void answerRouteProposal(true)}
          >
            Accept routes
          </button>
        </div>
      </Modal>
    )}
    {groupInvite && (
      <Modal title="Encrypted group invitation">
        <p>
          You were invited to{' '}
          <b>{groupInvite.groupName || 'an encrypted group'}</b>. Accepting
          creates a pending member route and grants approved members
          permission to vote on admission and relay the quorum-committed
          encrypted group state to this device.
        </p>
        <div className="button-row">
          <button onClick={() => void answerGroupInvite(false)}>
            Decline
          </button>
          <button
            className="primary"
            onClick={() => void answerGroupInvite(true)}
          >
            Approve membership
          </button>
        </div>
      </Modal>
    )}
    </>
  );
}
