import React, { useId, useState } from 'react';
import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { groupInviteLink } from '../../../../../electron/groupInviteLink.mjs';
import { estimateHighPrivacyGroupBandwidth } from '../../../highPrivacyGroupCall.js';
import { estimateHighPrivacyRelayBandwidth } from '../../../highPrivacyRelayProtocol.js';

const groupTabs = [
  ['chat', 'Chat'], ['invite', 'Invites'], ['members', 'Members'], ['settings', 'Group settings'],
];

export function GroupOverlays({ scope }) {
  const {
    Modal,
    Field,
    request,
    networkPaused,
    prefs,
    toast,
    SecurityPolicyEditor,
    formatTime,
    formatBytes,
    MarkdownLite,
    Empty,
    MAX_CHAT_CODE_UNITS,
    ready,
    profileGroup,
    setProfileGroup,
    groupPolicyDraft,
    setGroupPolicyDraft,
    groupEffectiveConversationPolicy,
    submitGroupGovernanceProposal,
    identity,
    torNetworkEnabled,
    profileUsesScalableMediaRelay,
    groupCall,
    managedOnion,
    call,
    startGroupCall,
    groupMediaControllerRef,
    syncPendingPublicAdmission,
    groupBootstrapPowDifficulty,
    setGroupBootstrapPowDifficulty,
    createPublicGroupBootstrapInvite,
    syncPublicGroupJoinRequests,
    groupBootstrapInviteCode,
    groupBootstrapRequests,
    proposePublicGroupAdmission,
    groupBootstrapStatus,
    groupGovernancePending,
    governanceActionLabel,
    voteOnGroupGovernanceProposal,
    syncGroupMailboxGroup,
    groupMailboxMessages,
    deleteGroupMailboxEvent,
    sendGroupMailboxFile,
    groupMailboxDraft,
    setGroupMailboxDraft,
    sendGroupMailboxMessage,
    groupMailboxStatus,
    removeGroup,
    publishGroupMulticastFile,
    proposeOwnGroupRouteUpdate,
    inviteCurrentPeerToGroup,
    relayGroupIntroductions,
  } = scope;
  const tabId = useId();
  const [selection, setSelection] = useState(null);
  const activeTab = selection && selection.groupId === profileGroup?.id ? selection.tab : 'chat';
  const invite = groupBootstrapInviteCode?.groupId === profileGroup?.id ? groupBootstrapInviteCode?.code : '';
  const approved = Boolean(profileGroup?.members?.some(
    member => member.approved && sameDeviceFingerprint(member.fingerprint, identity?.fingerprint),
  ));
  const selectTab = tab => setSelection({ groupId: profileGroup.id, tab });
  const navigateTabs = (event, current) => {
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = event.key === 'Home' ? 0 : event.key === 'End' ? groupTabs.length - 1 :
      (current + groupTabs.length + (event.key === 'ArrowRight' ? 1 : -1)) % groupTabs.length;
    const [next] = groupTabs[index];
    selectTab(next);
    document.getElementById(`${tabId}-tab-${next}`)?.focus();
  };
  const panel = tab => ({ id: `${tabId}-panel-${tab}`, role: 'tabpanel', hidden: activeTab !== tab, tabIndex: 0, 'aria-labelledby': `${tabId}-tab-${tab}` });
  const highPrivacyEstimate = estimateHighPrivacyGroupBandwidth(prefs, Math.max(2, profileGroup?.members?.length || 2));
  const highPrivacyRelayEstimate = estimateHighPrivacyRelayBandwidth(prefs, Math.max(2, profileGroup?.members?.filter((member) => member.approved).length || 2));
  return (
    <>
    {profileGroup && (
      <Modal
        title="Encrypted group"
        onClose={() => { setSelection(null); setProfileGroup(null); }}
        wide
        scrollHeader
      >
        <div className="contact-profile">
          <div className="profile-identity">
            <span className="avatar large">
              {profileGroup.name[0]?.toUpperCase()}
            </span>
            <div>
              <h2>{profileGroup.name}</h2>
              <p>
                {profileGroup.permanent
                  ? 'Permanent group'
                  : 'Ephemeral group'}{' '}
                · content key v{profileGroup.mailboxKeyVersion || 1} · route
                bundle v{profileGroup.mailboxRouteVersion || 1}
              </p>
              <small>
                Created{' '}
                {new Date(
                  profileGroup.createdAt || Date.now(),
                ).toLocaleString()}
                {profileGroup.lastKeyRotationAt
                  ? ` · rotated ${new Date(profileGroup.lastKeyRotationAt).toLocaleString()}`
                  : ''}
              </small>
            </div>
          </div>
          <div className="group-tabs" role="tablist" aria-label="Group sections">
            {groupTabs.map(([tab, label], index) => <button key={tab} type="button" role="tab"
              id={`${tabId}-tab-${tab}`} aria-selected={activeTab === tab} tabIndex={activeTab === tab ? 0 : -1}
              aria-controls={`${tabId}-panel-${tab}`} onClick={() => selectTab(tab)}
              onKeyDown={event => navigateTabs(event, index)}>{label}</button>)}
          </div>
          <div {...panel('chat')}>
          <div className="group-call-actions">
            {torNetworkEnabled && !profileUsesScalableMediaRelay && groupCall.state === 'idle' && (
              <p
                className={`setting-note ${managedOnion.active && (prefs.nostrRelays || []).length ? '' : 'failed'}`}
              >
                Tor group media uses one independent authenticated onion
                session per participant pair. A running managed onion and at
                least one Nostr relay are required; direct WebRTC and UDP are
                not used.
              </p>
            )}
            {profileUsesScalableMediaRelay && groupCall.state === 'idle' && (
              <p className={`setting-note ${(profileGroup.mediaRelays || []).length ? '' : 'failed'}`}>
                Scalable mode encrypts each sender stream once and routes ciphertext through the quorum-approved relay order: {(profileGroup.mediaRelays || []).join(' · ') || 'none configured'}.
              </p>
            )}
            {prefs.trafficCamouflage === 'high-privacy' && (
              <p className={`setting-note ${prefs.highPrivacyGroupCalls === true ? '' : 'failed'}`}>
                {prefs.highPrivacyGroupCalls === true
                  ? prefs.highPrivacyGroupRelayMode === 'onion-mesh'
                    ? `High-privacy onion mesh: ${highPrivacyEstimate.outgoingMbps.toFixed(2)} Mbps outbound and ${highPrivacyEstimate.incomingMbps.toFixed(2)} Mbps inbound for ${highPrivacyEstimate.participantCount} participants.`
                    : `${prefs.highPrivacyGroupRelayMode === 'split-trust' ? 'Split-trust relay' : 'One-relay privacy'} mode: ${highPrivacyRelayEstimate.oneRelay.outgoingMbps.toFixed(2)} Mbps outbound and ${highPrivacyRelayEstimate.oneRelay.incomingMbps.toFixed(2)} Mbps inbound per device with ${highPrivacyRelayEstimate.batchSlots} constant slots. Pairwise onion would use ${highPrivacyRelayEstimate.pairwise.combinedMbps.toFixed(2)} Mbps combined per device. Lifecycle changes occur only on ${Number(prefs.highPrivacyGroupEpochMs || 2000) / 1000}-second epochs.`
                  : 'High-privacy group calls are explicitly disabled in Settings.'}
              </p>
            )}
            {groupCall.state === 'idle' ? (
              <>
                <button
                  disabled={
                    networkPaused ||
                    (torNetworkEnabled &&
                      !profileUsesScalableMediaRelay &&
                      (!managedOnion.active ||
                        !(prefs.nostrRelays || []).length)) ||
                    !profileGroup.mailboxSecret ||
                    call.state !== 'idle'
                  }
                  onClick={() => void startGroupCall(profileGroup, 'voice')}
                >
                  Start encrypted voice call
                </button>
                <button
                  className="primary"
                  disabled={
                    networkPaused ||
                    (torNetworkEnabled &&
                      !profileUsesScalableMediaRelay &&
                      (!managedOnion.active ||
                        !(prefs.nostrRelays || []).length)) ||
                    !profileGroup.mailboxSecret ||
                    call.state !== 'idle'
                  }
                  onClick={() => void startGroupCall(profileGroup, 'video')}
                >
                  Start encrypted video call
                </button>
              </>
            ) : groupCall.groupId === profileGroup.id ? (
              <>
                <strong>
                  {groupCall.participants.length} participant(s) connected
                </strong>
                <button
                  className="danger"
                  onClick={() =>
                    void groupMediaControllerRef.current?.stop(true)
                  }
                >
                  End or leave call
                </button>
              </>
            ) : (
              <p>Another encrypted group call is active.</p>
            )}
          </div>
          <section className="mailbox-panel group-mailbox-panel">
            <header>
              <div>
                <h3>Shared encrypted group multicast</h3>
                <p>
                  The group uses one shared authenticated Nostr publication
                  identity and one shared signed BEP44 object namespace. A
                  sender publishes each file or media frame once at the
                  application layer; approved recipients retrieve and reseed
                  the same encrypted object through a bounded-fanout overlay.
                  Membership, routes, and key changes are quorum committed and
                  do not depend on a creator remaining online.
                </p>
              </div>
              <button
                onClick={() => void syncGroupMailboxGroup(profileGroup)}
                disabled={!profileGroup.mailboxSecret || networkPaused}
              >
                Sync now
              </button>
            </header>
            {!profileGroup.mailboxSecret ? (
              <Empty
                icon="🔐"
                title="Waiting for a quorum commit"
                detail="An approved member must relay a committed membership state and your encrypted group-key package before this device can publish."
              />
            ) : (
              <>
                <div className="mailbox-events">
                  {(groupMailboxMessages[profileGroup.id] || []).filter(
                    (item) => !['delete', 'receipt'].includes(item.kind),
                  ).length ? (
                    (groupMailboxMessages[profileGroup.id] || [])
                      .filter(
                        (item) => !['delete', 'receipt'].includes(item.kind),
                      )
                      .map((item) => {
                        const member = (profileGroup.members || []).find(
                          (value) =>
                            value.fingerprint === item.senderFingerprint,
                        );
                        return (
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
                                  : member?.username
                                    ? `@${member.username}`
                                    : item.senderFingerprint?.slice(0, 16) ||
                                      'Approved member'}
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
                                void deleteGroupMailboxEvent(
                                  profileGroup,
                                  item,
                                )
                              }
                            >
                              Delete through group mailbox
                            </button>
                          </article>
                        );
                      })
                  ) : (
                    <Empty
                      icon="🫂"
                      title="No group messages yet"
                      detail="Approved members can publish concurrently without occupying the one-peer native session."
                    />
                  )}
                </div>
                <div className="mailbox-composer">
                  <button
                    disabled={networkPaused}
                    onClick={() => void sendGroupMailboxFile(profileGroup)}
                  >
                    ＋
                  </button>
                  <textarea
                    disabled={networkPaused}
                    value={groupMailboxDraft}
                    maxLength={MAX_CHAT_CODE_UNITS}
                    onChange={(event) =>
                      setGroupMailboxDraft(event.target.value)
                    }
                    placeholder={`Message ${profileGroup.name}`}
                  />
                  <button
                    className="primary"
                    disabled={!groupMailboxDraft.trim() || networkPaused}
                    onClick={() => void sendGroupMailboxMessage(profileGroup)}
                  >
                    Send
                  </button>
                </div>
              </>
            )}
            {groupMailboxStatus.detail && (
              <p className={`setting-note ${groupMailboxStatus.state}`}>
                {groupMailboxStatus.detail}
              </p>
            )}
          </section>
          </div>
          <section {...panel('invite')} className="mailbox-panel">
            <header>
              <div>
                <h3>Invite people</h3>
                <p>
                  Approved members can publish an expiring single-use GPQG4 capability. Public codes can require proof-of-work; private codes remain proof-of-work free unless suspicious traffic forces a stronger replacement.
                  Applicants send ML-KEM-768 sealed requests inside NIP-59, existing
                  members approve them through quorum governance, and any
                  available member can send a post-quantum admission notice
                  before completing the hybrid post-quantum onion handoff.
                </p>
              </div>
            </header>
            {profileGroup.bootstrapPending ? (
              <div className="button-row">
                <button
                  className="primary"
                  disabled={networkPaused}
                  onClick={() =>
                    void syncPendingPublicAdmission(profileGroup)
                  }
                >
                  Check quorum admission
                </button>
                <span className="setting-note">
                  Request {profileGroup.bootstrapPendingRequestId || 'pending'}
                </span>
              </div>
            ) : approved && profileGroup.mailboxSecret ? (
              <>
                <div className="field-grid">
                  <Field label="Public invitation proof-of-work">
                    <select
                      value={groupBootstrapPowDifficulty}
                      onChange={(event) =>
                        setGroupBootstrapPowDifficulty(Number(event.target.value))
                      }
                    >
                      <option value={0}>Disabled</option>
                      <option value={16}>Moderate · 16 bits</option>
                      <option value={18}>Recommended · 18 bits</option>
                      <option value={20}>Strong · 20 bits</option>
                      <option value={22}>Maximum · 22 bits</option>
                    </select>
                  </Field>
                </div>
                <div className="button-row">
                  <button
                    disabled={networkPaused || groupBootstrapStatus.state === 'testing' || !(prefs.nostrRelays || []).length}
                    onClick={() =>
                      void createPublicGroupBootstrapInvite(profileGroup, false)
                    }
                  >
                    Copy private invite link
                  </button>
                  <button
                    disabled={networkPaused || groupBootstrapStatus.state === 'testing' || !(prefs.nostrRelays || []).length}
                    onClick={() =>
                      void createPublicGroupBootstrapInvite(profileGroup, true)
                    }
                  >
                    Copy public invite link
                  </button>
                  {ready && <button onClick={() => void inviteCurrentPeerToGroup(profileGroup).catch(error => toast(error.message, 'danger'))}>
                    Invite verified connection
                  </button>}
                  <button
                    disabled={
                      networkPaused ||
                      !profileGroup.bootstrapEnabled ||
                      !profileGroup.bootstrapSecret
                    }
                    onClick={() =>
                      void syncPublicGroupJoinRequests(profileGroup)
                    }
                  >
                    Sync join requests
                  </button>
                </div>
                {profileGroup.bootstrapEnabled && (
                  <div className="security-grid">
                    <article>
                      <span>Blocked bootstrap requests</span>
                      <strong>{Number(profileGroup.bootstrapAbuseStats?.counters?.blockedTotal || 0)}</strong>
                      <small>Aggregate only; no source identifiers are retained.</small>
                    </article>
                    <article>
                      <span>Replay and rate-limit blocks</span>
                      <strong>
                        {Number(profileGroup.bootstrapAbuseStats?.counters?.replay || 0)} replay ·{' '}
                        {Number(profileGroup.bootstrapAbuseStats?.counters?.rateLimited || 0)} rate
                      </strong>
                      <small>{Number(profileGroup.bootstrapAbuseStats?.activeBackoffs || 0)} active exponential backoff(s)</small>
                    </article>
                    <article>
                      <span>Pending admission capacity</span>
                      <strong>
                        {Number(profileGroup.bootstrapAbuseStats?.currentPending || 0)} /{' '}
                        {Number(profileGroup.bootstrapAbusePolicy?.maximumPendingJoins || 32)}
                      </strong>
                      <small>ML-KEM decapsulation is blocked when the bounded queue is full.</small>
                    </article>
                    <article>
                      <span>Invitation policy</span>
                      <strong>
                        {profileGroup.bootstrapAbusePolicy?.publiclyPosted
                          ? `Public · ${Number(profileGroup.bootstrapAbusePolicy?.proofOfWorkDifficulty || 0)}-bit work`
                          : 'Private · no proof-of-work'}
                      </strong>
                      <small>Single-use capability {profileGroup.bootstrapConsumedRequestId ? 'consumed' : 'available'}.</small>
                    </article>
                  </div>
                )}
                {invite && (
                  <div className="code-box compact">
                    <span>Share the link privately so only the intended person can use it.</span>
                    <button onClick={() => void window.gpq.copyText(groupInviteLink(invite))
                      .then(() => toast('Group invite link copied', 'success'))
                      .catch(error => toast(error.message, 'danger'))}>Copy link again</button>
                    <button onClick={() => void window.gpq.copyText(invite)
                      .then(() => toast('Group invite code copied', 'success'))
                      .catch(error => toast(error.message, 'danger'))}>Copy invite code</button>
                  </div>
                )}
                {(groupBootstrapRequests[profileGroup.id] || []).length ? (
                  <div className="mailbox-events">
                    {(groupBootstrapRequests[profileGroup.id] || []).map(
                      (requestValue) => (
                        <article key={requestValue.requestId}>
                          <header>
                            <strong>
                              @{requestValue.applicant?.username || 'anonymous'}
                            </strong>
                            <time>
                              {new Date(requestValue.createdAt).toLocaleString()}
                            </time>
                          </header>
                          <small>
                            {requestValue.applicant?.fingerprint ||
                              'No verified fingerprint'}
                          </small>
                          <p>
                            {requestValue.applicant?.endpoints?.onion
                              ? 'Onion route supplied'
                              : 'Onion route will be established during admission'}{' '}
                            · temporary multicast route supplied
                          </p>
                          <button
                            className="primary"
                            disabled={networkPaused}
                            onClick={() =>
                              void proposePublicGroupAdmission(
                                profileGroup,
                                requestValue,
                              )
                            }
                          >
                            Propose quorum admission
                          </button>
                        </article>
                      ),
                    )}
                  </div>
                ) : (
                  <p className="setting-note">
                    No unprocessed public join request is currently loaded.
                  </p>
                )}
              </>
            ) : (
              <p className="setting-note">
                {approved ? 'This device has not received the committed group key yet.' : 'This device needs approved membership before it can invite anyone.'}
              </p>
            )}
            {groupBootstrapStatus.detail && (
              <p className={`setting-note ${groupBootstrapStatus.state}`}>
                {groupBootstrapStatus.detail}
              </p>
            )}
          </section>
          <div {...panel('members')} className="profile-fields">
            <div className="group-member-heading">
              <h3>Members</h3>
              <button
                disabled={networkPaused || !profileGroup.mailboxSecret}
                onClick={() =>
                  void submitGroupGovernanceProposal(
                    profileGroup,
                    'rotate_keys',
                    {},
                  ).catch((error) => toast(error.message, 'danger'))
                }
              >
                Propose key rotation
              </button>
            </div>
            {(profileGroup.members || []).length ? (
              profileGroup.members.map((member, index) => (
                <div
                  className="member"
                  key={`${member.fingerprint || member.username}-${index}`}
                >
                  <span className="avatar peer">
                    {(member.username || '?')[0]?.toUpperCase()}
                  </span>
                  <div>
                    <strong>@{member.username || 'identity hidden'}</strong>
                    <small>
                      {member.approved ? 'Approved voting member' : 'Pending'}
                      {sameDeviceFingerprint(member.fingerprint, identity?.fingerprint) ? ' · You' : ''} ·{' '}
                      {member.fingerprint
                        ? 'verified device'
                        : 'no fingerprint'}{' '}
                      ·{' '}
                      {member.mailboxNostrPubkey || member.mailboxMagnetDht
                        ? 'multicast route ready'
                        : 'route pending'}
                    </small>
                  </div>
                  {member.fingerprint &&
                    !sameDeviceFingerprint(member.fingerprint, identity?.fingerprint) && (
                      <button
                        className="danger-text"
                        disabled={networkPaused || !member.approved}
                        onClick={() =>
                          void submitGroupGovernanceProposal(
                            profileGroup,
                            'remove_member',
                            { fingerprint: member.fingerprint },
                          ).catch((error) => toast(error.message, 'danger'))
                        }
                      >
                        Propose removal
                      </button>
                    )}
                </div>
              ))
            ) : (
              <p>No members approved yet.</p>
            )}
            <p className="setting-note">
              Ownerless quorum governance epoch{' '}
              {profileGroup.governanceEpoch || 0} · state{' '}
              {(profileGroup.governanceStateHash || '').slice(0, 16) ||
                'initializing'}{' '}
              · shared multicast fanout {profileGroup.multicastFanout || 3}.
            </p>
            <p className="setting-note">
              Every approved member can propose membership, key, route, name,
              or deletion changes. Commits are hash-chained and require the
              configured member quorum; no creator must remain online.
            </p>
            {(groupGovernancePending[profileGroup.id] || []).length ? (
              <div className="governance-proposals">
                <h3>Pending quorum decisions</h3>
                {(groupGovernancePending[profileGroup.id] || []).map(
                  (entry) => {
                    const localVote = (entry.votes || []).find(
                      (vote) =>
                        vote.voterFingerprint === identity?.fingerprint,
                    );
                    return (
                      <div
                        className="member"
                        key={entry.proposal.proposalId}
                      >
                        <div>
                          <strong>
                            {governanceActionLabel(entry.proposal.action)}
                          </strong>
                          <small>
                            {entry.approvals}/{entry.threshold} approvals ·{' '}
                            {entry.rejections} rejection(s) · epoch{' '}
                            {entry.proposal.epoch}
                          </small>
                        </div>
                        {localVote ? (
                          <span>
                            Voted {localVote.approve ? 'approve' : 'reject'}
                          </span>
                        ) : (
                          <div className="button-row">
                            <button
                              className="primary"
                              disabled={networkPaused}
                              onClick={() =>
                                void voteOnGroupGovernanceProposal(
                                  profileGroup,
                                  entry.proposal,
                                  true,
                                ).catch((error) =>
                                  toast(error.message, 'danger'),
                                )
                              }
                            >
                              Approve
                            </button>
                            <button
                              className="danger-text"
                              disabled={networkPaused}
                              onClick={() =>
                                void voteOnGroupGovernanceProposal(
                                  profileGroup,
                                  entry.proposal,
                                  false,
                                ).catch((error) =>
                                  toast(error.message, 'danger'),
                                )
                              }
                            >
                              Reject
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  },
                )}
              </div>
            ) : (
              <p className="setting-note">
                No governance proposal is awaiting votes.
              </p>
            )}
          </div>
          <div {...panel('settings')}>
          <SecurityPolicyEditor
            title="Quorum-governed group security policy"
            value={groupPolicyDraft}
            onChange={setGroupPolicyDraft}
            effective={groupEffectiveConversationPolicy({
              ...profileGroup,
              securityPolicy: groupPolicyDraft,
            })}
          />
          <div className="button-row policy-governance-actions">
            <button
              className="primary"
              disabled={!profileGroup.mailboxSecret || networkPaused}
              onClick={() =>
                void submitGroupGovernanceProposal(
                  profileGroup,
                  'update_security_policy',
                  { securityPolicy: groupPolicyDraft },
                )
              }
            >
              Propose strict policy update
            </button>
            <button
              disabled={!profileGroup.mailboxSecret || networkPaused || !identity?.fingerprint}
              onClick={() =>
                void submitGroupGovernanceProposal(
                  profileGroup,
                  'update_member_security_policy',
                  {
                    fingerprint: identity.fingerprint,
                    securityPolicy: groupPolicyDraft,
                  },
                )
              }
            >
              Propose my participant policy
            </button>
            <span className="setting-note">
              The strictest approved member policy and committed group policy
              control every group session.
            </span>
          </div>
          <div className="button-row group-management-actions">
            <button
              className="danger"
              disabled={networkPaused}
              onClick={() => void removeGroup(profileGroup)}
            >
              Propose group deletion
            </button>
            <button
              disabled={!profileGroup.mailboxSecret || networkPaused}
              onClick={() => void publishGroupMulticastFile(profileGroup)}
            >
              Publish multicast file
            </button>
            <button
              disabled={!(prefs.mediaRelayUrls || []).length || networkPaused}
              onClick={() =>
                void submitGroupGovernanceProposal(
                  profileGroup,
                  'update_media_relays',
                  { relays: prefs.mediaRelayUrls || [] },
                ).catch((error) => toast(error.message, 'danger'))
              }
            >
              Propose my media relays
            </button>
            <button
              disabled={!profileGroup.mailboxSecret || networkPaused}
              onClick={() =>
                void proposeOwnGroupRouteUpdate(profileGroup).catch((error) =>
                  toast(error.message, 'danger'),
                )
              }
            >
              Publish my route update
            </button>
            {ready && (
              <button
                className="primary"
                onClick={() => void relayGroupIntroductions(profileGroup)}
              >
                Relay committed state
              </button>
            )}
          </div>
          </div>
        </div>
      </Modal>
    )}
    </>
  );
}
