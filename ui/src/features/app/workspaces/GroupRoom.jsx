import React, { useEffect, useId, useRef, useState } from 'react';
import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { groupInviteLink } from '../../../../../electron/groupInviteLink.mjs';
import NavIcon from '../../../visuals/NavIcon.jsx';
import { estimateHighPrivacyGroupBandwidth } from '../../../highPrivacyGroupCall.js';
import { estimateHighPrivacyRelayBandwidth } from '../../../highPrivacyRelayProtocol.js';

const groupTabs = [
  ['chat', 'Chat'], ['invite', 'Invites'], ['members', 'Members'], ['settings', 'Group settings'],
];

export function GroupRoom({ scope }) {
  const {
    Field,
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
    closeGroupRoom,
    groupProfileSection,
    setGroupProfileSection,
    openSettings,
    configureGroupInviteRelays,
    createOrRestoreManagedOnion,
    groupPolicyDraft,
    setGroupPolicyDraft,
    groupEffectiveConversationPolicy,
    submitGroupGovernanceProposal,
    identity,
    torNetworkEnabled,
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
  const headingRef = useRef(null);
  const [preparing, setPreparing] = useState('');
  const activeTab = groupProfileSection;
  useEffect(() => headingRef.current?.focus(), [profileGroup.id]);
  const invite = groupBootstrapInviteCode?.groupId === profileGroup?.id &&
    !profileGroup?.bootstrapConsumedRequestId && Number(profileGroup?.bootstrapInviteExpiresAt) > Date.now()
    ? groupBootstrapInviteCode.code : '';
  const canReusePrivate = Boolean(invite && !profileGroup?.bootstrapAbusePolicy?.publiclyPosted);
  const inviteStatus = groupBootstrapStatus.groupId === profileGroup?.id ? groupBootstrapStatus : null;
  const hasRelays = Boolean(prefs.nostrRelays?.length);
  const approved = Boolean(profileGroup?.members?.some(
    member => member.approved && sameDeviceFingerprint(member.fingerprint, identity?.fingerprint),
  ));
  const selectTab = setGroupProfileSection;
  function copyPrivateInvite() {
    if (profileGroup.bootstrapPending) {
      selectTab('invite');
      return;
    }
    if (inviteStatus?.state === 'testing') return;
    if (approved && profileGroup.mailboxSecret && canReusePrivate) {
      void window.gpq.copyText(groupInviteLink(invite)).then(() => toast('Group invite link copied', 'success'))
        .catch(error => toast(error.message, 'danger'));
    } else if (approved && profileGroup.mailboxSecret && !networkPaused && hasRelays) {
      void createPublicGroupBootstrapInvite(profileGroup, false);
    } else {
      selectTab('invite');
    }
  }
  const showSettings = (category, target) => {
    closeGroupRoom();
    openSettings(category, target);
  };
  async function prepare(kind, operation) {
    setPreparing(kind);
    try { await operation(); }
    catch (error) { toast(error.message, 'danger'); }
    finally { setPreparing(''); }
  }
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
  const highPrivacy = prefs.trafficCamouflage === 'high-privacy';
  const relayCount = profileGroup?.mediaRelays?.length || 0;
  const scalable = highPrivacy ? prefs.highPrivacyGroupRelayMode !== 'onion-mesh' :
    prefs.groupMediaTransport === 'scalable-relay' || (prefs.groupMediaTransport === 'auto' && relayCount > 0);
  const explicitRelay = !highPrivacy && prefs.groupMediaTransport === 'relay';
  const onionMesh = torNetworkEnabled && !scalable && !explicitRelay;
  const minimumRelays = highPrivacy && prefs.highPrivacyGroupRelayMode === 'split-trust' ? 2 : 1;
  const callIssue = networkPaused ? 'network' :
    !approved || !profileGroup?.mailboxSecret ? 'approval' :
    call.state !== 'idle' ? 'other-call' :
    highPrivacy && prefs.highPrivacyGroupCalls !== true ? 'high-privacy' :
    scalable && relayCount < minimumRelays ? 'media-relays' :
    torNetworkEnabled && !hasRelays ? 'signaling' :
    onionMesh && !managedOnion.active ? 'onion' : '';
  const callHelp = {
    network: 'Enable networking to start a call.',
    approval: 'Calls are available after your device receives approved membership and the group key.',
    'other-call': 'End your current call to start a group call.',
    'high-privacy': 'Enable group calls in your high-privacy settings.',
    'media-relays': `This call mode needs ${minimumRelays === 1 ? 'a quorum-approved media relay' : 'two quorum-approved media relays'}.`,
    signaling: 'Add a Nostr relay for group call signaling over Tor.',
    onion: 'Start your Tor onion service to make encrypted group calls.'
  };
  return (
    <section className="saved-conversation group-room" aria-labelledby={`${tabId}-heading`}>
      <header className="channel-header modern-channel-header group-room-header">
        <div className="header-actions">
          <button type="button" aria-label="Back to groups" title="Back to groups" onClick={() => closeGroupRoom(true)}>
            <NavIcon name="back" /><span>Back</span>
          </button>
        </div>
        <div className="conversation-heading">
            <span className="avatar peer" aria-hidden="true">
              {profileGroup.name[0]?.toUpperCase()}
            </span>
            <div>
              <h2 ref={headingRef} id={`${tabId}-heading`} tabIndex={-1}>{profileGroup.name}</h2>
              <span>{profileGroup.bootstrapPending ? 'Approval pending' : 'Encrypted group'}</span>
            </div>
        </div>
        <div className="header-actions">
          <button type="button" title={profileGroup.bootstrapPending ? 'Check admission' : 'Copy invite'}
            aria-label={profileGroup.bootstrapPending ? 'Check admission' : 'Copy invite'}
            disabled={inviteStatus?.state === 'testing'} onClick={copyPrivateInvite}>
            <NavIcon name="links" /><span>{profileGroup.bootstrapPending ? 'Check admission' : 'Copy invite'}</span>
          </button>
          <button type="button" title="Group settings" aria-label="Group settings" onClick={() => selectTab('settings')}>
            <NavIcon name="settings" /><span>Settings</span>
          </button>
        </div>
      </header>
          <div className="group-tabs" role="tablist" aria-label="Group sections">
            {groupTabs.map(([tab, label], index) => <button key={tab} type="button" role="tab"
              id={`${tabId}-tab-${tab}`} aria-selected={activeTab === tab} tabIndex={activeTab === tab ? 0 : -1}
              aria-controls={`${tabId}-panel-${tab}`} onClick={() => selectTab(tab)}
              onKeyDown={event => navigateTabs(event, index)}>{label}</button>)}
          </div>
          <div {...panel('chat')} className="group-room-chat">
          <div className="group-call-actions">
            {highPrivacy && prefs.highPrivacyGroupCalls === true && (
              <details className="group-advanced"><summary>Call bandwidth estimate</summary><p className="setting-note">
                {prefs.highPrivacyGroupCalls === true
                  ? prefs.highPrivacyGroupRelayMode === 'onion-mesh'
                    ? `High-privacy onion mesh: ${highPrivacyEstimate.outgoingMbps.toFixed(2)} Mbps outbound and ${highPrivacyEstimate.incomingMbps.toFixed(2)} Mbps inbound for ${highPrivacyEstimate.participantCount} participants.`
                    : `${prefs.highPrivacyGroupRelayMode === 'split-trust' ? 'Split-trust relay' : 'One-relay privacy'} mode: ${highPrivacyRelayEstimate.oneRelay.outgoingMbps.toFixed(2)} Mbps outbound and ${highPrivacyRelayEstimate.oneRelay.incomingMbps.toFixed(2)} Mbps inbound per device with ${highPrivacyRelayEstimate.batchSlots} constant slots. Pairwise onion would use ${highPrivacyRelayEstimate.pairwise.combinedMbps.toFixed(2)} Mbps combined per device. Lifecycle changes occur only on ${Number(prefs.highPrivacyGroupEpochMs || 2000) / 1000}-second epochs.`
                  : 'High-privacy group calls are explicitly disabled in Settings.'}
              </p></details>
            )}
            {groupCall.state === 'idle' ? (
              <>
                <div className="group-button-row">
                  <button disabled={Boolean(callIssue)} onClick={() => void startGroupCall(profileGroup, 'voice')}><NavIcon name="phone" /> Voice call</button>
                  <button disabled={Boolean(callIssue)} onClick={() => void startGroupCall(profileGroup, 'video')}><NavIcon name="video" /> Video call</button>
                </div>
                {callIssue && <div className="group-setup-note">
                  <p role="status">{callHelp[callIssue]}</p>
                  {callIssue === 'network' && <button onClick={() => showSettings()}>Network settings</button>}
                  {callIssue === 'signaling' && <button onClick={() => selectTab('invite')}>Set up relays</button>}
                  {callIssue === 'high-privacy' && <button onClick={() => showSettings('media')}>Voice and video settings</button>}
                  {callIssue === 'media-relays' && <button onClick={() => selectTab('settings')}>Group settings</button>}
                  {callIssue === 'onion' && <>
                    <button disabled={Boolean(preparing)} onClick={() => void prepare('onion', async () => {
                      if (!await createOrRestoreManagedOnion(false)) throw new Error('Could not start the onion service. Open Tor settings for details.');
                    })}>{preparing === 'onion' ? 'Starting…' : 'Start onion service'}</button>
                    <button onClick={() => showSettings('network', 'tor-service')}>Tor settings</button>
                  </>}
                </div>}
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
            <button className="group-sync-button" onClick={() => void syncGroupMailboxGroup(profileGroup)}
              disabled={!profileGroup.mailboxSecret || networkPaused}>Sync messages</button>
          </div>
          <div className="group-room-messages">
            {!profileGroup.mailboxSecret ? (
              <Empty
                icon="lock"
                title="Waiting for a quorum commit"
                detail="An approved member must relay a committed membership state and your encrypted group-key package before this device can publish."
              />
            ) : (
              <>
                <div className="mailbox-events saved-message-list" role="log" aria-label="Group messages">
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
                      icon="groups"
                      title="No group messages yet"
                      detail="Send a message to start the conversation."
                    />
                  )}
                </div>
                <form className="saved-composer group-room-composer" onSubmit={event => {
                  event.preventDefault();
                  if (!networkPaused && groupMailboxDraft.trim()) void sendGroupMailboxMessage(profileGroup);
                }}>
                  <button
                    type="button"
                    title="Attach file"
                    aria-label="Attach file"
                    disabled={networkPaused}
                    onClick={() => void sendGroupMailboxFile(profileGroup)}
                  >
                    <NavIcon name="attachment" />
                  </button>
                  <textarea
                    disabled={networkPaused}
                    value={groupMailboxDraft}
                    maxLength={MAX_CHAT_CODE_UNITS}
                    onChange={(event) =>
                      setGroupMailboxDraft(event.target.value)
                    }
                    placeholder={`Message ${profileGroup.name}`}
                    aria-label="Group message"
                    onKeyDown={event => {
                      if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing && event.keyCode !== 229) {
                        event.preventDefault();
                        event.currentTarget.form.requestSubmit();
                      }
                    }}
                  />
                  <button
                    className="primary"
                    type="submit"
                    title="Send message"
                    aria-label="Send message"
                    disabled={!groupMailboxDraft.trim() || networkPaused}
                  >
                    <NavIcon name="send" />
                  </button>
                </form>
              </>
            )}
            {groupMailboxStatus.detail && (
              <p className={`setting-note ${groupMailboxStatus.state}`}>
                {groupMailboxStatus.detail}
              </p>
            )}
          </div>
          </div>
          <section {...panel('invite')} className="mailbox-panel">
            <header>
              <div>
                <h3>Invite people</h3>
                <p>Share a single-use link. When the recipient asks to join, review their request here.</p>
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
                  Check admission
                </button>
                <span className="setting-note">
                  Request {profileGroup.bootstrapPendingRequestId || 'pending'}
                </span>
              </div>
            ) : approved && profileGroup.mailboxSecret ? (
              <>
                {networkPaused ? <div className="group-setup-note">
                  <p>Turn on networking to create an invite link.</p>
                  <button onClick={() => showSettings()}>Network settings</button>
                </div> : !hasRelays && <div className="group-setup-note">
                  <p>Invite links need a Nostr relay to carry encrypted join requests.</p>
                  <div className="group-button-row">
                    <button className="primary" disabled={Boolean(preparing)} onClick={() => void prepare('relays', configureGroupInviteRelays)}>
                      {preparing === 'relays' ? 'Saving…' : 'Use suggested relays'}
                    </button>
                    <button onClick={() => showSettings('privacy', 'nostr-relays')}>Configure relays</button>
                  </div>
                  <small>Suggested relays are relay.primal.net and offchain.pub.</small>
                </div>}
                <div className="group-button-row">
                  <button className="primary" disabled={inviteStatus?.state === 'testing' || (!canReusePrivate && (networkPaused || !hasRelays))}
                    onClick={copyPrivateInvite}>
                    <NavIcon name="links" /> Copy private invite link
                  </button>
                  {ready && <button onClick={() => void inviteCurrentPeerToGroup(profileGroup).catch(error => toast(error.message, 'danger'))}>
                    Invite verified connection
                  </button>}
                  {profileGroup.bootstrapEnabled && <button disabled={networkPaused || !profileGroup.bootstrapSecret}
                    onClick={() => void syncPublicGroupJoinRequests(profileGroup)}>Check join requests</button>}
                </div>
                <details className="group-advanced"><summary>Advanced invite options</summary>
                <div className="field-grid">
                  <Field label="Public invitation proof-of-work">
                    <select
                      value={groupBootstrapPowDifficulty}
                      onChange={(event) =>
                        setGroupBootstrapPowDifficulty(Number(event.target.value))
                      }
                    >
                      <option value={16}>Moderate · 16 bits</option>
                      <option value={18}>Recommended · 18 bits</option>
                      <option value={20}>Strong · 20 bits</option>
                      <option value={22}>Maximum · 22 bits</option>
                    </select>
                  </Field>
                </div>
                <div className="group-button-row">
                  {invite && <button disabled={networkPaused || !hasRelays || inviteStatus?.state === 'testing'}
                    onClick={() => void createPublicGroupBootstrapInvite(profileGroup, false)}>Replace private invite</button>}
                  <button
                    disabled={networkPaused || inviteStatus?.state === 'testing' || !hasRelays}
                    onClick={() =>
                      void createPublicGroupBootstrapInvite(profileGroup, true)
                    }
                  >
                    Copy public invite link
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
                    <span>Anyone with the invitation can request to join.</span>
                    <button onClick={() => void window.gpq.copyText(groupInviteLink(invite))
                      .then(() => toast('Group invite link copied', 'success'))
                      .catch(error => toast(error.message, 'danger'))}>Copy link again</button>
                    <button onClick={() => void window.gpq.copyText(invite)
                      .then(() => toast('Group invite code copied', 'success'))
                      .catch(error => toast(error.message, 'danger'))}>Copy invite code</button>
                  </div>
                )}
                </details>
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
                    No join requests to review.
                  </p>
                )}
              </>
            ) : (
              <p className="setting-note">
                {approved ? 'This device has not received the committed group key yet.' : 'This device needs approved membership before it can invite anyone.'}
              </p>
            )}
            {inviteStatus?.detail && (
              <p className={`setting-note ${inviteStatus.state}`} role="status">
                {inviteStatus.detail}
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
    </section>
  );
}
