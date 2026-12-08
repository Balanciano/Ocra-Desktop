import { enforceControllerScope } from './generated/controllerScopes.js';

import { useCallback } from 'react'

export function useGroupGovernanceEvents(scope) {
  const {
    governanceActionLabel,
    governanceApprovalThreshold,
    groupBootstrapAdmissionPublishRef,
    groupsRef,
    identity,
    networkModeOf,
    prefs,
    profileGroup,
    setGroupGovernancePending,
    setGroups,
    setProfileGroup,
    toast,
  } = scope
const publishGroupGovernanceEnvelope = useCallback(
    async (group, kind, governance) => {
      if (!group?.mailboxSecret || !identity?.fingerprint)
        throw new Error('The autonomous group mailbox is unavailable');
      const mode = networkModeOf(prefs);
      if (mode === 'paused') throw new Error('Networking is paused');
      if (mode === 'tor' && !(prefs.nostrRelays || []).length)
        throw new Error('Autonomous group governance over Tor requires a configured Nostr relay');
      const transports =
        mode === 'tor'
          ? ['nostr']
          : (prefs.nostrRelays || []).length
            ? ['nostr', 'dht']
            : ['dht'];
      return await window.gpq.publishGroupMailbox({
        groupId: group.id,
        groupSecret: group.mailboxSecret,
        groupRoutingSecret: group.mailboxRoutingSecret || group.mailboxSecret,
        localFingerprint: identity.fingerprint,
        relays: prefs.nostrRelays || [],
        transports,
        event: { kind, governance, expiresSeconds: 30 * 24 * 60 * 60 },
      });
    },
    [identity?.fingerprint, prefs.networkMode, prefs.nostrRelays, prefs.torOnly],
  );

  const processGroupGovernanceEvents = useCallback(
    async (groupValue, incoming) => {
      let group = groupsRef.current.find((item) => item.id === groupValue.id) || groupValue;
      const proposals = new Map(
        (group.governanceProposals || [])
          .filter((item) => item?.proposalId)
          .map((item) => [item.proposalId, item]),
      );
      const votes = new Map();
      for (const vote of group.governanceVotes || []) {
        if (!vote?.proposalId || !vote?.voterFingerprint) continue;
        votes.set(`${vote.proposalId}:${vote.voterFingerprint}`, vote);
      }
      const committedIds = new Set(
        (group.governanceCommits || []).map((item) => item?.commitId).filter(Boolean),
      );
      const events = (Array.isArray(incoming) ? incoming : [])
        .filter((event) => event?.governance)
        .sort((left, right) => Number(left.sentAt || 0) - Number(right.sentAt || 0));
      for (const event of events) {
        if (event.kind === 'group_governance_proposal') {
          const proposal = event.governance;
          const checked = await window.gpq.verifyGroupGovernance({ group, proposal });
          if (checked.proposal) proposals.set(proposal.proposalId, proposal);
          continue;
        }
        if (event.kind === 'group_governance_vote') {
          const vote = event.governance;
          const proposal = proposals.get(vote.proposalId);
          if (!proposal) continue;
          const checked = await window.gpq.verifyGroupGovernance({ group, proposal, vote });
          if (checked.vote)
            votes.set(`${vote.proposalId}:${vote.voterFingerprint}`, vote);
          continue;
        }
        if (event.kind === 'group_governance_commit') {
          const commit = event.governance;
          if (committedIds.has(commit.commitId)) continue;
          const applied = await window.gpq.applyGroupGovernance({
            group,
            commit,
            localFingerprint: identity.fingerprint,
          }).catch(() => null);
          if (!applied) continue;
          if (applied.deleted) {
            await window.gpq.deleteGroup(group.id).catch(() => {});
            setGroups((previous) => previous.filter((item) => item.id !== group.id));
            if (profileGroup?.id === group.id) setProfileGroup(null);
            setGroupGovernancePending((previous) => ({ ...previous, [group.id]: [] }));
            toast(applied.removed ? 'A quorum removed this device from the group' : 'The group was deleted by quorum', 'danger');
            return null;
          }
          const committedBootstrapRequestId =
            commit.proposal?.payload?.bootstrap?.requestId || '';
          group = await window.gpq.saveGroup({
            ...applied.group,
            bootstrapProcessedRequestIds: committedBootstrapRequestId
              ? [
                  ...(group.bootstrapProcessedRequestIds || []),
                  committedBootstrapRequestId,
                ]
              : group.bootstrapProcessedRequestIds || [],
            bootstrapPendingRequestIds: committedBootstrapRequestId
              ? (group.bootstrapPendingRequestIds || []).filter(
                  (requestId) => requestId !== committedBootstrapRequestId,
                )
              : group.bootstrapPendingRequestIds || [],
          });
          if (
            commit.proposal?.action === 'add_member' &&
            commit.proposal?.payload?.bootstrap
          )
            void groupBootstrapAdmissionPublishRef.current?.(
              group,
              commit,
            ).catch(() => {});
          proposals.delete(commit.proposal?.proposalId);
          for (const key of [...votes.keys()]) {
            if (key.startsWith(`${commit.proposal?.proposalId}:`)) votes.delete(key);
          }
          committedIds.add(commit.commitId);
        }
      }
      const pendingVotes = [...votes.values()];
      group = await window.gpq.saveGroup({
        ...group,
        ownerFingerprint: '',
        governanceMode: 'quorum',
        governanceProposals: [...proposals.values()].slice(-64),
        governanceVotes: pendingVotes.slice(-256),
      });
      let finalized = false;
      for (const proposal of proposals.values()) {
        const proposalVotes = pendingVotes.filter(
          (vote) => vote.proposalId === proposal.proposalId,
        );
        const approvals = proposalVotes.filter((vote) => vote.approve).length;
        const threshold = governanceApprovalThreshold(group, proposal.action, proposal.payload || {});
        if (approvals < threshold) continue;
        try {
          const finalizedResult = await window.gpq.finalizeGroupGovernance({
            group,
            proposal,
            votes: proposalVotes,
            localFingerprint: identity.fingerprint,
          });
          await publishGroupGovernanceEnvelope(
            group,
            'group_governance_commit',
            finalizedResult.commit,
          );
          const applied = await window.gpq.applyGroupGovernance({
            group,
            commit: finalizedResult.commit,
            localFingerprint: identity.fingerprint,
          });
          if (applied.deleted) {
            await window.gpq.deleteGroup(group.id).catch(() => {});
            setGroups((previous) => previous.filter((item) => item.id !== group.id));
            if (profileGroup?.id === group.id) setProfileGroup(null);
            return null;
          }
          const committedBootstrapRequestId =
            finalizedResult.commit.proposal?.payload?.bootstrap?.requestId || '';
          group = await window.gpq.saveGroup({
            ...applied.group,
            bootstrapProcessedRequestIds: committedBootstrapRequestId
              ? [
                  ...(group.bootstrapProcessedRequestIds || []),
                  committedBootstrapRequestId,
                ]
              : group.bootstrapProcessedRequestIds || [],
            bootstrapPendingRequestIds: committedBootstrapRequestId
              ? (group.bootstrapPendingRequestIds || []).filter(
                  (requestId) => requestId !== committedBootstrapRequestId,
                )
              : group.bootstrapPendingRequestIds || [],
          });
          if (
            finalizedResult.commit.proposal?.action === 'add_member' &&
            finalizedResult.commit.proposal?.payload?.bootstrap
          )
            void groupBootstrapAdmissionPublishRef.current?.(
              group,
              finalizedResult.commit,
            ).catch(() => {});
          proposals.delete(proposal.proposalId);
          for (const key of [...votes.keys()]) {
            if (key.startsWith(`${proposal.proposalId}:`)) votes.delete(key);
          }
          finalized = true;
          toast(`${governanceActionLabel(proposal.action)} committed with quorum`, 'success');
          break;
        } catch {}
      }
      group = await window.gpq.saveGroup({
        ...group,
        governanceProposals: [...proposals.values()].slice(-64),
        governanceVotes: [...votes.values()].slice(-256),
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== group.id),
        group,
      ]);
      if (profileGroup?.id === group.id) setProfileGroup(group);
      setGroupGovernancePending((previous) => ({
        ...previous,
        [group.id]: [...proposals.values()].map((proposal) => {
          const proposalVotes = [...votes.values()].filter(
            (vote) => vote.proposalId === proposal.proposalId,
          );
          const eligibleVotes = proposalVotes.filter(
            (vote) =>
              proposal.action !== 'remove_member' ||
              vote.voterFingerprint !== proposal.payload?.fingerprint,
          );
          return {
            proposal,
            votes: proposalVotes,
            approvals: eligibleVotes.filter((vote) => vote.approve).length,
            rejections: eligibleVotes.filter((vote) => !vote.approve).length,
            threshold: governanceApprovalThreshold(group, proposal.action, proposal.payload || {}),
          };
        }),
      }));
      return { group, finalized };
    },
    [identity?.fingerprint, profileGroup?.id, publishGroupGovernanceEnvelope, toast],
  );
  return {
    publishGroupGovernanceEnvelope,
    processGroupGovernanceEvents,
  }
}

export function useGroupMailboxSync(scope) {
  const {
    applyMailboxEvents,
    eraseMailboxFilesRemovedByEvents,
    groupMailboxMessages,
    groupMediaControllerRef,
    identity,
    isGroupCallMailboxEvent,
    mailboxSyncingGroupsRef,
    networkModeOf,
    prefs,
    processGroupGovernanceEvents,
    profileGroup,
    setGroupMailboxMessages,
    setGroupMailboxStatus,
    setGroups,
    setProfileGroup,
  } = scope
const syncGroupMailboxGroup = useCallback(
    async (group, quiet = false, sinceSeconds = null) => {
      if (
        !group?.id ||
        !group.mailboxSecret ||
        !identity?.fingerprint ||
        networkModeOf(prefs) === 'paused' ||
        mailboxSyncingGroupsRef.current.has(group.id)
      )
        return;
      mailboxSyncingGroupsRef.current.add(group.id);
      if (!quiet)
        setGroupMailboxStatus({
          state: 'testing',
          detail: 'Synchronizing multi-member encrypted mailbox…',
        });
      try {
        const result = await window.gpq.syncGroupMailbox({
          groupId: group.id,
          groupSecret: group.mailboxSecret,
          groupRoutingSecret: group.mailboxRoutingSecret || group.mailboxSecret,
          localFingerprint: identity.fingerprint,
          relays: prefs.nostrRelays || [],
          members: group.members || [],
          since: Number.isSafeInteger(sinceSeconds)
            ? sinceSeconds
            : Math.floor((Date.now() - 30 * 24 * 60 * 60 * 1000) / 1000),
        });
        const bootstrapAnnouncements = result.events
          .filter((event) => event.kind === 'group_bootstrap_announce')
          .sort((left, right) => Number(left.sentAt || 0) - Number(right.sentAt || 0));
        if (bootstrapAnnouncements.length) {
          const latestBootstrap = bootstrapAnnouncements.at(-1);
          group = await window.gpq.saveGroup({
            ...group,
            bootstrapEnabled: true,
            bootstrapSecret: group.mailboxSecret,
            bootstrapKemPublicKey: latestBootstrap.bootstrapKemPublicKey || '',
            bootstrapKemPrivateKey: latestBootstrap.bootstrapKemPrivateKey || '',
            bootstrapCapability: latestBootstrap.bootstrapCapability || '',
            bootstrapCapabilityId: latestBootstrap.bootstrapCapabilityId || '',
            bootstrapAbusePolicy: latestBootstrap.bootstrapAbusePolicy || {},
            bootstrapConsumedCapabilityId: '',
            bootstrapConsumedRequestId: '',
            bootstrapPendingRequestIds: [],
            bootstrapRelays: latestBootstrap.bootstrapRelays || [],
            bootstrapInviteCreatedAt: Number(
              latestBootstrap.inviteCreatedAt || 0,
            ),
            bootstrapInviteExpiresAt: Number(
              latestBootstrap.inviteExpiresAt || 0,
            ),
          });
          setGroups((previous) => [
            ...previous.filter((item) => item.id !== group.id),
            group,
          ]);
          if (profileGroup?.id === group.id) setProfileGroup(group);
        }
        const callEvents = result.events.filter(isGroupCallMailboxEvent);
        if (callEvents.length)
          await groupMediaControllerRef.current?.handleEvents(
            group,
            callEvents,
          );
        const governanceEvents = result.events.filter((event) =>
          ['group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(event.kind),
        );
        if (
          governanceEvents.length ||
          (group.governanceProposals || []).length ||
          (group.governanceVotes || []).length
        ) {
          const processed = await processGroupGovernanceEvents(
            group,
            governanceEvents,
          );
          if (!processed) return;
        }
        const visibleEvents = result.events.filter(
          (event) =>
            !isGroupCallMailboxEvent(event) &&
            !['group_bootstrap_announce', 'group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(event.kind),
        );
        await eraseMailboxFilesRemovedByEvents(
          groupMailboxMessages[group.id],
          visibleEvents,
        );
        setGroupMailboxMessages((previous) => ({
          ...previous,
          [group.id]: applyMailboxEvents(
            previous[group.id],
            visibleEvents,
            identity.fingerprint,
          ),
        }));
        if (!quiet)
          setGroupMailboxStatus({
            state: 'ok',
            detail: `Synchronized ${visibleEvents.length} message event(s) and ${callEvents.length} call event(s) from ${result.membersChecked} member route(s)${result.errors?.length ? ` · ${result.errors.join(' · ')}` : ''}`,
          });
      } catch (error) {
        if (!quiet)
          setGroupMailboxStatus({ state: 'failed', detail: error.message });
      } finally {
        mailboxSyncingGroupsRef.current.delete(group.id);
      }
    },
    [
      groupMailboxMessages,
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
      processGroupGovernanceEvents,
      profileGroup?.id,
    ],
  );
  return {
    syncGroupMailboxGroup,
  }
}

export function useGroupMailboxPublish(scope) {
  const {
    applyMailboxEvents,
    governanceActionLabel,
    identity,
    localContactCard,
    networkModeOf,
    prefs,
    processGroupGovernanceEvents,
    profileGroup,
    publishGroupGovernanceEnvelope,
    setGroupMailboxMessages,
    setGroupMailboxStatus,
    setGroups,
    setProfileGroup,
    toast,
  } = scope
const publishGroupMailboxEvent = useCallback(
    async (group, event) => {
      if (!group?.mailboxSecret || !identity?.fingerprint)
        throw new Error('The approved group mailbox key has not been received');
      if (networkModeOf(prefs) === 'paused')
        throw new Error(
          'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
        );
      const transports =
        networkModeOf(prefs) === 'tor'
          ? ['nostr']
          : (prefs.nostrRelays || []).length
            ? ['nostr', 'dht']
            : ['dht'];
      if (networkModeOf(prefs) === 'tor' && !(prefs.nostrRelays || []).length)
        throw new Error(
          'Tor group mailbox delivery needs at least one Nostr relay configured in Settings',
        );
      setGroupMailboxStatus({
        state: 'testing',
        detail: 'Publishing authenticated group event…',
      });
      const result = await window.gpq.publishGroupMailbox({
        groupId: group.id,
        groupSecret: group.mailboxSecret,
        groupRoutingSecret: group.mailboxRoutingSecret || group.mailboxSecret,
        localFingerprint: identity.fingerprint,
        relays: prefs.nostrRelays || [],
        transports,
        event,
      });
      setGroupMailboxMessages((previous) => ({
        ...previous,
        [group.id]: applyMailboxEvents(
          previous[group.id],
          [{ ...result.event, direction: 'outgoing' }],
          identity.fingerprint,
        ),
      }));
      const self = (group.members || []).find(
        (member) => member.fingerprint === identity.fingerprint,
      );
      if (
        !self ||
        self.mailboxNostrPubkey !== result.publicIdentity.nostrPubkey ||
        self.mailboxMagnetDht !== result.publicIdentity.magnetDht
      ) {
        const updated = {
          ...group,
          members: [
            ...(group.members || []).filter(
              (member) => member.fingerprint !== identity.fingerprint,
            ),
            {
              ...(self || {}),
              username: prefs.username,
              fingerprint: identity.fingerprint,
              approved: true,
              endpoints: localContactCard().endpoints,
              mailboxNostrPubkey: result.publicIdentity.nostrPubkey,
              mailboxMagnetDht: result.publicIdentity.magnetDht,
              addedAt: self?.addedAt || new Date().toISOString(),
            },
          ],
        };
        const saved = await window.gpq.saveGroup(updated);
        setGroups((previous) => [
          ...previous.filter((item) => item.id !== saved.id),
          saved,
        ]);
        if (profileGroup?.id === saved.id) setProfileGroup(saved);
      }
      setGroupMailboxStatus({
        state: 'ok',
        detail: `Published through ${[result.nostr && 'Nostr', result.dht && 'DHT'].filter(Boolean).join(' + ')}${result.errors?.length ? ` · ${result.errors.join(' · ')}` : ''}`,
      });
      return result;
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
      prefs.username,
      profileGroup?.id,
    ],
  );

  const submitGroupGovernanceProposal = useCallback(
    async (group, action, payload = {}) => {
      const created = await window.gpq.createGroupGovernanceProposal({
        group,
        action,
        payload,
        localFingerprint: identity.fingerprint,
      });
      await publishGroupGovernanceEnvelope(
        group,
        'group_governance_proposal',
        created.proposal,
      );
      await publishGroupGovernanceEnvelope(
        group,
        'group_governance_vote',
        created.vote,
      );
      await processGroupGovernanceEvents(group, [
        {
          kind: 'group_governance_proposal',
          governance: created.proposal,
          sentAt: Date.now(),
        },
        {
          kind: 'group_governance_vote',
          governance: created.vote,
          sentAt: Date.now() + 1,
        },
      ]);
      toast(
        `${governanceActionLabel(action)} proposed; ${created.threshold} approval(s) are required`,
        'success',
      );
      return created.proposal;
    },
    [identity?.fingerprint, processGroupGovernanceEvents, publishGroupGovernanceEnvelope, toast],
  );
  return {
    publishGroupMailboxEvent,
    submitGroupGovernanceProposal,
  }
}

export function useGroupMediaPublishing(scope) {
  const {
    identity,
    localContactCard,
    networkModeOf,
    prefs,
    processGroupGovernanceEvents,
    publishGroupGovernanceEnvelope,
    submitGroupGovernanceProposal,
    toast,
  } = scope
const voteOnGroupGovernanceProposal = useCallback(
    async (group, proposal, approve) => {
      if (approve) {
        const proposalById = new Map(
          (group.governanceProposals || []).map((item) => [item.proposalId, item]),
        );
        const conflictingApproval = (group.governanceVotes || []).find((vote) => {
          if (!vote.approve || vote.voterFingerprint !== identity.fingerprint || vote.proposalId === proposal.proposalId)
            return false;
          const other = proposalById.get(vote.proposalId);
          return other && Number(other.epoch) === Number(proposal.epoch);
        });
        if (conflictingApproval)
          throw new Error('This device already approved a different proposal for the same governance epoch');
      }
      const created = await window.gpq.createGroupGovernanceVote({
        group,
        proposal,
        approve,
        localFingerprint: identity.fingerprint,
      });
      await publishGroupGovernanceEnvelope(
        group,
        'group_governance_vote',
        created.vote,
      );
      await processGroupGovernanceEvents(group, [
        {
          kind: 'group_governance_vote',
          governance: created.vote,
          sentAt: Date.now(),
        },
      ]);
      toast(approve ? 'Governance approval published' : 'Governance rejection published', approve ? 'success' : 'danger');
    },
    [identity?.fingerprint, processGroupGovernanceEvents, publishGroupGovernanceEnvelope, toast],
  );

  const proposeOwnGroupRouteUpdate = useCallback(
    async (group) => {
      if (!identity?.fingerprint)
        throw new Error('The local verified device identity is unavailable');
      const mailbox = await window.gpq.createGroupMailboxIdentity({
        groupId: group.id,
        groupSecret: group.mailboxSecret,
        groupRoutingSecret:
          group.mailboxRoutingSecret || group.mailboxSecret,
        localFingerprint: identity.fingerprint,
      });
      const endpoints = localContactCard().endpoints;
      await submitGroupGovernanceProposal(group, 'update_route', {
        fingerprint: identity.fingerprint,
        endpoints,
        mailboxNostrPubkey: mailbox.nostrPubkey,
        mailboxMagnetDht: mailbox.magnetDht,
      });
    },
    [identity?.fingerprint, localContactCard, submitGroupGovernanceProposal],
  );


  const publishGroupMediaEvent = useCallback(
    async (group, event) => {
      if (!group?.mailboxSecret || !identity?.fingerprint)
        throw new Error('The approved group mailbox key has not been received');
      const mode = networkModeOf(prefs);
      if (mode === 'paused') throw new Error('Networking is paused');
      if (
        (group.members || []).some(
          (member) =>
            member.approved &&
            member.fingerprint !== identity.fingerprint &&
            (!member.mailboxNostrPubkey ||
              (mode === 'direct' && !member.mailboxMagnetDht)),
        )
      )
        throw new Error(
          'Every approved group member needs an authenticated mailbox route before mesh signaling',
        );
      if (mode === 'tor' && !(prefs.nostrRelays || []).length)
        throw new Error(
          'Tor group signaling needs at least one Nostr relay configured in Settings',
        );
      const transports =
        mode === 'tor'
          ? ['nostr']
          : (prefs.nostrRelays || []).length
            ? ['nostr', 'dht']
            : ['dht'];
      return await window.gpq.publishGroupMailbox({
        groupId: group.id,
        groupSecret: group.mailboxSecret,
        groupRoutingSecret: group.mailboxRoutingSecret || group.mailboxSecret,
        localFingerprint: identity.fingerprint,
        relays: prefs.nostrRelays || [],
        transports,
        event,
      });
    },
    [
      identity?.fingerprint,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.torOnly,
    ],
  );
  return {
    voteOnGroupGovernanceProposal,
    proposeOwnGroupRouteUpdate,
    publishGroupMediaEvent,
  }
}

export function createGroupMessageActions(scope) {
  scope = enforceControllerScope('createGroupMessageActions', scope);
  const {
    groupMailboxDrafts,
    publishGroupMailboxEvent,
    sanitizeChatText,
    setGroupMailboxDrafts,
    setGroupMailboxMessages,
    setGroupMailboxStatus,
    toast,
  } = scope
const sendGroupMailboxMessage = async (group) => {
    const draft = groupMailboxDrafts[group.id] || '';
    const text = sanitizeChatText(draft).trim();
    if (!text) return;
    try {
      await publishGroupMailboxEvent(group, {
        kind: 'message',
        text,
        expiresSeconds: 900,
      });
      setGroupMailboxDrafts(previous => {
        if (previous[group.id] !== draft) return previous;
        const next = { ...previous };
        delete next[group.id];
        return next;
      });
    } catch (error) {
      setGroupMailboxStatus({ state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const sendGroupMailboxFile = async (group) => {
    const filePath = await window.gpq.selectFile();
    if (!filePath) return;
    try {
      await publishGroupMailboxEvent(group, {
        kind: 'file',
        filePath,
        expiresSeconds: 900,
      });
    } catch (error) {
      setGroupMailboxStatus({ state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const deleteGroupMailboxEvent = async (group, event) => {
    try {
      await publishGroupMailboxEvent(group, {
        kind: 'delete',
        targetId: event.id,
        deleteKind: event.kind === 'file' ? 'file' : 'message',
        expiresSeconds: 900,
      });
      if (event.kind === 'file' && event.path)
        await window.gpq.deleteManagedFiles([event.path]);
      setGroupMailboxMessages((previous) => ({
        ...previous,
        [group.id]: (previous[group.id] || []).filter(
          (item) => item.id !== event.id,
        ),
      }));
    } catch (error) {
      toast(error.message, 'danger');
    }
  };
  return {
    sendGroupMailboxMessage,
    sendGroupMailboxFile,
    deleteGroupMailboxEvent,
  }
}
