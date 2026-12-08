import { enforceControllerScope } from './generated/controllerScopes.js';
import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { groupInviteCode, groupInviteLink } from '../../../../../electron/groupInviteLink.mjs';

export function createPublicGroupActions(scope) {
  scope = enforceControllerScope('createPublicGroupActions', scope);
  const {
    createOrRestoreManagedOnion,
    groupBootstrapJoinCode,
    groupBootstrapPowDifficulty,
    groupDraft,
    identity,
    identityRef,
    localContactCard,
    managedOnionRef,
    networkModeOf,
    normalizeUsername,
    onionLocalPort,
    onionVirtualPort,
    pendingBootstrapIntroductionsRef,
    prefs,
    prefsRef,
    profileGroup,
    publishGroupMailboxEvent,
    publishedBootstrapAdmissionIdsRef,
    request,
    sanitizeConversationPolicy,
    sendGroupMailboxFile,
    setGroupBootstrapInviteCode,
    setGroupBootstrapJoinCode,
    setGroupBootstrapRequests,
    setGroupBootstrapStatus,
    setGroupDraft,
    setGroups,
    setProfileGroup,
    setRole,
    submitGroupGovernanceProposal,
    toast,
    uuid,
  } = scope
const publishGroupMulticastFile = async (group) => {
    await sendGroupMailboxFile(group);
  };

  const createGroup = async () => {
    if (!identity?.fingerprint) throw new Error('The local device identity is unavailable.');
    const id = uuid();
    const mailbox = await window.gpq.createGroupMailboxIdentity({
      groupId: id,
      localFingerprint: identity.fingerprint,
    });
    const localCard = localContactCard();
    const group = await window.gpq.saveGroup({
      id,
      name: String(groupDraft.name || 'Encrypted group')
        .trim()
        .slice(0, 64),
      ownerFingerprint: '',
      governanceVersion: 1,
      governanceMode: 'quorum',
      governancePolicy: 'two-thirds',
      governanceEpoch: 0,
      governanceStateHash: '',
      governanceProposals: [],
      governanceVotes: [],
      governanceCommits: [],
      multicastFanout: 3,
      mediaRelays: (prefs.mediaRelayUrls || []).slice(0, 4),
      securityPolicy: sanitizeConversationPolicy(),
      permanent: Boolean(groupDraft.permanent),
      createdAt: new Date().toISOString(),
      mailboxSecret: mailbox.groupSecret,
      mailboxRoutingSecret: mailbox.groupRoutingSecret,
      mailboxTopic: mailbox.topic,
      mailboxKeyVersion: 1,
      rotationPendingFingerprints: [],
      removalPendingFingerprints: [],
      mailboxRotationId: '',
      rotationLastPublishedAt: '',
      mailboxRouteVersion: 1,
      mailboxRouteBundleId: '',
      routePendingFingerprints: [],
      routeLastPublishedAt: '',
      members: [
        {
          username: prefs.username,
          fingerprint: identity.fingerprint,
          approved: true,
          endpoints: localCard.endpoints,
          mailboxNostrPubkey: mailbox.nostrPubkey,
          mailboxMagnetDht: mailbox.magnetDht,
          addedAt: new Date().toISOString(),
          securityPolicy: sanitizeConversationPolicy(),
        },
      ],
    });
    setGroups((previous) => [
      ...previous.filter((item) => item.id !== group.id),
      group,
    ]);
    setGroupDraft({ name: '', permanent: true });
    return group;
  };

  const createPublicGroupBootstrapInvite = async (group, publiclyPosted = true) => {
    try {
      if (networkModeOf(prefs) === 'paused')
        throw new Error('Networking is paused');
      const relays = prefs.nostrRelays || [];
      if (!relays.length)
        throw new Error('Add at least one Nostr relay in Settings first');
      setGroupBootstrapStatus({
        groupId: group.id,
        state: 'testing',
        detail: publiclyPosted
          ? 'Creating a single-use public invitation with post-quantum encryption and proof-of-work…'
          : 'Creating a single-use private invitation without proof-of-work…',
      });
      const result = await window.gpq.createGroupBootstrapInvite({
        group,
        localFingerprint: identity.fingerprint,
        relays,
        expiresSeconds: 7 * 24 * 60 * 60,
        abusePolicy: {
          publiclyPosted,
          proofOfWorkDifficulty: publiclyPosted
            ? Number(groupBootstrapPowDifficulty || 18)
            : 0,
          maximumPendingJoins: 32,
        },
      });
      const saved = await window.gpq.saveGroup(result.group);
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== saved.id),
        saved,
      ]);
      if (profileGroup?.id === saved.id) setProfileGroup(saved);
      setGroupBootstrapInviteCode({ groupId: saved.id, code: result.inviteCode });
      await window.gpq.copyText(groupInviteLink(result.inviteCode));
      let announcementFailed = false;
      if (saved.members?.some(member => member.approved && !sameDeviceFingerprint(member.fingerprint, identity.fingerprint))) {
        try {
          await publishGroupMailboxEvent(saved, {
            kind: 'group_bootstrap_announce',
            bootstrapPubkey: result.invite.bootstrapPubkey,
            bootstrapKemPublicKey: result.group.bootstrapKemPublicKey,
            bootstrapKemPrivateKey: result.group.bootstrapKemPrivateKey,
            bootstrapCapability: result.group.bootstrapCapability,
            bootstrapCapabilityId: result.group.bootstrapCapabilityId,
            bootstrapAbusePolicy: result.group.bootstrapAbusePolicy,
            bootstrapRelays: result.invite.relays,
            inviteCreatedAt: result.invite.createdAt,
            inviteExpiresAt: result.invite.expiresAt,
            expiresSeconds: Math.max(
              60,
              Math.floor((result.invite.expiresAt - Date.now()) / 1000),
            ),
          });
        } catch {
          announcementFailed = true;
        }
      }
      setGroupBootstrapStatus({
        groupId: saved.id,
        state: 'ok',
        detail: announcementFailed
          ? 'Link copied. Other members could not be notified. Keep Ocra open to receive join requests.'
          : `Link copied. It expires ${new Date(result.invite.expiresAt).toLocaleString()}.`,
      });
      toast(`${publiclyPosted ? 'Public' : 'Private'} group invitation copied`, 'success');
    } catch (error) {
      setGroupBootstrapStatus({ groupId: group.id, state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const submitPublicGroupJoinRequest = async () => {
    try {
      const inviteCode = groupInviteCode(groupBootstrapJoinCode);
      if (networkModeOf(prefs) === 'paused')
        throw new Error('Networking is paused');
      if (!identity?.fingerprint)
        throw new Error('The local verified device identity is unavailable');
      setGroupBootstrapStatus({
        state: 'testing',
        detail: 'Validating the single-use capability, solving any required proof-of-work, and publishing an ML-KEM-768 sealed join request…',
      });
      const result = await window.gpq.publishGroupBootstrapJoin({
        inviteCode,
        localFingerprint: identity.fingerprint,
        username: prefs.username,
        endpoints: localContactCard().endpoints,
      });
      const pending = await window.gpq.saveGroup({
        id: result.invite.groupId,
        name: result.invite.groupName,
        ownerFingerprint: '',
        governanceVersion: 1,
        governanceMode: 'quorum',
        governancePolicy: 'two-thirds',
        governanceEpoch: 0,
        governanceStateHash: '',
        governanceProposals: [],
        governanceVotes: [],
        governanceCommits: [],
        permanent: true,
        createdAt: new Date().toISOString(),
        mailboxKeyVersion: 1,
        mailboxRouteVersion: 1,
        bootstrapPending: true,
        bootstrapInviteCode: inviteCode,
        bootstrapPendingRequestId: result.request.requestId,
        bootstrapRequestedAt: Date.now(),
        bootstrapReplyKemPublicKey: result.replyKemPublicKey,
        bootstrapReplyKemPrivateKey: result.replyKemPrivateKey,
        bootstrapRelays: result.invite.relays,
        members: [
          {
            username: prefs.username,
            fingerprint: identity.fingerprint,
            approved: false,
            endpoints: localContactCard().endpoints,
            mailboxNostrPubkey: result.temporaryMailbox.nostrPubkey,
            mailboxMagnetDht: result.temporaryMailbox.magnetDht,
            addedAt: new Date().toISOString(),
          },
        ],
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== pending.id),
        pending,
      ]);
      setGroupBootstrapJoinCode('');
      setGroupBootstrapStatus({
        state: 'ok',
        detail: `Join request published through ${result.accepted.length} relay(s). ${result.protection?.proofOfWorkDifficulty ? `Proof-of-work difficulty ${result.protection.proofOfWorkDifficulty} completed. ` : 'No proof-of-work was required. '}Waiting for quorum approval.`,
      });
      toast('Ownerless group join request published', 'success');
    } catch (error) {
      setGroupBootstrapStatus({ state: 'failed', detail: error.message });
      toast(error.message, 'danger');
    }
  };

  const syncPublicGroupJoinRequests = async (group, quiet = false) => {
    if (!group?.bootstrapEnabled || !group.bootstrapSecret) return [];
    try {
      if (!quiet)
        setGroupBootstrapStatus({
          groupId: group.id,
          state: 'testing',
          detail: 'Checking relays through the bounded GPQG4 admission guard…',
        });
      const result = await window.gpq.syncGroupBootstrapRequests({
        group,
        localFingerprint: identityRef.current?.fingerprint || '',
        relays: prefsRef.current?.nostrRelays || [],
        since: Date.now() - 9 * 24 * 60 * 60 * 1000,
      });
      let activeGroup = result.group
        ? await window.gpq.saveGroup(result.group)
        : group;
      if (result.rotation?.group) {
        activeGroup = await window.gpq.saveGroup(result.rotation.group);
        await publishGroupMailboxEvent(activeGroup, {
          kind: 'group_bootstrap_announce',
          bootstrapPubkey: result.rotation.invite.bootstrapPubkey,
          bootstrapKemPublicKey: activeGroup.bootstrapKemPublicKey,
          bootstrapKemPrivateKey: activeGroup.bootstrapKemPrivateKey,
          bootstrapCapability: activeGroup.bootstrapCapability,
          bootstrapCapabilityId: activeGroup.bootstrapCapabilityId,
          bootstrapAbusePolicy: activeGroup.bootstrapAbusePolicy,
          bootstrapRelays: result.rotation.invite.relays,
          inviteCreatedAt: result.rotation.invite.createdAt,
          inviteExpiresAt: result.rotation.invite.expiresAt,
          expiresSeconds: Math.max(
            60,
            Math.floor((result.rotation.invite.expiresAt - Date.now()) / 1000),
          ),
        });
        setGroupBootstrapInviteCode({ groupId: activeGroup.id, code: result.rotation.inviteCode });
      }
      if (activeGroup !== group) {
        setGroups((previous) => [
          ...previous.filter((item) => item.id !== activeGroup.id),
          activeGroup,
        ]);
        if (profileGroup?.id === activeGroup.id) setProfileGroup(activeGroup);
      }
      const processed = new Set(activeGroup.bootstrapProcessedRequestIds || []);
      for (const proposal of activeGroup.governanceProposals || []) {
        const requestId = proposal?.payload?.bootstrap?.requestId;
        if (requestId) processed.add(requestId);
      }
      const existing = new Set(
        (activeGroup.members || [])
          .map((member) => member.fingerprint)
          .filter(Boolean),
      );
      const requests = (result.requests || []).filter(
        (request) =>
          !processed.has(request.requestId) &&
          !existing.has(request.applicant?.fingerprint),
      );
      setGroupBootstrapRequests((previous) => ({
        ...previous,
        [activeGroup.id]: requests,
      }));
      if (!quiet) {
        const stats = activeGroup.bootstrapAbuseStats || result.abuseStats || {};
        const blocked = Number(stats.counters?.blockedTotal || 0);
        setGroupBootstrapStatus({
          groupId: group.id,
          state: result.rotation ? 'failed' : 'ok',
          detail: result.rotation
            ? `Suspicious bootstrap traffic triggered automatic ML-KEM key and capability rotation. The old invitation is invalid. ${blocked} request(s) have been blocked.`
            : `${requests.length} unprocessed join request(s) found through ${result.respondingRelays} relay(s). ${blocked} abusive or invalid request(s) blocked without storing source identifiers.`,
        });
      }
      return requests;
    } catch (error) {
      if (!quiet)
        setGroupBootstrapStatus({ groupId: group.id, state: 'failed', detail: error.message });
      return [];
    }
  };

  const proposePublicGroupAdmission = async (group, requestValue) => {
    try {
      const requestId = requestValue?.requestId || '';
      const applicant = requestValue?.applicant || {};
      if (!requestId || !applicant.fingerprint || !requestValue.replyPubkey || !requestValue.replyKemPublicKey)
        throw new Error('The post-quantum public group join request is incomplete');
      const member = {
        username: normalizeUsername(applicant.username),
        fingerprint: applicant.fingerprint,
        approved: true,
        endpoints: applicant.endpoints || {},
        mailboxNostrPubkey: applicant.mailboxNostrPubkey || '',
        mailboxMagnetDht: applicant.mailboxMagnetDht || '',
        addedAt: new Date().toISOString(),
      };
      await submitGroupGovernanceProposal(group, 'add_member', {
        member,
        bootstrap: {
          requestId,
          capabilityId: requestValue.capabilityId || '',
          replyPubkey: requestValue.replyPubkey,
          replyKemPublicKey: requestValue.replyKemPublicKey,
        },
      });
      setGroupBootstrapRequests((previous) => ({
        ...previous,
        [group.id]: (previous[group.id] || []).filter(
          (item) => item.requestId !== requestId,
        ),
      }));
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const publishBootstrapAdmission = async (group, commit) => {
    const bootstrap = commit?.proposal?.payload?.bootstrap;
    const member = commit?.proposal?.payload?.member;
    if (
      !group?.bootstrapEnabled ||
      !bootstrap?.requestId ||
      !bootstrap.replyPubkey ||
      !bootstrap.replyKemPublicKey ||
      !member?.fingerprint ||
      publishedBootstrapAdmissionIdsRef.current.has(commit.commitId)
    )
      return;
    publishedBootstrapAdmissionIdsRef.current.add(commit.commitId);
    try {
      if (networkModeOf(prefsRef.current) === 'paused')
        throw new Error('Networking is paused');
      const currentOnion = managedOnionRef.current;
      const onion = currentOnion?.active
        ? currentOnion
        : await createOrRestoreManagedOnion(false);
      if (!onion?.onionAddress)
        throw new Error('A managed Tor onion service is required for secure admission delivery');
      const offer = await request('createOnionOffer', {
        onionAddress: onion.onionAddress,
        virtualPort: Number(onion.virtualPort || onionVirtualPort),
        localPort: Number(onion.localPort || onionLocalPort),
      });
      pendingBootstrapIntroductionsRef.current.set(member.fingerprint, group.id);
      await window.gpq.publishGroupBootstrapAdmission({
        group,
        localFingerprint: identityRef.current?.fingerprint || '',
        commit,
        inviteCode: offer.inviteCode,
        expiresSeconds: 15 * 60,
      });
      setRole('host');
      setGroupBootstrapStatus({
        groupId: group.id,
        state: 'ok',
        detail: `Post-quantum quorum admission for @${member.username || 'new member'} published inside NIP-59. The onion handoff expires in 15 minutes.`,
      });
    } catch (error) {
      publishedBootstrapAdmissionIdsRef.current.delete(commit.commitId);
      pendingBootstrapIntroductionsRef.current.delete(member.fingerprint);
      setGroupBootstrapStatus({ groupId: group.id, state: 'failed', detail: error.message });
      throw error;
    }
  };
  return {
    publishGroupMulticastFile,
    createGroup,
    createPublicGroupBootstrapInvite,
    submitPublicGroupJoinRequest,
    syncPublicGroupJoinRequests,
    proposePublicGroupAdmission,
    publishBootstrapAdmission,
  }
}

export function createAdmissionSyncActions(scope) {
  scope = enforceControllerScope('createAdmissionSyncActions', scope);
  const {
    identityRef,
    pendingBootstrapJoinConnectionsRef,
    profileGroup,
    request,
    setGroupBootstrapStatus,
    setGroups,
    setProfileGroup,
    setRole,
    toast,
  } = scope
const syncPendingPublicAdmission = async (group, quiet = false) => {
    if (!group?.bootstrapPending || !group.bootstrapInviteCode) return false;
    try {
      if (!quiet)
        setGroupBootstrapStatus({
          groupId: group.id,
          state: 'testing',
          detail: 'Checking for a quorum-signed admission notice…',
        });
      const result = await window.gpq.syncGroupBootstrapAdmissions({
        inviteCode: group.bootstrapInviteCode,
        requestId: group.bootstrapPendingRequestId,
        group,
        since: group.bootstrapRequestedAt || Date.now() - 3 * 24 * 60 * 60 * 1000,
      });
      if (result.abuseStats) {
        const protectedGroup = await window.gpq.saveGroup({
          ...group,
          bootstrapAbuseStats: result.abuseStats,
        });
        setGroups((previous) => [
          ...previous.filter((item) => item.id !== protectedGroup.id),
          protectedGroup,
        ]);
        if (profileGroup?.id === protectedGroup.id) setProfileGroup(protectedGroup);
      }
      for (const notice of result.notices || []) {
        const commit = notice.commit;
        const previous = commit?.previousState;
        if (
          commit?.proposal?.action !== 'add_member' ||
          commit.proposal.payload?.member?.fingerprint !==
            identityRef.current?.fingerprint ||
          commit.proposal.payload?.bootstrap?.requestId !==
            group.bootstrapPendingRequestId ||
          !previous ||
          !Array.isArray(previous.members)
        )
          continue;
        const responderMember = previous.members.find(
          (memberValue) =>
            memberValue.fingerprint === notice.responderFingerprint,
        );
        if (
          !responderMember ||
          responderMember.mailboxNostrPubkey !== notice.responderPubkey
        )
          continue;
        const baseGroup = {
          id: group.id,
          name: previous.name || group.name,
          ownerFingerprint: '',
          governanceVersion: 1,
          governanceMode: 'quorum',
          governancePolicy: 'two-thirds',
          governanceEpoch: Number(previous.epoch || 0),
          governanceStateHash: commit.previousStateHash || '',
          governanceProposals: [],
          governanceVotes: [],
          governanceCommits: [],
          permanent: true,
          createdAt: group.createdAt || new Date().toISOString(),
          mailboxKeyVersion: Number(previous.mailboxKeyVersion || 1),
          members: previous.members.map((memberValue) => ({
            ...memberValue,
            approved: true,
            endpoints: {},
            mailboxMagnetDht: '',
            addedAt: new Date().toISOString(),
          })),
        };
        const verified = await window.gpq.verifyGroupGovernance({
          group: baseGroup,
          commit,
        });
        if (!verified.commit) continue;
        if (
          pendingBootstrapJoinConnectionsRef.current.has(
            group.bootstrapPendingRequestId,
          )
        )
          return true;
        pendingBootstrapJoinConnectionsRef.current.add(
          group.bootstrapPendingRequestId,
        );
        try {
          await request('joinOnion', { inviteCode: notice.inviteCode });
        } catch (error) {
          pendingBootstrapJoinConnectionsRef.current.delete(
            group.bootstrapPendingRequestId,
          );
          throw error;
        }
        setRole('join');
        setGroupBootstrapStatus({
          groupId: group.id,
          state: 'ok',
          detail: 'Quorum admission verified. Connecting through the responder’s temporary onion route for the post-quantum group-key handoff…',
        });
        toast('Quorum admission verified; secure group handoff started', 'success');
        return true;
      }
      if (!quiet)
        setGroupBootstrapStatus({
          groupId: group.id,
          state: 'ok',
          detail: `No valid admission yet. ${result.respondingRelays || 0} relay(s) responded.`,
        });
      return false;
    } catch (error) {
      if (!quiet)
        setGroupBootstrapStatus({ groupId: group.id, state: 'failed', detail: error.message });
      return false;
    }
  };
  return {
    syncPendingPublicAdmission,
  }
}

export function createGroupInvitationActions(scope) {
  scope = enforceControllerScope('createGroupInvitationActions', scope);
  const {
    contacts,
    groupInvite,
    identity,
    localContactCardFor,
    normalizeUsername,
    peerDevice,
    peerName,
    pendingGroupInvitesRef,
    prefs,
    ready,
    request,
    setGroupInvite,
    setGroups,
    toast,
  } = scope
const inviteCurrentPeerToGroup = async (group) => {
    const localMember = (group.members || []).find(
      member => member.approved && sameDeviceFingerprint(member.fingerprint, identity?.fingerprint),
    );
    if (!localMember) return toast('This device needs approved membership to invite someone to this group.', 'danger');
    if (!ready || !peerDevice?.fingerprint) return toast('Connect to someone and verify the connection first, or copy an invite link.', 'danger');
    if ((group.members || []).some(member => member.approved && sameDeviceFingerprint(member.fingerprint, peerDevice.fingerprint)))
      return toast('The connected person is already a member of this group.');
    pendingGroupInvitesRef.current.add(group.id);
    try {
      await request('sendCollaborationEvent', {
        event: {
          kind: 'group_invite',
          groupId: group.id,
          groupName: group.name,
          ownerFingerprint: '',
          inviterFingerprint: identity?.fingerprint || '',
          inviterMailboxNostrPubkey: localMember.mailboxNostrPubkey || '',
          inviterMailboxMagnetDht: localMember.mailboxMagnetDht || '',
          governanceEpoch: group.governanceEpoch || 0,
          governanceStateHash: group.governanceStateHash || '',
          members: [],
        },
      });
      toast(
        'Encrypted group invitation sent. Acceptance grants all approved members permission to receive this member’s group rendezvous routes.',
        'success',
      );
    } catch (error) {
      pendingGroupInvitesRef.current.delete(group.id);
      throw error;
    }
  };

  const answerGroupInvite = async (accept) => {
    if (!groupInvite) return;
    let groupCard = { endpoints: {} };
    let joinMailbox = { nostrPubkey: '', magnetDht: '' };
    if (accept) {
      groupCard = await localContactCardFor(peerDevice?.fingerprint || '');
      if (!groupCard?.endpoints?.onion)
        return toast(
          'A managed Tor v3 onion service is required before joining a permanent group',
          'danger',
        );
      joinMailbox = await window.gpq.createGroupMailboxIdentity({
        groupId: groupInvite.groupId,
        localFingerprint: identity.fingerprint,
      });
    }
    await request('sendCollaborationEvent', {
      event: {
        kind: 'group_vote',
        groupId: groupInvite.groupId,
        groupName: groupInvite.groupName,
        accepted: accept,
        ownerFingerprint: '',
        inviterFingerprint: groupInvite.inviterFingerprint || groupInvite.ownerFingerprint || '',
        endpoints: groupCard.endpoints,
        mailboxNostrPubkey: joinMailbox.nostrPubkey,
        mailboxMagnetDht: joinMailbox.magnetDht,
        members: [],
      },
    }).catch(() => {});
    if (accept) {
      const group = await window.gpq.saveGroup({
        id: groupInvite.groupId,
        name: groupInvite.groupName,
        ownerFingerprint: '',
        governanceVersion: 1,
        governanceMode: 'quorum',
        governancePolicy: 'two-thirds',
        governanceEpoch: Number(groupInvite.governanceEpoch || 0),
        governanceStateHash: groupInvite.governanceStateHash || '',
        governanceProposals: [],
        governanceVotes: [],
        governanceCommits: [],
        permanent: true,
        createdAt: new Date().toISOString(),
        mailboxKeyVersion: 1,
        mailboxRouteVersion: 1,
        mailboxRouteBundleId: '',
        routePendingFingerprints: [],
        routeLastPublishedAt: '',
        members: [
          {
            username: normalizeUsername(peerName),
            fingerprint: peerDevice?.fingerprint || '',
            approved: true,
            endpoints:
              contacts.find(
                (item) => item.fingerprint === peerDevice?.fingerprint,
              )?.endpoints || {},
            mailboxNostrPubkey: groupInvite.inviterMailboxNostrPubkey || '',
            mailboxMagnetDht: groupInvite.inviterMailboxMagnetDht || '',
            addedAt: new Date().toISOString(),
          },
          {
            username: prefs.username,
            fingerprint: identity.fingerprint,
            approved: false,
            endpoints: groupCard.endpoints,
            mailboxNostrPubkey: joinMailbox.nostrPubkey,
            mailboxMagnetDht: joinMailbox.magnetDht,
            addedAt: new Date().toISOString(),
          },
        ],
      });
      setGroups((previous) => [
        ...previous.filter((item) => item.id !== group.id),
        group,
      ]);
    }
    setGroupInvite(null);
  };

  const relayGroupIntroductions = async (group) => {
    if (
      !ready ||
      !(group.members || []).some(
        (member) =>
          member.approved && sameDeviceFingerprint(member.fingerprint, identity?.fingerprint),
      )
    )
      return toast('Only an approved group member can relay introductions', 'danger');
    const connectedMember = (group.members || []).find(
      (member) =>
        member.approved && sameDeviceFingerprint(member.fingerprint, peerDevice?.fingerprint),
    );
    if (!connectedMember)
      return toast(
        'The connected peer has not approved membership in this group',
        'danger',
      );
    if (!group.mailboxSecret)
      return toast('This group has no encrypted live-mailbox key', 'danger');
    const ownerCard = await localContactCardFor(peerDevice.fingerprint);
    const members = (group.members || [])
      .filter((member) => member.approved)
      .slice(0, 32)
      .map((member) => ({
        fingerprint: member.fingerprint,
        approved: true,
        endpoints:
          sameDeviceFingerprint(member.fingerprint, identity?.fingerprint)
            ? ownerCard.endpoints
            : member.endpoints || {},
        mailboxNostrPubkey: member.mailboxNostrPubkey || '',
        mailboxMagnetDht: member.mailboxMagnetDht || '',
        addedAt: member.addedAt,
      }));
    const admissionCommit = [...(group.governanceCommits || [])]
      .reverse()
      .find(
        (commit) =>
          commit?.proposal?.action === 'add_member' &&
          commit.proposal.payload?.member?.fingerprint ===
            connectedMember.fingerprint,
      );
    await request('sendCollaborationEvent', {
      event: {
        kind: 'group_intro',
        groupId: group.id,
        groupName: group.name,
        ownerFingerprint: '',
        inviterFingerprint: identity?.fingerprint || '',
        mailboxSecret: group.mailboxSecret,
        mailboxRoutingSecret: group.mailboxRoutingSecret || group.mailboxSecret,
        mailboxTopic: group.mailboxTopic,
        mailboxKeyVersion: group.mailboxKeyVersion || 1,
        bootstrapEnabled: Boolean(group.bootstrapEnabled),
        bootstrapKemPublicKey: group.bootstrapKemPublicKey || '',
        bootstrapKemPrivateKey: group.bootstrapKemPrivateKey || '',
        bootstrapCapability: group.bootstrapCapability || '',
        bootstrapCapabilityId: group.bootstrapCapabilityId || '',
        bootstrapAbusePolicy: group.bootstrapAbusePolicy || {},
        bootstrapRelays: group.bootstrapRelays || [],
        bootstrapInviteCreatedAt: group.bootstrapInviteCreatedAt || 0,
        bootstrapInviteExpiresAt: group.bootstrapInviteExpiresAt || 0,
        governanceEpoch: group.governanceEpoch || 0,
        governanceStateHash: group.governanceStateHash || '',
        governanceCommits: (group.governanceCommits || []).slice(-3),
        admissionCommit: admissionCommit || {},
        members,
      },
    });
    toast(
      'Updated encrypted group routes and mailbox key sent to the approved member',
      'success',
    );
  };
  return {
    inviteCurrentPeerToGroup,
    answerGroupInvite,
    relayGroupIntroductions,
  }
}

export function createGroupMaintenanceActions(scope) {
  scope = enforceControllerScope('createGroupMaintenanceActions', scope);
  const {
    contacts,
    setContacts,
    setGroups,
    setNetworkPrivacy,
    setPrefs,
    setPrefsDraft,
    setProfileGroup,
    setRendezvousTest,
    submitGroupGovernanceProposal,
    toast,
  } = scope
const removeGroup = async (group) => {
    const approved = (group.members || []).filter(
      (member) => member.approved && member.fingerprint,
    );
    if (approved.length > 1) {
      await submitGroupGovernanceProposal(group, 'delete_group', {
        reason: 'A member requested permanent group deletion',
      });
      return;
    }
    await window.gpq.deleteGroup(group.id);
    setGroups((previous) => previous.filter((item) => item.id !== group.id));
    for (const contact of contacts.filter((item) =>
      item.groupConsentIds?.includes(group.id),
    )) {
      const saved = await window.gpq.saveContact({
        ...contact,
        groupConsentIds: contact.groupConsentIds.filter(
          (id) => id !== group.id,
        ),
      });
      setContacts((previous) => [
        ...previous.filter((item) => item.id !== saved.id),
        saved,
      ]);
    }
    setProfileGroup(null);
  };

  const runNostrTest = async (value) => {
    setRendezvousTest({ state: 'testing', detail: 'Testing Nostr relay…' });
    try {
      const result = await window.gpq.testNostrRelay(value);
      setRendezvousTest({
        state: 'ok',
        detail: `${result.detail} ${result.latencyMs} ms`,
      });
    } catch (error) {
      setRendezvousTest({ state: 'failed', detail: error.message });
    }
  };

  const runDhtTest = async (value) => {
    setRendezvousTest({ state: 'testing', detail: 'Testing DHT bootstrap…' });
    try {
      const result = await window.gpq.testDht(value);
      setRendezvousTest({
        state: 'ok',
        detail: `${result.detail} ${result.latencyMs} ms`,
      });
    } catch (error) {
      setRendezvousTest({ state: 'failed', detail: error.message });
    }
  };

  const refreshNetworkPrivacy = async () => {
    try {
      const result = await window.gpq.refreshNetworkPrivacy();
      setNetworkPrivacy((previous) => ({ ...previous, ...(result || {}) }));
      toast('Network privacy state refreshed', 'success');
    } catch (error) {
      toast(`Network privacy refresh failed: ${error.message}`, 'danger');
    }
  };

  const runNetworkLeakTest = async () => {
    setNetworkPrivacy((previous) => ({
      ...previous,
      leakTest: { ...previous.leakTest, running: true, status: 'running' },
    }));
    try {
      const result = await window.gpq.runNetworkLeakTest();
      setNetworkPrivacy((previous) => ({ ...previous, ...(result || {}) }));
      toast(
        result?.leakTest?.policyCompliant
          ? 'Network policy probes matched the selected mode'
          : 'Network policy probes detected a mismatch',
        result?.leakTest?.policyCompliant ? 'success' : 'danger',
      );
    } catch (error) {
      setNetworkPrivacy((previous) => ({
        ...previous,
        leakTest: { ...previous.leakTest, running: false, status: 'failed' },
      }));
      toast(`Leak test failed: ${error.message}`, 'danger');
    }
  };

  const configureNetworkPrivacy = async (value) => {
    try {
      const result = await window.gpq.configureNetworkPrivacy(value);
      setNetworkPrivacy((previous) => ({ ...previous, ...(result || {}) }));
      setPrefs((previous) => ({
        ...previous,
        networkPrivacyContinuousTest: value.enabled !== false,
        networkPrivacyTestIntervalSeconds: Number(value.intervalSeconds || 300),
      }));
      setPrefsDraft((previous) => ({
        ...previous,
        networkPrivacyContinuousTest: value.enabled !== false,
        networkPrivacyTestIntervalSeconds: Number(value.intervalSeconds || 300),
      }));
    } catch (error) {
      toast(`Network privacy monitor update failed: ${error.message}`, 'danger');
    }
  };
  return {
    removeGroup,
    runNostrTest,
    runDhtTest,
    refreshNetworkPrivacy,
    runNetworkLeakTest,
    configureNetworkPrivacy,
  }
}
