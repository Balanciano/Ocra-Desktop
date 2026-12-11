import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { useCallback } from 'react'

export function useConversationCleanup(scope) {
  const {
    groupEffectiveConversationPolicy,
    peerSecurityPolicy,
    setDirectMailboxMessages,
    setGroupMailboxMessages,
    setMessages,
    setTransfers,
    strictestConversationPolicy,
    toast,
    transfers,
    updateQueue,
  } = scope
const clearConversationSessionData = useCallback(
    async ({ contact = null, group = null } = {}) => {
      const effective = group
        ? groupEffectiveConversationPolicy(group)
        : strictestConversationPolicy(
            contact?.securityPolicy || {},
            contact && peerSecurityPolicy ? peerSecurityPolicy : null,
          );
      if (!effective.autoDeleteAfterSession) return false;
      const fingerprint = contact?.fingerprint || '';
      if (fingerprint)
        await window.gpq.clearVolatileHistory(fingerprint, 'all').catch(() => {});
      const affected = transfers.filter((item) =>
        group
          ? item.groupId === group.id
          : !item.groupId &&
            (!item.peerFingerprint || item.peerFingerprint === fingerprint),
      );
      const managedPaths = affected
        .filter((item) => !item.sending && item.path)
        .map((item) => item.path);
      if (managedPaths.length)
        await window.gpq.deleteManagedFiles(managedPaths).catch(() => {});
      setTransfers((previous) =>
        previous.filter((item) =>
          group
            ? item.groupId !== group.id
            : item.groupId ||
              (item.peerFingerprint && item.peerFingerprint !== fingerprint),
        ),
      );
      updateQueue((previous) =>
        previous.filter((item) =>
          group
            ? item.groupId !== group.id
            : item.groupId ||
              (item.peerFingerprint && item.peerFingerprint !== fingerprint),
        ),
      );
      if (group) {
        setGroupMailboxMessages((previous) => ({
          ...previous,
          [group.id]: [],
        }));
      } else {
        setMessages([]);
        if (contact?.id)
          setDirectMailboxMessages((previous) => ({
            ...previous,
            [contact.id]: [],
          }));
      }
      toast(
        `Volatile ${group ? 'group' : 'contact'} session data was deleted by policy`,
        'success',
      );
      return true;
    },
    [peerSecurityPolicy, toast, transfers, updateQueue],
  );
  return {
    clearConversationSessionData,
  }
}

export function useConversationEvents(scope) {
  const {
    boundVisibleMessages,
    collaborationGenerationRef,
    collaborationPeerFingerprintRef,
    contacts,
    deletedMessageIdsRef,
    deletionApplyChainRef,
    expectedPeerFingerprintRef,
    filesClearedAtRef,
    getLocalContactCard,
    groupGovernanceProcessRef,
    groupGovernanceSubmitRef,
    groups,
    historyClearedAtRef,
    historyPeerFingerprintRef,
    historyPersistTimerRef,
    identity,
    normalizeUsername,
    peerDevice,
    peerName,
    peerTypingTimerRef,
    pendingBootstrapJoinConnectionsRef,
    pendingGroupInvitesRef,
    pendingRouteProposalRef,
    prefs,
    request,
    sanitizeChatText,
    sanitizeConversationPolicy,
    setContactConsent,
    setContacts,
    setGroupInvite,
    setGroups,
    setIdentityTransparency,
    setMessages,
    setPeerName,
    setPeerProtocolVersion,
    setPeerSecurityPolicy,
    setPeerTyping,
    setRouteProposal,
    setTransfers,
    tab,
    toast,
    transfers,
    uuid,
  } = scope
  const localContactCard = (...args) => getLocalContactCard()(...args)
const applyDeletionLocally = useCallback(
    async (operation, {
      fingerprint = collaborationPeerFingerprintRef.current,
      collaborationGeneration = collaborationGenerationRef.current,
    } = {}) => {
      const isCurrent = () => collaborationGeneration === collaborationGenerationRef.current &&
        sameDeviceFingerprint(fingerprint, collaborationPeerFingerprintRef.current);
      if (!isCurrent()) return false;
      const ownsTransfer = (item) => !item.groupId && sameDeviceFingerprint(item.peerFingerprint, fingerprint);
      const kind = operation?.kind;
      if (kind === 'delete_message') {
        deletedMessageIdsRef.current.add(operation.targetId);
        if (deletedMessageIdsRef.current.size > 4096)
          deletedMessageIdsRef.current = new Set(
            [...deletedMessageIdsRef.current].slice(-2048),
          );
        if (historyPersistTimerRef.current) {
          clearTimeout(historyPersistTimerRef.current);
          historyPersistTimerRef.current = null;
        }
        await window.gpq.deleteVolatileHistoryItem(fingerprint, operation.targetId);
        if (!isCurrent()) return false;
        setMessages((previous) =>
          previous.filter((item) => item.id !== operation.targetId),
        );
        return true;
      }
      if (kind === 'delete_file') {
        deletedMessageIdsRef.current.add(operation.targetId);
        deletedMessageIdsRef.current.add(`file-${operation.transferId}`);
        if (historyPersistTimerRef.current) {
          clearTimeout(historyPersistTimerRef.current);
          historyPersistTimerRef.current = null;
        }
        await window.gpq.deleteVolatileHistoryItem(fingerprint, `file-${operation.transferId}`);
        if (!isCurrent()) return false;
        const matching = transfers.find(
          (item) => ownsTransfer(item) && item.id === operation.transferId,
        );
        if (matching && !matching.sending && matching.path)
          await window.gpq.deleteManagedFiles([matching.path]);
        if (!isCurrent()) return false;
        setMessages((previous) =>
          previous.filter(
            (item) =>
              item.transferId !== operation.transferId &&
              item.id !== operation.targetId,
          ),
        );
        setTransfers((previous) =>
          previous.filter((item) => !ownsTransfer(item) || item.id !== operation.transferId),
        );
        return true;
      }
      if (kind === 'delete_all_messages') {
        historyClearedAtRef.current = Date.now();
        if (historyPersistTimerRef.current) {
          clearTimeout(historyPersistTimerRef.current);
          historyPersistTimerRef.current = null;
        }
        await window.gpq.clearVolatileHistory(fingerprint, 'messages');
        if (!isCurrent()) return false;
        setMessages((previous) =>
          previous.filter((item) => item.kind === 'fileOffer'),
        );
        return true;
      }
      if (kind === 'delete_all_files') {
        filesClearedAtRef.current = Date.now();
        if (historyPersistTimerRef.current) {
          clearTimeout(historyPersistTimerRef.current);
          historyPersistTimerRef.current = null;
        }
        await window.gpq.clearVolatileHistory(fingerprint, 'files');
        if (!isCurrent()) return false;
        const paths = transfers
          .filter((item) => ownsTransfer(item) && !item.sending && item.path)
          .map((item) => item.path);
        if (paths.length) await window.gpq.deleteManagedFiles(paths);
        if (!isCurrent()) return false;
        setMessages((previous) =>
          previous.filter((item) => item.kind !== 'fileOffer'),
        );
        setTransfers((previous) => previous.filter((item) => !ownsTransfer(item) || item.sending));
        return true;
      }
      if (kind === 'delete_all') {
        historyClearedAtRef.current = Date.now();
        filesClearedAtRef.current = Date.now();
        deletedMessageIdsRef.current.clear();
        if (historyPersistTimerRef.current) {
          clearTimeout(historyPersistTimerRef.current);
          historyPersistTimerRef.current = null;
        }
        await window.gpq.clearVolatileHistory(fingerprint, 'all');
        if (!isCurrent()) return false;
        const paths = transfers
          .filter((item) => ownsTransfer(item) && !item.sending && item.path)
          .map((item) => item.path);
        if (paths.length) await window.gpq.deleteManagedFiles(paths);
        if (!isCurrent()) return false;
        setMessages([]);
        setTransfers((previous) => previous.filter((item) => !ownsTransfer(item) || item.sending));
        return true;
      }
      return false;
    },
    [collaborationGenerationRef, collaborationPeerFingerprintRef, transfers],
  );

  const applyChatEvent = useCallback(
    (event) => {
      const kind = event.kind;
      if (kind === 'message') {
        const message = {
          ...event,
          id: event.id || uuid(),
          text: sanitizeChatText(event.text || ''),
          direction: event.direction || 'incoming',
          reactions: {},
          receipt: event.direction === 'outgoing' ? 'sent' : 'delivered',
        };
        setMessages((previous) =>
          boundVisibleMessages([
            ...previous.filter((item) => item.id !== message.id),
            message,
          ]),
        );
        if (message.direction === 'incoming') {
          if (prefs.readReceipts && tab === 'chat' && document.hasFocus())
            void request('markRead', { messageId: message.id }).catch(() => {});
        }
        return;
      }
      if (kind === 'edit') {
        setMessages((previous) =>
          previous.map((item) =>
            item.id === event.targetId
              ? {
                  ...item,
                  text: sanitizeChatText(event.text || ''),
                  editedAt: event.editedAt || new Date().toISOString(),
                }
              : item,
          ),
        );
        return;
      }
      if (kind === 'reaction') {
        setMessages((previous) =>
          previous.map((item) => {
            if (item.id !== event.targetId) return item;
            const reactions = { ...(item.reactions || {}) };
            const record = reactions[event.emoji] || {
              incoming: 0,
              outgoing: 0,
            };
            const side =
              event.direction === 'outgoing' ? 'outgoing' : 'incoming';
            reactions[event.emoji] = {
              ...record,
              [side]: Math.max(
                0,
                Number(record[side] || 0) + (event.add === false ? -1 : 1),
              ),
            };
            if (
              !reactions[event.emoji].incoming &&
              !reactions[event.emoji].outgoing
            )
              delete reactions[event.emoji];
            return { ...item, reactions };
          }),
        );
        return;
      }
      if (kind === 'typing') {
        if (!prefs.typingIndicators) return;
        setPeerTyping(Boolean(event.typing));
        if (peerTypingTimerRef.current)
          clearTimeout(peerTypingTimerRef.current);
        if (event.typing)
          peerTypingTimerRef.current = setTimeout(
            () => setPeerTyping(false),
            6000,
          );
        return;
      }
      if (kind === 'history_snapshot') {
        if (event.direction === 'outgoing') return;
        const incoming = Array.isArray(event.messages)
          ? event.messages
              .slice(-500)
              .filter((item) => {
                const at = Date.parse(item.sentAt || 0) || 0;
                if (deletedMessageIdsRef.current.has(item.id)) return false;
                if (item.kind === 'fileOffer')
                  return at > filesClearedAtRef.current;
                return at > historyClearedAtRef.current;
              })
              .map((item) => ({
                ...item,
                text:
                  item.kind === 'message'
                    ? sanitizeChatText(item.text || '')
                    : item.text,
                direction:
                  item.direction === 'outgoing' ? 'outgoing' : 'incoming',
                historySnapshot: true,
              }))
          : [];
        setMessages((previous) => {
          const map = new Map(previous.map((item) => [item.id, item]));
          for (const item of incoming)
            if (item.id && !map.has(item.id)) map.set(item.id, item);
          return boundVisibleMessages(
            [...map.values()].sort((a, b) =>
              String(a.sentAt || '').localeCompare(String(b.sentAt || '')),
            ),
          );
        });
        toast(
          `Restored ${incoming.length} encrypted in-memory history item(s) in one snapshot`,
          'success',
        );
        return;
      }
      if (kind === 'deletion_batch') {
        if (event.direction === 'outgoing') return;
        const fingerprint = collaborationPeerFingerprintRef.current;
        const collaborationGeneration = collaborationGenerationRef.current;
        if (!fingerprint) return;
        const operations = Array.isArray(event.operations)
          ? event.operations.slice(0, 256)
          : [];
        const applyTask = deletionApplyChainRef.current.then(async () => {
          const appliedIds = [];
          for (const operation of operations) {
            if (!operation?.id || !(await applyDeletionLocally(operation, { fingerprint, collaborationGeneration })))
              continue;
            appliedIds.push(operation.id);
          }
          if (!appliedIds.length) return;
          await request('sendCollaborationEvent', {
            event: { kind: 'deletion_ack', ids: appliedIds },
          }, { collaborationGeneration, silent: true });
          toast(
            `Applied and acknowledged ${appliedIds.length} authenticated durable deletion operation(s)`,
            'success',
          );
        });
        deletionApplyChainRef.current = applyTask.catch(() => {});
        void applyTask.catch((error) =>
          toast(
            `A durable deletion remains unacknowledged: ${error.message}`,
            'danger',
          ),
        );
        return;
      }
      if (kind === 'deletion_ack') {
        if (event.direction === 'outgoing') return;
        const fingerprint = collaborationPeerFingerprintRef.current;
        const ids = Array.isArray(event.ids) ? event.ids.slice(0, 256) : [];
        if (fingerprint && ids.length)
          void window.gpq
            .acknowledgeDeletions(fingerprint, ids)
            .then((count) => {
              if (count)
                toast(
                  `${count} durable deletion operation(s) acknowledged by the peer`,
                  'success',
                );
            })
            .catch(() => {});
        return;
      }
      if (
        [
          'delete_message',
          'delete_file',
          'delete_all_messages',
          'delete_all_files',
          'delete_all',
        ].includes(kind)
      ) {
        void applyDeletionLocally(event).catch((error) =>
          toast(`Deletion could not be completed: ${error.message}`, 'danger'),
        );
        return;
      }
      if (kind === 'security_policy_hello') {
        if (event.direction === 'outgoing') return;
        const version = Math.max(
          0,
          Math.min(999999, Math.floor(Number(event.protocolVersion || 0))),
        );
        const receivedPolicy = sanitizeConversationPolicy(event.securityPolicy);
        setPeerProtocolVersion(version);
        setPeerSecurityPolicy(receivedPolicy);
        const existing = contacts.find(
          (item) =>
            peerDevice?.fingerprint &&
            sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
        );
        if (existing)
          void window.gpq
            .saveContact({
              ...existing,
              peerSecurityPolicy: receivedPolicy,
              peerProtocolVersion: version,
              peerPolicyReceivedAt: new Date().toISOString(),
            })
            .then((saved) =>
              setContacts((previous) => [
                ...previous.filter((item) => item.id !== saved.id),
                saved,
              ]),
            )
            .catch(() => {});
        return;
      }
      if (kind === 'identity_transparency') {
        if (event.direction === 'outgoing' || event.protocol !== 'GPQ-IdentityLog/1' || !peerDevice?.fingerprint) return;
        void window.gpq
          .ingestIdentityTransparency({
            reporterFingerprint: peerDevice.fingerprint,
            expectedFingerprint:
              expectedPeerFingerprintRef.current || peerDevice.fingerprint,
            historyTail: Array.isArray(event.historyTail)
              ? event.historyTail
              : [],
            presentedRoutes:
              event.presentedRoutes && typeof event.presentedRoutes === 'object'
                ? event.presentedRoutes
                : {},
            claims: Array.isArray(event.claims) ? event.claims : [],
            witnessBundle:
              event.witnessBundle && typeof event.witnessBundle === 'object'
                ? event.witnessBundle
                : null,
            // A direct encrypted peer exchange does not itself query independent transparency
            // witnesses.  Only the explicit witness lookup path sets this to true.
            witnessesReachable: false,
          })
          .then((result) => {
            if (result?.summaries) setIdentityTransparency(result.summaries);
            const findings = (result?.peer?.warnings || []).filter(
              (item) => item.active !== false,
            );
            const dangers = findings.filter((item) => item.severity === 'danger');
            const warnings = findings.filter((item) => item.severity === 'warning');
            const notices = findings.filter((item) => item.severity === 'notice');
            const sequence = Number(result?.peer?.records?.at?.(-1)?.sequence || 0);
            const witnessAssessment = result?.summaries?.peers?.[peerDevice.fingerprint]?.witnessAssessment;
            if (result?.rejected)
              toast(
                'Identity transparency blocked a complete identity reset for this saved connection.',
                'danger',
              );
            else if (dangers.length) {
              const detail = dangers
                .slice(0, 2)
                .map((item) => `${String(item.code || 'security_alert').replaceAll('_', ' ')}: ${item.message}`)
                .join(' ');
              toast(
                `Identity transparency found ${dangers.length} active security alert${dangers.length === 1 ? '' : 's'} for this peer. ${detail}`,
                'danger',
              );
            }
            else if (warnings.length)
              toast(
                `Identity transparency found ${warnings.length} active warning${warnings.length === 1 ? '' : 's'} for this peer.`,
                'warning',
              );
            else if (notices.length && witnessAssessment?.status === 'witnesses-unavailable')
              toast(
                `Verified signed identity history through sequence ${sequence}. Independent witness quorum is pending (${Number(witnessAssessment.independentWitnesses || 0)}/${Number(witnessAssessment.requiredWitnesses || 0)}).`,
                'neutral',
              );
            else if (witnessAssessment?.status === 'witnessed')
              toast(
                `Verified signed identity history through sequence ${sequence}. ${new URLSearchParams(window.location.search).has('gpqSandbox') ? 'Sandbox witness quorum verified' : 'Independent witness quorum verified'} (${Number(witnessAssessment.independentWitnesses || 0)}/${Number(witnessAssessment.requiredWitnesses || 0)}).`,
                'success',
              );
            else
              toast(
                `Verified signed identity history through sequence ${sequence}.`,
                'success',
              );
          })
          .catch((error) =>
            toast(
              `Identity transparency verification failed: ${error.message}`,
              'danger',
            ),
          );
        return;
      }
      if (kind === 'contact_card') {
        if (event.direction === 'outgoing') return;
        const existing = contacts.find(
          (item) =>
            peerDevice?.fingerprint &&
            sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
        );
        if (existing?.peerUsernameReceivedAt) {
          if (existing.username) setPeerName(existing.username);
          return;
        }
        const username = normalizeUsername(event.username);
        if (username) setPeerName(username);
        if (username || peerDevice?.fingerprint) {
          const record = {
            id: existing?.id || uuid(),
            fingerprint: peerDevice?.fingerprint || '',
            username: username || existing?.username || '',
            peerUsernameReceivedAt: new Date().toISOString(),
          };
          void window.gpq
            .saveContact(record)
            .then((saved) =>
              setContacts((previous) => [
                ...previous.filter(
                  (item) =>
                    !sameDeviceFingerprint(item.fingerprint, saved.fingerprint) ||
                    !saved.fingerprint,
                ),
                saved,
              ]),
            )
            .catch(() => {});
        }
        return;
      }
      if (kind === 'contact_consent') {
        if (event.direction === 'outgoing') return;
        if (event.action === 'request') setContactConsent(event);
        else if (event.action === 'accept') {
          const existing = contacts.find(
            (item) =>
              peerDevice?.fingerprint &&
              sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
          );
          const record = {
            id: existing?.id || event.contactId || uuid(),
            fingerprint: peerDevice?.fingerprint || '',
            permanent: true,
            mutualConsent: true,
            routeVersion: Math.max(1, Number(existing?.routeVersion || 0)),
            routeUpdatedAt: new Date().toISOString(),
            endpoints: event.endpoints || existing?.endpoints || {},
          };
          void window.gpq
            .saveContact(record)
            .then((saved) => {
              setContacts((previous) => [
                ...previous.filter(
                  (item) =>
                    item.id !== saved.id &&
                    (!saved.fingerprint ||
                      !sameDeviceFingerprint(item.fingerprint, saved.fingerprint)),
                ),
                saved,
              ]);
              toast(
                'Permanent connection saved with mutual consent',
                'success',
              );
            })
            .catch((error) => toast(error.message, 'danger'));
        } else if (event.action === 'reject')
          toast('The peer declined permanent connection storage', 'danger');
        return;
      }
      if (kind === 'contact_route_proposal') {
        if (event.direction === 'outgoing') return;
        const existing = contacts.find(
          (item) =>
            peerDevice?.fingerprint &&
            sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint) &&
            item.mutualConsent,
        );
        const proposedVersion = Math.max(0, Number(event.routeVersion || 0));
        if (
          !existing ||
          proposedVersion <= Number(existing.routeVersion || 0)
        ) {
          void request('sendCollaborationEvent', {
            event: {
              kind: 'contact_route_vote',
              proposalId: event.proposalId,
              accepted: false,
              routeVersion: Number(existing?.routeVersion || 0),
              endpoints: {},
            },
          }).catch(() => {});
          toast(
            'Rejected a stale or unauthorized saved-route proposal',
            'danger',
          );
          return;
        }
        setRouteProposal({ ...event, routeVersion: proposedVersion });
        return;
      }
      if (kind === 'contact_route_vote') {
        if (event.direction === 'outgoing') return;
        if (
          !pendingRouteProposalRef.current ||
          event.proposalId !== pendingRouteProposalRef.current
        )
          return toast('Ignored an unexpected saved-route vote', 'danger');
        pendingRouteProposalRef.current = '';
        if (!event.accepted) {
          toast('The peer declined storing your updated routes', 'danger');
          return;
        }
        toast('The peer approved and stored your updated routes', 'success');
        return;
      }
      if (kind === 'group_invite') {
        if (
          event.direction !== 'outgoing' &&
          peerDevice?.fingerprint &&
          (event.inviterFingerprint || event.ownerFingerprint) === peerDevice.fingerprint
        )
          setGroupInvite(event);
        return;
      }
      if (kind === 'group_vote') {
        if (
          event.direction === 'outgoing' ||
          !pendingGroupInvitesRef.current.has(event.groupId)
        )
          return;
        pendingGroupInvitesRef.current.delete(event.groupId);
        const group = groups.find(
          (item) =>
            item.id === event.groupId &&
            (item.members || []).some(
              (member) =>
                member.approved &&
                member.fingerprint === identity?.fingerprint,
            ),
        );
        if (!group || !peerDevice?.fingerprint) return;
        if (!event.accepted) {
          toast('The peer declined group membership', 'danger');
          return;
        }
        const member = {
          username: normalizeUsername(peerName),
          fingerprint: peerDevice.fingerprint,
          approved: true,
          endpoints:
            event.endpoints ||
            contacts.find(
              (item) => sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
            )?.endpoints ||
            {},
          mailboxNostrPubkey: event.mailboxNostrPubkey || '',
          mailboxMagnetDht: event.mailboxMagnetDht || '',
          addedAt: new Date().toISOString(),
        };
        void groupGovernanceSubmitRef.current?.(
          group,
          'add_member',
          { member },
        ).catch((error) => toast(error.message, 'danger'));
        toast(
          'The peer accepted. An ownerless membership proposal was published for quorum approval.',
          'success',
        );
        return;
      }
      if (kind === 'group_intro') {
        if (
          event.direction === 'outgoing' ||
          !peerDevice?.fingerprint ||
          (event.inviterFingerprint || event.ownerFingerprint) !== peerDevice.fingerprint ||
          !identity?.fingerprint
        )
          return;
        const existing = groups.find((item) => item.id === event.groupId);
        void (async () => {
          let admittedState = existing?.mailboxSecret ? existing : null;
          if (!admittedState) {
            const commit = event.admissionCommit;
            const previous = commit?.previousState;
            if (
              commit?.proposal?.action !== 'add_member' ||
              commit.proposal.payload?.member?.fingerprint !==
                identity.fingerprint ||
              !previous ||
              !Array.isArray(previous.members)
            )
              throw new Error(
                'The introduction has no quorum-signed admission commit for this device',
              );
            const baseGroup = {
              id: event.groupId,
              name: previous.name || event.groupName || 'Encrypted group',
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
              createdAt: new Date().toISOString(),
              mailboxSecret: event.mailboxSecret,
              mailboxRoutingSecret:
                event.mailboxRoutingSecret || event.mailboxSecret,
              mailboxKeyVersion: Number(previous.mailboxKeyVersion || 1),
              members: previous.members.map((member) => ({
                ...member,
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
            if (!verified.commit)
              throw new Error(
                'The group admission commit failed its quorum signatures or state chain',
              );
            const appliedAdmission = await window.gpq.applyGroupGovernance({
              group: baseGroup,
              commit,
              localFingerprint: identity.fingerprint,
            });
            if (
              appliedAdmission.deleted ||
              !appliedAdmission.group?.members?.some(
                (member) =>
                  member.approved &&
                  member.fingerprint === identity.fingerprint,
              ) ||
              (event.governanceStateHash &&
                appliedAdmission.group.governanceStateHash !==
                  event.governanceStateHash)
            )
              throw new Error(
                'The relayed group state does not match the quorum admission result',
              );
            admittedState = appliedAdmission.group;
          }
          const mailbox = await window.gpq.createGroupMailboxIdentity({
            groupId: event.groupId,
            groupSecret: event.mailboxSecret,
            groupRoutingSecret:
              event.mailboxRoutingSecret || event.mailboxSecret,
            localFingerprint: identity.fingerprint,
          });
          const localCard = localContactCard();
          const authorizedMembers = new Map(
            (admittedState?.members || []).map((member) => [
              member.fingerprint,
              member,
            ]),
          );
          const relayedMembers = (Array.isArray(event.members)
            ? event.members.slice(0, 32)
            : []
          ).filter((member) => {
            const authorized = authorizedMembers.get(member.fingerprint);
            return (
              authorized?.approved &&
              authorized.mailboxNostrPubkey === member.mailboxNostrPubkey
            );
          });
          const members = [
            ...relayedMembers.filter(
              (member) => member.fingerprint !== identity.fingerprint,
            ),
            {
              ...(authorizedMembers.get(identity.fingerprint) || {}),
              username: prefs.username,
              fingerprint: identity.fingerprint,
              approved: true,
              endpoints: localCard.endpoints,
              mailboxNostrPubkey: mailbox.nostrPubkey,
              mailboxMagnetDht: mailbox.magnetDht,
              addedAt:
                authorizedMembers.get(identity.fingerprint)?.addedAt ||
                new Date().toISOString(),
            },
          ];
          const safe = {
            ...admittedState,
            id: event.groupId,
            name: admittedState?.name || event.groupName || 'Encrypted group',
            ownerFingerprint: '',
            governanceVersion: 1,
            governanceMode: 'quorum',
            governancePolicy: 'two-thirds',
            governanceEpoch: Number(
              admittedState?.governanceEpoch || event.governanceEpoch || 0,
            ),
            governanceStateHash:
              admittedState?.governanceStateHash ||
              event.governanceStateHash ||
              '',
            governanceProposals: [],
            governanceVotes: [],
            governanceCommits: [
              ...(admittedState?.governanceCommits || []),
              ...(Array.isArray(event.governanceCommits)
                ? event.governanceCommits
                : []),
            ].slice(-64),
            permanent: true,
            createdAt: existing?.createdAt || new Date().toISOString(),
            mailboxSecret: mailbox.groupSecret,
            mailboxRoutingSecret: mailbox.groupRoutingSecret,
            mailboxTopic: mailbox.topic,
            mailboxKeyVersion: Number(
              admittedState?.mailboxKeyVersion || event.mailboxKeyVersion || 1,
            ),
            mailboxRouteVersion: Number(existing?.mailboxRouteVersion || 1),
            bootstrapEnabled: Boolean(event.bootstrapEnabled),
            bootstrapSecret: event.mailboxSecret,
            bootstrapKemPublicKey: event.bootstrapKemPublicKey || '',
            bootstrapKemPrivateKey: event.bootstrapKemPrivateKey || '',
            bootstrapCapability: event.bootstrapCapability || '',
            bootstrapCapabilityId: event.bootstrapCapabilityId || '',
            bootstrapAbusePolicy: event.bootstrapAbusePolicy || {},
            bootstrapRelays: Array.isArray(event.bootstrapRelays)
              ? event.bootstrapRelays
              : [],
            bootstrapInviteCreatedAt: Number(
              event.bootstrapInviteCreatedAt || 0,
            ),
            bootstrapInviteExpiresAt: Number(
              event.bootstrapInviteExpiresAt || 0,
            ),
            mailboxRouteBundleId: '',
            routePendingFingerprints: [],
            routeLastPublishedAt: new Date().toISOString(),
            members,
          };
          const saved = await window.gpq.saveGroup(safe);
          if (existing?.bootstrapPendingRequestId)
            pendingBootstrapJoinConnectionsRef.current.delete(
              existing.bootstrapPendingRequestId,
            );
          setGroups((previous) => [
            ...previous.filter((item) => item.id !== saved.id),
            saved,
          ]);
          const routeGovernance =
            await window.gpq.createGroupGovernanceProposal({
              group: saved,
              action: 'update_route',
              payload: {
                fingerprint: identity.fingerprint,
                endpoints: localCard.endpoints,
                mailboxNostrPubkey: mailbox.nostrPubkey,
                mailboxMagnetDht: mailbox.magnetDht,
              },
              localFingerprint: identity.fingerprint,
            });
          await request('sendCollaborationEvent', {
            event: {
              kind: 'group_transport',
              groupId: saved.id,
              groupName: saved.name,
              ownerFingerprint: '',
              inviterFingerprint: peerDevice.fingerprint,
              mailboxKeyVersion: saved.mailboxKeyVersion,
              endpoints: localCard.endpoints,
              mailboxNostrPubkey: mailbox.nostrPubkey,
              mailboxMagnetDht: mailbox.magnetDht,
              governanceProposal: routeGovernance.proposal,
              governanceVote: routeGovernance.vote,
              members: [],
            },
          });
          let imported = 0;
          for (const member of saved.members || []) {
            if (
              !member.approved ||
              !member.fingerprint ||
              member.fingerprint === identity.fingerprint
            )
              continue;
            const prior = contacts.find(
              (item) => sameDeviceFingerprint(item.fingerprint, member.fingerprint),
            );
            const groupConsentIds = [
              ...new Set([...(prior?.groupConsentIds || []), saved.id]),
            ];
            const knownUsername =
              prior?.username ||
              (member.fingerprint === peerDevice.fingerprint
                ? normalizeUsername(peerName)
                : '');
            const contact = await window.gpq.saveContact({
              ...(prior || {}),
              id: prior?.id || uuid(),
              fingerprint: member.fingerprint,
              username: knownUsername,
              nickname: prior?.nickname || '',
              dateAdded: prior?.dateAdded || new Date().toISOString(),
              permanent: true,
              mutualConsent: Boolean(prior?.mutualConsent),
              groupConsentIds,
              endpoints: member.endpoints || prior?.endpoints || {},
            });
            setContacts((previous) => [
              ...previous.filter(
                (item) =>
                  item.id !== contact.id &&
                  !sameDeviceFingerprint(item.fingerprint, contact.fingerprint),
              ),
              contact,
            ]);
            imported += 1;
          }
          toast(
            `Encrypted group mailbox activated with ${imported} approved all-pairs route permission(s)`,
            'success',
          );
        })().catch((error) => toast(error.message, 'danger'));
        return;
      }
      if (kind === 'group_transport') {
        if (
          event.direction === 'outgoing' ||
          !peerDevice?.fingerprint ||
          !identity?.fingerprint
        )
          return;
        const group = groups.find((item) => item.id === event.groupId);
        if (
          !group ||
          Number(event.mailboxKeyVersion || 0) !==
            Number(group.mailboxKeyVersion || 1)
        )
          return;
        const member = (group.members || []).find(
          (item) =>
            sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint) && item.approved,
        );
        if (!member) return;
        if (event.governanceProposal && event.governanceVote) {
          void groupGovernanceProcessRef.current?.(group, [
            {
              kind: 'group_governance_proposal',
              governance: event.governanceProposal,
              sentAt: Date.now(),
            },
            {
              kind: 'group_governance_vote',
              governance: event.governanceVote,
              sentAt: Date.now() + 1,
            },
          ]).catch((error) => toast(error.message, 'danger'));
          return;
        }
        const members = [
          ...(group.members || []).filter(
            (item) => !sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
          ),
          {
            ...member,
            endpoints: event.endpoints || member.endpoints || {},
            mailboxNostrPubkey: event.mailboxNostrPubkey || member.mailboxNostrPubkey || '',
            mailboxMagnetDht: event.mailboxMagnetDht || member.mailboxMagnetDht || '',
          },
        ];
        const updated = {
          ...group,
          ownerFingerprint: '',
          members,
          mailboxRouteVersion: Number(group.mailboxRouteVersion || 1) + 1,
          mailboxRouteBundleId: uuid(),
          routePendingFingerprints: [],
          routeLastPublishedAt: new Date().toISOString(),
        };
        void window.gpq
          .saveGroup(updated)
          .then((saved) => {
            setGroups((previous) => [
              ...previous.filter((item) => item.id !== saved.id),
              saved,
            ]);
            toast(
              'An approved member refreshed its authenticated route without creator involvement',
              'success',
            );
          })
          .catch((error) => toast(error.message, 'danger'));
        return;
      }
      if (kind === 'group_delete') {
        if (event.direction === 'outgoing' || !peerDevice?.fingerprint) return;
        const existing = groups.find((item) => item.id === event.groupId);
        if (
          !existing ||
          existing.ownerFingerprint !== peerDevice.fingerprint ||
          event.ownerFingerprint !== peerDevice.fingerprint
        )
          return;
        void (async () => {
          await window.gpq.deleteGroup(event.groupId);
          setGroups((previous) =>
            previous.filter((item) => item.id !== event.groupId),
          );
          for (const contact of contacts.filter((item) =>
            item.groupConsentIds?.includes(event.groupId),
          )) {
            const saved = await window.gpq.saveContact({
              ...contact,
              groupConsentIds: contact.groupConsentIds.filter(
                (id) => id !== event.groupId,
              ),
            });
            setContacts((previous) => [
              ...previous.filter((item) => item.id !== saved.id),
              saved,
            ]);
          }
        })().catch((error) => toast(error.message, 'danger'));
        return;
      }
      if (kind === 'receipt') {
        setMessages((previous) =>
          previous.map((item) =>
            item.id === event.targetId
              ? { ...item, receipt: event.status || 'read' }
              : item,
          ),
        );
      }
    },
    [
      applyDeletionLocally,
      contacts,
      groups,
      identity?.fingerprint,
      peerDevice?.fingerprint,
      peerName,
      prefs.readReceipts,
      prefs.typingIndicators,
      prefs.username,
      request,
      tab,
      toast,
      transfers,
    ],
  );
  return {
    applyDeletionLocally,
    applyChatEvent,
  }
}
