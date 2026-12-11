import { isMessageVisibleAt } from '../../../messageExpiry.js'
import { enforceControllerScope } from './generated/controllerScopes.js';

export function createContactActions(scope) {
  scope = enforceControllerScope('createContactActions', scope);
  const {
    EmojiPane,
    applyDeletionLocally,
    collaborationGenerationRef,
    contactConsent,
    contactDraft,
    contactLinkInput,
    contacts,
    defaultPrefs,
    endCall,
    historyPeerFingerprintRef,
    localContactCardFor,
    messages,
    normalizeUsername,
    parseContactLink,
    peerDevice,
    pendingRouteProposalRef,
    prefs,
    react,
    reactionTarget,
    ready,
    request,
    routeProposal,
    sanitizeConversationPolicy,
    setContactConsent,
    setContactDraft,
    setContactLinkInput,
    setContacts,
    setDestructiveConfirm,
    setMessages,
    setPrefs,
    setPrefsDraft,
    setProfileContact,
    setReactionTarget,
    setRouteProposal,
    setTransferQueue,
    setTransfers,
    setView,
    toast,
    transfers,
    useMemo,
    uuid,
  } = scope
const importContact = async () => {
    try {
      const parsed = parseContactLink(contactLinkInput);
      const saved = await window.gpq.saveContact({
        id: uuid(),
        username: parsed.username,
        nickname: '',
        dateAdded: new Date().toISOString(),
        permanent: false,
        mutualConsent: false,
        endpoints: parsed.endpoints,
      });
      setContacts((previous) => [...previous, saved]);
      setContactLinkInput('');
      editContact(saved);
      toast(
        'Encrypted contact card saved locally. The card itself does not establish a transport.',
        'success',
      );
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const saveContactDraft = async () => {
    try {
      const existing = contacts.find((item) => item.id === contactDraft.id);
      const saved = await window.gpq.saveContact({
        ...(existing || {}),
        id: contactDraft.id || uuid(),
        fingerprint: contactDraft.fingerprint || '',
        username: normalizeUsername(contactDraft.username),
        nickname: contactDraft.nickname,
        dateAdded: contactDraft.dateAdded || new Date().toISOString(),
        permanent: Boolean(contactDraft.permanent),
        mutualConsent: Boolean(contactDraft.mutualConsent),
        endpoints: {
          onion: contactDraft.onion,
          nostrRelays: String(contactDraft.nostrRelays || '')
            .split(/[\r\n,]+/)
            .map((item) => item.trim())
            .filter(Boolean),
          nostrPubkey: contactDraft.nostrPubkey || '',
          rendezvousSecret: contactDraft.rendezvousSecret || '',
          nostrTopic: contactDraft.nostrTopic || '',
          magnetDht: contactDraft.magnetDht,
          googleStun: Boolean(contactDraft.googleStun),
        },
        securityPolicy: sanitizeConversationPolicy(contactDraft.securityPolicy || {}),
      });
      setContacts((previous) => [
        ...previous.filter((item) => item.id !== saved.id),
        saved,
      ]);
      setProfileContact(saved);
      toast('Connection record encrypted and saved locally', 'success');
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const editContact = (contact) => {
    setContactDraft({
      id: contact.id,
      fingerprint: contact.fingerprint || '',
      username: contact.username || '',
      nickname: contact.nickname || '',
      dateAdded: contact.dateAdded,
      localUsernameSharedAt: contact.localUsernameSharedAt || '',
      peerUsernameReceivedAt: contact.peerUsernameReceivedAt || '',
      routeVersion: Number(contact.routeVersion || 0),
      routeUpdatedAt: contact.routeUpdatedAt || '',
      routeHealth: contact.routeHealth || {},
      onion: contact.endpoints?.onion || '',
      nostrRelays: (contact.endpoints?.nostrRelays || []).join('\n'),
      nostrPubkey: contact.endpoints?.nostrPubkey || '',
      rendezvousSecret: contact.endpoints?.rendezvousSecret || '',
      nostrTopic: contact.endpoints?.nostrTopic || '',
      magnetDht: contact.endpoints?.magnetDht || '',
      googleStun: Boolean(contact.endpoints?.googleStun),
      permanent: Boolean(contact.permanent),
      mutualConsent: Boolean(contact.mutualConsent),
      securityPolicy: sanitizeConversationPolicy(contact.securityPolicy || {}),
    });
    setProfileContact(contact);
  };

  const removeContact = async (contact) => {
    try {
      await window.gpq.deleteContact(contact.id);
    } catch (error) {
      if (!String(error?.message).includes('The destructive operation was not confirmed')) {
        toast('The saved connection could not be deleted.', 'danger');
      }
      return;
    }
    setContacts((previous) =>
      previous.filter((item) => item.id !== contact.id),
    );
    setProfileContact(null);
    toast('Saved connection deleted from this device', 'success');
  };

  const requestPermanentContact = async () => {
    if (!ready)
      return toast(
        'Connect and verify safety numbers before requesting a permanent connection',
        'danger',
      );
    const card = await localContactCardFor(peerDevice?.fingerprint || '');
    const existing = contacts.find(
      (item) =>
        peerDevice?.fingerprint && item.fingerprint === peerDevice.fingerprint,
    );
    await request('sendCollaborationEvent', {
      event: {
        kind: 'contact_consent',
        action: 'request',
        contactId: existing?.id || uuid(),
        endpoints: card.endpoints,
      },
    });
    toast(
      'Permanent connection request sent through the encrypted session',
      'success',
    );
  };

  const answerContactConsent = async (accept) => {
    if (!contactConsent) return;
    const card = accept
      ? await localContactCardFor(peerDevice?.fingerprint || '')
      : { endpoints: {} };
    await request('sendCollaborationEvent', {
      event: {
        kind: 'contact_consent',
        action: accept ? 'accept' : 'reject',
        contactId: contactConsent.contactId || uuid(),
        endpoints: card.endpoints,
      },
    });
    if (accept) {
      const existing = contacts.find(
        (item) =>
          peerDevice?.fingerprint &&
          item.fingerprint === peerDevice.fingerprint,
      );
      const saved = await window.gpq.saveContact({
        ...(existing || {}),
        id: existing?.id || contactConsent.contactId || uuid(),
        fingerprint: peerDevice?.fingerprint || '',
        username:
          normalizeUsername(contactConsent.username) ||
          existing?.username ||
          '',
        nickname: existing?.nickname || '',
        dateAdded: existing?.dateAdded || new Date().toISOString(),
        peerUsernameReceivedAt:
          existing?.peerUsernameReceivedAt || new Date().toISOString(),
        permanent: true,
        mutualConsent: true,
        routeVersion: Math.max(1, Number(existing?.routeVersion || 0)),
        routeUpdatedAt: new Date().toISOString(),
        endpoints: contactConsent.endpoints || existing?.endpoints || {},
      });
      setContacts((previous) => [
        ...previous.filter(
          (item) =>
            item.id !== saved.id &&
            (!saved.fingerprint || item.fingerprint !== saved.fingerprint),
        ),
        saved,
      ]);
    }
    setContactConsent(null);
  };

  const queueAndSendDeletion = async (kind, payload = {}) => {
    const collaborationGeneration = collaborationGenerationRef.current;
    const fingerprint =
      peerDevice?.fingerprint || historyPeerFingerprintRef.current;
    if (!fingerprint)
      throw new Error(
        'A verified peer identity is required for synchronized deletion',
      );
    const record = await window.gpq.queueDeletion({
      peerFingerprint: fingerprint,
      kind,
      ...payload,
    });
    if (!(await applyDeletionLocally(record, { collaborationGeneration, fingerprint })))
      throw new Error('The secure conversation changed before deletion completed.');
    try {
      await request('sendCollaborationEvent', {
        event: { kind: 'deletion_batch', operations: [record] },
      }, { collaborationGeneration, silent: true });
      await window.gpq.markDeletionsSent(fingerprint, [record.id]);
      toast(
        'Deletion applied locally and queued until the peer acknowledges it',
        'success',
      );
    } catch {
      toast(
        'Deletion applied locally and retained in the encrypted retry ledger for the peer’s next connection',
        'success',
      );
    }
    return record;
  };

  const deleteMessageEverywhere = async (messageId) => {
    await queueAndSendDeletion('delete_message', { targetId: messageId });
  };

  const deleteFileEverywhere = async (message) => {
    await queueAndSendDeletion('delete_file', {
      targetId: message.transferId || '',
      transferId: message.transferId || '',
    });
  };

  const deleteCategoryEverywhere = async (kind) => {
    await queueAndSendDeletion(kind);
    setDestructiveConfirm(null);
  };

  const wipeAllConnections = async () => {
    await endCall(false);
    await request('panicWipe').catch(() => {});
    await window.gpq.deleteAllContacts();
    setContacts([]);
    setMessages([]);
    setTransfers([]);
    setTransferQueue([]);
    setDestructiveConfirm(null);
    setPrefs(defaultPrefs);
    setPrefsDraft(defaultPrefs);
    setView('onboarding');
    toast(
      'Local vault master key destroyed; encrypted contacts, cache, queue, and session state removed',
      'success',
    );
  };

  const chatMessages = useMemo(
    () =>
      messages.filter((item) => isMessageVisibleAt(item.expiresAt)),
    [messages],
  );
  const transferMap = useMemo(
    () => new Map(transfers.map((item) => [item.id, item])),
    [transfers],
  );
  const visibleEmojiForReaction = reactionTarget ? (
    <EmojiPane
      prefs={prefs}
      onClose={() => setReactionTarget('')}
      onPick={(emoji) => void react(reactionTarget, emoji)}
    />
  ) : null;

  const proposeRoutes = async (contact) => {
    if (
      !ready ||
      !peerDevice?.fingerprint ||
      contact.fingerprint !== peerDevice.fingerprint ||
      !contact.mutualConsent
    )
      return toast(
        'A mutually saved verified connection is required before proposing route changes',
        'danger',
      );
    const proposalId = uuid();
    pendingRouteProposalRef.current = proposalId;
    try {
      await request('sendCollaborationEvent', {
        event: {
          kind: 'contact_route_proposal',
          proposalId,
          routeVersion: Number(contact.routeVersion || 0) + 1,
          endpoints: (await localContactCardFor(contact.fingerprint)).endpoints,
        },
      });
      toast('Encrypted saved-route proposal sent', 'success');
    } catch (error) {
      pendingRouteProposalRef.current = '';
      throw error;
    }
  };

  const answerRouteProposal = async (accept) => {
    if (!routeProposal) return;
    const existing = contacts.find(
      (item) =>
        peerDevice?.fingerprint &&
        item.fingerprint === peerDevice.fingerprint &&
        item.mutualConsent,
    );
    const approved = Boolean(accept && existing);
    const endpoints = approved ? routeProposal.endpoints || {} : {};
    await request('sendCollaborationEvent', {
      event: {
        kind: 'contact_route_vote',
        proposalId: routeProposal.proposalId,
        accepted: approved,
        routeVersion: approved
          ? Number(routeProposal.routeVersion || 0)
          : Number(existing?.routeVersion || 0),
        endpoints: {},
      },
    }).catch(() => {});
    if (approved && existing) {
      const saved = await window.gpq.saveContact({
        ...existing,
        endpoints,
        routeVersion: Number(routeProposal.routeVersion || 0),
        routeUpdatedAt: new Date().toISOString(),
      });
      setContacts((previous) => [
        ...previous.filter((item) => item.id !== saved.id),
        saved,
      ]);
    }
    setRouteProposal(null);
  };
  return {
    importContact,
    saveContactDraft,
    editContact,
    removeContact,
    requestPermanentContact,
    answerContactConsent,
    queueAndSendDeletion,
    deleteMessageEverywhere,
    deleteFileEverywhere,
    deleteCategoryEverywhere,
    wipeAllConnections,
    chatMessages,
    transferMap,
    visibleEmojiForReaction,
    proposeRoutes,
    answerRouteProposal,
  }
}
