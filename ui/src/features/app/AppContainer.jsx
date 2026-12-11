import NavIcon from '../../visuals/NavIcon.jsx';
import { requireFileHandle } from '../../fileAccess.js';
import { applyTransferQueueUpdate } from '../../transferQueueUpdates.js';
import { sameDeviceFingerprint } from '../../../../electron/deviceFingerprint.mjs';
import { defaultReconnectRelays } from '../../../../electron/reconnectDefaults.mjs';
import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { invokeNativeCommand } from '../../ipc/nativeCommandBindings.js';
import { useAppRuntimeRefs } from './hooks/useAppRuntimeRefs.js';
import { useNativeEventBridge } from './hooks/useNativeEventBridge.js';
import { playCallMedia, keepCallNearLiveEdge, setCallMediaVolume, hasCallMediaSource } from '../../callPlayback.js';
import { DIRECT_MEDIA_RECOVERY_MS, DIRECT_MEDIA_TIMEOUT_MS } from '../../callQuality.js';
import { useDirectCallQuality } from './hooks/useDirectCallQuality.js';
import { useCallMicrophone } from './hooks/useCallMicrophone.js';
import { CallDetails } from './workspaces/CallDetails.jsx';
import { useAutomaticReconnectRoutes } from './automaticReconnectRoutes.js';
import {
  MAX_CHAT_CODE_UNITS,
  boundVisibleMessages,
  prepareChatText,
  sanitizeChatText,
} from '../../messageSafety.js';
import { MarkdownLite } from '../../markdownLite.jsx';
import { emojiAliasMap, emojiGroups, searchEmoji } from '../../emojiData.js';
import { isGroupCallMailboxEvent } from '../../groupMeshMedia.js';
import { AdaptiveGroupMediaController } from '../../adaptiveGroupMedia.js';
import { CURRENT_SECURITY_PROTOCOL_VERSION, groupEffectiveConversationPolicy, sanitizeConversationPolicy, strictestConversationPolicy } from '../../conversationPolicy.js';

import {
  DiagnosticsView,
  EmojiPane,
  Empty,
  Field,
  FileMessage,
  FileSafety,
  Modal,
  NetworkPrivacyView,
  ONION_AUDIO_MIME_CANDIDATES,
  ONION_VIDEO_AUDIO_MIME_CANDIDATES,
  ONION_VIDEO_MIME_CANDIDATES,
  SecurityPolicyEditor,
  StreamTile,
  Toasts,
  Toggle,
  TransferCard,
  applyMailboxEvents,
  base64ToBytes,
  bytesBig,
  bytesToBase64,
  codecName,
  codecProbeConfig,
  configureCodecPreferences,
  contactDisplay,
  createOnionMediaSink,
  defaultNetworkPrivacy,
  defaultPrefs,
  eraseMailboxFilesRemovedByEvents,
  exactBytes,
  formatBits,
  formatBytes,
  formatTime,
  governanceActionLabel,
  governanceApprovalThreshold,
  historySnapshotPayload,
  isLoopbackTarget,
  mediaKeyFor,
  mediaNonceFor,
  mergeHistoryItems,
  navItems,
  networkModeOf,
  normalizeUsername,
  onionRecorderMime,
  parseContactLink,
  percent,
  privacyTime,
  probeCodecEfficiency,
  probeLabel,
  rotationOptions,
  safeContactLinkPayload,
  supportedOnionMediaTypes,
  supportsPqMediaTransforms,
  timeRemaining,
  transportLabel,
  tuneSender,
  uuid,
} from './appSupport.jsx';
import {
  OnboardingView,
  HomeView,
  ContactsView,
  ConnectionView,
  VerificationView,
  ChatView,
  FilesView,
  GroupsView,
  LocalLinksView,
  SettingsView,
  SecurityView,
  WorkspaceView,
  CompromiseLockView,
} from './views/index.js';

import {
  useConversationCleanup,
  useConversationEvents,
} from './controllers/conversationController.js';
import {
  useMediaLifecycle,
  useMediaSession,
} from './controllers/mediaController.js';
import {
  createSessionActions,
} from './controllers/sessionController.js';
import { resetTypingSignalState } from './controllers/typingSignalScheduler.js';
import { secureSessionTransport } from './controllers/sessionTransport.js';
import { createTransferQueuePersistenceScheduler, createRateLimitedSnapshotScheduler } from './transferQueuePersistence.js';
import { collaborationWirePayload } from './collaborationSendQueue.js';
import { restoreInterruptedTransferQueue, nextQueuedTransfer } from './transferQueueDispatch.js';
import {
  createContactActions,
} from './controllers/contactController.jsx';
import {
  useDirectMailbox,
} from './controllers/directMailboxController.js';
import {
  useGroupGovernanceEvents,
  useGroupMailboxSync,
  useGroupMailboxPublish,
  useGroupMediaPublishing,
  createGroupMessageActions,
} from './controllers/groupMailboxController.js';
import {
  createGroupCallActions,
} from './controllers/groupCallController.js';
import { useAppStores } from './state/useAppStores.js';
import { AppShell, AppOverlays, ConnectionWorkspace, ConversationWorkspace, GroupWorkspace, TransferWorkspace, SecurityWorkspace, NetworkPrivacyWorkspace } from './workspaces/index.js';
import {
  createPublicGroupActions,
  createAdmissionSyncActions,
  createGroupInvitationActions,
  createGroupMaintenanceActions,
} from './controllers/groupAdministrationController.js';

function App() {
  const [conversationDrafts, setConversationDrafts] = useState({});
  const [settingsNavigation, setSettingsNavigation] = useState(null);
  const [callPlaybackError, setCallPlaybackError] = useState('');
  const [callVolumeOverride, setCallVolumeOverride] = useState(null);
  const [saveCallDataId, setSaveCallDataId] = useState('');
  const [hiddenSelfViewId, setHiddenSelfViewId] = useState('');
  const [callView, setCallView] = useState(null);
  const sandboxSearch = new URLSearchParams(window.location.search);
  const sandboxLabel = sandboxSearch.get('gpqSandbox') || '';
  const sandboxExercise = sandboxSearch.get('gpqExercise') === '1';
  const {
    view,
    setView,
    tab,
    setTab,
    backendOnline,
    setBackendOnline,
    status,
    setStatus,
    role,
    setRole,
    offerCode,
    setOfferCode,
    answerCode,
    setAnswerCode,
    answerInput,
    setAnswerInput,
    joinOfferInput,
    setJoinOfferInput,
    hostStage,
    setHostStage,
    joinStage,
    setJoinStage,
    secure,
    setSecure,
    safetyCode,
    setSafetyCode,
    localVerified,
    setLocalVerified,
    peerVerified,
    setPeerVerified,
    peerName,
    setPeerName,
    settings,
    setSettings,
    settingsDraft,
    setSettingsDraft,
    prefs,
    setPrefs,
    prefsDraft,
    setPrefsDraft,
    messages,
    setMessages,
    draft,
    setDraft,
    replyingTo,
    setReplyingTo,
    editingId,
    setEditingId,
    expirySeconds,
    setExpirySeconds,
    peerTyping,
    setPeerTyping,
    emojiOpen,
    setEmojiOpen,
    reactionTarget,
    setReactionTarget,
    transfers,
    setTransfers,
    transferQueue,
    setTransferQueue,
    links,
    setLinks,
    incomingLink,
    setIncomingLink,
    localLinkPresenceRequest,
    setLocalLinkPresenceRequest,
    linkAudit,
    setLinkAudit,
    profileDraft,
    setProfileDraft,
    mountPort,
    setMountPort,
    peerDevice,
    setPeerDevice,
    identity,
    setIdentity,
    trustedPeers,
    setTrustedPeers,
    rotation,
    setRotation,
    rotationProposal,
    setRotationProposal,
    rotationChoice,
    setRotationChoice,
    diagnostics,
    setDiagnostics,
    webRtcStats,
    setWebRtcStats,
    mediaCrypto,
    setMediaCrypto,
    hardwareMedia,
    setHardwareMedia,
    shellDiagnostics,
    setShellDiagnostics,
    networkPrivacy,
    setNetworkPrivacy,
    defender,
    setDefender,
    toasts,
    setToasts,
    maximized,
    setMaximized,
    dragging,
    setDragging,
    call,
    setCall,
    incomingCall,
    setIncomingCall,
    localStream,
    setLocalStream,
    remoteStream,
    setRemoteStream,
    remoteOnionMainUrl,
    setRemoteOnionMainUrl,
    remoteOnionMainKind,
    setRemoteOnionMainKind,
    remoteOnionScreenUrl,
    setRemoteOnionScreenUrl,
    muted,
    setMuted,
    deafened,
    setDeafened,
    cameraEnabled,
    setCameraEnabled,
    screenSharing,
    setScreenSharing,
    screenPaused,
    setScreenPaused,
    screenSources,
    setScreenSources,
    screenDialog,
    setScreenDialog,
    screenDialogTarget,
    setScreenDialogTarget,
    deviceList,
    setDeviceList,
    recording,
    setRecording,
    panicConfirm,
    setPanicConfirm,
    compromiseStatus,
    setCompromiseStatus,
    compromiseAuth,
    setCompromiseAuth,
    peerSecurityPolicy,
    setPeerSecurityPolicy,
    peerProtocolVersion,
    setPeerProtocolVersion,
    groupPolicyDraft,
    setGroupPolicyDraft,
    trustDialog,
    setTrustDialog,
    trustLabel,
    setTrustLabel,
    recoveryState,
    setRecoveryState,
    torTest,
    setTorTest,
    torRuntime,
    setTorRuntime,
    contacts,
    setContacts,
    groups,
    setGroups,
    groupDraft,
    setGroupDraft,
    profileGroup,
    setProfileGroup,
    groupInvite,
    setGroupInvite,
    groupBootstrapJoinCode,
    setGroupBootstrapJoinCode,
    groupBootstrapInviteCode,
    setGroupBootstrapInviteCode,
    groupBootstrapPowDifficulty,
    setGroupBootstrapPowDifficulty,
    groupBootstrapRequests,
    setGroupBootstrapRequests,
    groupBootstrapStatus,
    setGroupBootstrapStatus,
    directMailboxMessages,
    setDirectMailboxMessages,
    directMailboxDraft,
    setDirectMailboxDraft,
    directMailboxStatus,
    setDirectMailboxStatus,
    groupMailboxMessages,
    setGroupMailboxMessages,
    groupGovernancePending,
    setGroupGovernancePending,
    groupMailboxDrafts,
    setGroupMailboxDrafts,
    groupMailboxStatus,
    setGroupMailboxStatus,
    groupCall,
    setGroupCall,
    incomingGroupCall,
    setIncomingGroupCall,
    groupLocalStream,
    setGroupLocalStream,
    groupRemoteStreams,
    setGroupRemoteStreams,
    routeProposal,
    setRouteProposal,
    rendezvousTest,
    setRendezvousTest,
    managedOnion,
    setManagedOnion,
    localRendezvous,
    setLocalRendezvous,
    nostrRendezvous,
    setNostrRendezvous,
    profileContact,
    setProfileContact,
    identityTransparency,
    setIdentityTransparency,
    contactConsent,
    setContactConsent,
    connectMethod,
    setConnectMethod,
    contactLinkInput,
    setContactLinkInput,
    nostrContactId,
    setNostrContactId,
    dhtContactId,
    setDhtContactId,
    onionRole,
    setOnionRole,
    onionAddressInput,
    setOnionAddressInput,
    onionVirtualPort,
    setOnionVirtualPort,
    onionLocalPort,
    setOnionLocalPort,
    onionInviteCode,
    setOnionInviteCode,
    onionJoinInput,
    setOnionJoinInput,
    onboardingDraft,
    setOnboardingDraft,
    networkModeConfirm,
    setNetworkModeConfirm,
    contactDraft,
    setContactDraft,
    destructiveConfirm,
    setDestructiveConfirm,
  } = useAppStores({ defaultPrefs, defaultNetworkPrivacy, sanitizeConversationPolicy, supportsPqMediaTransforms }).bindings;
  const ready = secure && localVerified && peerVerified;
  const [groupRoomId, setGroupRoomId] = useState('');
  const [groupProfileSection, setGroupProfileSection] = useState('chat');
  const openedGroup = groups.find(group => group.id === groupRoomId);
  const pinnedVerificationRef = useRef('');
  useEffect(() => {
    if (!secure) { pinnedVerificationRef.current = ''; return; }
    const fingerprint = peerDevice?.fingerprint;
    if (localVerified || !peerDevice?.signatureValid || peerDevice?.changed || !contacts.some(contact => sameDeviceFingerprint(contact.fingerprint, fingerprint) && contact.permanent && contact.mutualConsent)) return;
    const key = `${fingerprint}:${safetyCode}`;
    if (pinnedVerificationRef.current === key) return;
    pinnedVerificationRef.current = key;
    void request('verifySafety', { verified: true }).catch(error => { pinnedVerificationRef.current = ''; toast(`Saved device verification failed: ${error.message}`, 'danger'); });
  }, [secure, localVerified, peerDevice?.fingerprint, peerDevice?.signatureValid, peerDevice?.changed, contacts, safetyCode]);
  const openSettings = useCallback((category = 'network', target = 'network-mode') => {
    setSettingsNavigation(previous => ({ category, target, sequence: (previous?.sequence || 0) + 1 }));
    setTab('settings'); setView('home');
  }, [setTab, setView]);
  const latestSettingsRef = useRef(settings);
  latestSettingsRef.current = settings;
  useEffect(() => {
    if (compromiseStatus.locked) {
      setConversationDrafts({});
      setGroupMailboxDrafts({});
      setGroupRoomId('');
    }
  }, [compromiseStatus.locked]);
  useEffect(() => window.gpq.onEvent(({ event }) => {
    if (event === 'panicWiped' || event === 'compromiseModeActivated') {
      setConversationDrafts({});
      setGroupMailboxDrafts({});
      setGroupRoomId('');
    }
  }), []);
  useEffect(() => {
    const savedIds = new Set(contacts.map(contact => contact.id));
    setConversationDrafts(previous => Object.keys(previous).some(id => !savedIds.has(id)) ? Object.fromEntries(Object.entries(previous).filter(([id]) => savedIds.has(id))) : previous);
  }, [contacts]);
  const peerLabel = peerName || 'Peer';
  const runtimeRefs = useAppRuntimeRefs({ call, groupCall, groups, identity, managedOnion, messages, prefs, transferQueue });

  useEffect(() => {
    if (!openedGroup) return;
    setGroupPolicyDraft(
      sanitizeConversationPolicy(openedGroup.securityPolicy || {}),
    );
  }, [openedGroup?.id, openedGroup?.securityPolicy]);
  useEffect(() => {
    const savedIds = new Set(groups.map(group => group.id));
    setGroupMailboxDrafts(previous => Object.keys(previous).some(id => !savedIds.has(id))
      ? Object.fromEntries(Object.entries(previous).filter(([id]) => savedIds.has(id))) : previous);
  }, [groups]);
  const historyPersistence = useMemo(
    () => createRateLimitedSnapshotScheduler(
      ({ fingerprint, snapshot }) => window.gpq.replaceVolatileHistory(fingerprint, snapshot),
      2000,
    ),
    [],
  );
  useEffect(() => {
    const fingerprint = runtimeRefs.historyPeerFingerprintRef.current;
    if (!fingerprint || !runtimeRefs.historyVaultReadyRef.current) return;
    void historyPersistence.schedule({ fingerprint, snapshot: messages.slice(-500) });
  }, [messages, historyPersistence]);
  const toast = useCallback((message, tone = 'neutral') => {
    const id = uuid();
    setToasts((previous) => [
      ...previous,
      { id, message: String(message || 'Unknown event').slice(0, 500), tone },
    ]);
    setTimeout(
      () => setToasts((previous) => previous.filter((item) => item.id !== id)),
      4200,
    );
  }, []);

  const request = useCallback(
    async (command, payload = {}, options = {}) => {
      try {
        if (['createOffer', 'createAnswer', 'createOnionOffer', 'joinOnion'].includes(command)) {
          runtimeRefs.collaborationGenerationRef.current += 1;
          runtimeRefs.collaborationPeerFingerprintRef.current = '';
          const previous = runtimeRefs.activeNativeSessionIdRef.current;
          runtimeRefs.activeNativeSessionIdRef.current = '';
          runtimeRefs.foregroundConnectionRef.current = true;
          if (previous) await window.gpq.closeNativeSession(previous);
        }
        const nativeSessionId = options.nativeSessionId === undefined ? runtimeRefs.activeNativeSessionIdRef.current : options.nativeSessionId;
        if (command === 'sendCollaborationEvent') {
          const generation = options.collaborationGeneration ?? runtimeRefs.collaborationGenerationRef.current;
          const wire = collaborationWirePayload(payload);
          return await runtimeRefs.collaborationSendQueueRef.current(
            () => invokeNativeCommand(window.gpq, command, { ...wire, ...(nativeSessionId ? { nativeSessionId } : {}) }),
            () => generation === runtimeRefs.collaborationGenerationRef.current && nativeSessionId === runtimeRefs.activeNativeSessionIdRef.current,
          );
        }
        return await invokeNativeCommand(window.gpq, command, nativeSessionId ? { nativeSessionId, ...payload } : payload);
      } catch (error) {
        if (!options?.silent) toast(error?.message || String(error), 'danger');
        throw error;
      }
    },
    [toast],
  );


  const currentContact = useMemo(
    () =>
      contacts.find(
        (item) =>
          peerDevice?.fingerprint && sameDeviceFingerprint(item.fingerprint, peerDevice.fingerprint),
      ) || null,
    [contacts, peerDevice?.fingerprint],
  );


  const eligibleLocalLinkGroups = useMemo(() => {
    const localFingerprint = identity?.fingerprint || '';
    const peerFingerprint = currentContact?.fingerprint || '';
    if (!localFingerprint || !peerFingerprint) return [];
    return groups.filter((group) => {
      const approved = new Set(
        (group.members || [])
          .filter((member) => member.approved)
          .map((member) => member.fingerprint),
      );
      return approved.has(localFingerprint) && approved.has(peerFingerprint);
    });
  }, [groups, identity?.fingerprint, currentContact?.fingerprint]);

  const authorizeConversation = useCallback(
    async ({
      contact = null,
      group = null,
      action,
      transport,
      fileSize = 0,
      identityVerified = ready,
      warnCapture = false,
    }) => {
      const participantPolicies = contact && peerSecurityPolicy
        ? [peerSecurityPolicy]
        : [];
      const localPolicy = group
        ? groupEffectiveConversationPolicy(group)
        : sanitizeConversationPolicy(contact?.securityPolicy || {});
      const effective = strictestConversationPolicy(
        localPolicy,
        participantPolicies,
      );
      const result = await window.gpq.evaluateConversationPolicy({
        ...(contact?.id ? { contactId: contact.id } : {}),
        ...(group?.id ? { groupId: group.id } : {}),
        participantPolicies,
        securityPolicy: localPolicy,
        action,
        transport,
        fileSize,
        identityVerified,
        protocolVersion:
          peerProtocolVersion ||
          (effective.minimumProtocolVersion > 0
            ? 0
            : CURRENT_SECURITY_PROTOCOL_VERSION),
      });
      if (!result?.ok)
        throw new Error(
          (result?.violations || ['Conversation security policy rejected the operation']).join('. '),
        );
      if (result.policy?.capturePolicy === 'required') {
        await window.gpq.setContentProtection(true);
        const captureStatus = await window.gpq.getContentProtectionStatus();
        if (!captureStatus?.enabled || !captureStatus?.applied)
          throw new Error(
            'This conversation requires operating-system capture exclusion, but Windows did not confirm it',
          );
      } else if (
        warnCapture &&
        result.policy?.capturePolicy === 'discouraged'
      )
        toast('This conversation discourages screenshots and capture.', 'neutral');
      return result.policy;
    },
    [peerProtocolVersion, peerSecurityPolicy, ready, toast],
  );

  useEffect(() => {
    if (!ready || !currentContact || !peerSecurityPolicy) return;
    const effective = strictestConversationPolicy(
      currentContact.securityPolicy,
      peerSecurityPolicy,
    );
    const key = `${currentContact.id}:${effective.capturePolicy}`;
    if (runtimeRefs.capturePolicyAppliedRef.current === key) return;
    runtimeRefs.capturePolicyAppliedRef.current = key;
    void authorizeConversation({
      contact: currentContact,
      action: 'capture',
      transport:
        secureSessionTransport(diagnostics, prefs),
      warnCapture: true,
    }).catch((error) => {
      toast(error.message, 'danger');
      void request('disconnect').catch(() => {});
    });
  }, [
    authorizeConversation,
    currentContact,
    diagnostics.transport,
    peerSecurityPolicy,
    ready,
    request,
    toast,
  ]);

  useEffect(() => {
    const controller = new AdaptiveGroupMediaController({
      getLocalFingerprint: () => runtimeRefs.identityRef.current?.fingerprint || '',
      getPreferences: () => runtimeRefs.prefsRef.current,
      getManagedOnion: () => runtimeRefs.managedOnionRef.current,
      publish: async (group, event) => {
        if (!runtimeRefs.groupMediaPublishRef.current)
          throw new Error(
            'The encrypted group signaling transport is unavailable',
          );
        return await runtimeRefs.groupMediaPublishRef.current(group, event);
      },
      onIncoming: setIncomingGroupCall,
      onState: setGroupCall,
      onLocalStream: setGroupLocalStream,
      onRemoteStreams: setGroupRemoteStreams,
      onError: (message) => toast(message, 'danger'),
    });
    runtimeRefs.groupMediaControllerRef.current = controller;
    return () => {
      runtimeRefs.groupMediaControllerRef.current = null;
      void controller.destroy();
    };
  }, [toast]);

  const transferQueuePersistence = useMemo(
    () => createTransferQueuePersistenceScheduler(
      (queue) => window.gpq.saveTransferQueue(queue),
    ),
    [],
  );

  const persistQueue = useCallback(
    (queue) => transferQueuePersistence.schedule(queue),
    [transferQueuePersistence],
  );

  const updateQueue = useCallback(
    (updater) => {
      setTransferQueue((previous) => {
        const next =
          typeof updater === 'function' ? updater(previous) : updater;
        void persistQueue(next);
        return next;
      });
    },
    [persistQueue],
  );

    const {
    clearConversationSessionData,
  } = useConversationCleanup({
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
  });

  useEffect(() => {
    const previous = runtimeRefs.previousGroupCallRef.current;
    runtimeRefs.previousGroupCallRef.current = groupCall;
    if (previous.state === 'idle' || groupCall.state !== 'idle') return;
    const group = runtimeRefs.groupsRef.current.find((item) => item.id === previous.groupId);
    if (group) void clearConversationSessionData({ group });
  }, [clearConversationSessionData, groupCall]);


    const {
    applyDeletionLocally,
    applyChatEvent,
  } = useConversationEvents({
    boundVisibleMessages,
    contacts,
    collaborationGenerationRef: runtimeRefs.collaborationGenerationRef,
    collaborationPeerFingerprintRef: runtimeRefs.collaborationPeerFingerprintRef,
    deletedMessageIdsRef: runtimeRefs.deletedMessageIdsRef,
    deletionApplyChainRef: runtimeRefs.deletionApplyChainRef,
    expectedPeerFingerprintRef: runtimeRefs.expectedPeerFingerprintRef,
    filesClearedAtRef: runtimeRefs.filesClearedAtRef,
    groupGovernanceProcessRef: runtimeRefs.groupGovernanceProcessRef,
    groupGovernanceSubmitRef: runtimeRefs.groupGovernanceSubmitRef,
    groups,
    historyClearedAtRef: runtimeRefs.historyClearedAtRef,
    historyPeerFingerprintRef: runtimeRefs.historyPeerFingerprintRef,
    historyPersistTimerRef: runtimeRefs.historyPersistTimerRef,
    identity,
    normalizeUsername,
    peerDevice,
    peerName,
    peerTypingTimerRef: runtimeRefs.peerTypingTimerRef,
    pendingBootstrapJoinConnectionsRef: runtimeRefs.pendingBootstrapJoinConnectionsRef,
    pendingGroupInvitesRef: runtimeRefs.pendingGroupInvitesRef,
    pendingRouteProposalRef: runtimeRefs.pendingRouteProposalRef,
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
    getLocalContactCard: () => localContactCard,
  });

  useEffect(() => {
    const markLatestRead = () => {
      if (
        !ready ||
        !prefs.readReceipts ||
        tab !== 'chat' ||
        !document.hasFocus()
      )
        return;
      const latest = [...messages]
        .reverse()
        .find(
          (item) => item.direction === 'incoming' && item.kind === 'message',
        );
      if (
        !latest ||
        latest.historyOnly ||
        latest.receipt === 'read' ||
        latest.id === runtimeRefs.lastReadReceiptRef.current
      )
        return;
      runtimeRefs.lastReadReceiptRef.current = latest.id;
      void request('markRead', { messageId: latest.id }).catch(() => {
        runtimeRefs.lastReadReceiptRef.current = '';
      });
    };
    markLatestRead();
    window.addEventListener('focus', markLatestRead);
    return () => window.removeEventListener('focus', markLatestRead);
  }, [messages, prefs.readReceipts, ready, request, tab]);

  const updateTransfer = useCallback(
    (id, patch) => {
      setTransfers((previous) => {
        const existing = previous.find((item) => item.id === id);
        const now = Date.now();
        let normalized = { ...patch };
        if (existing?.sending && patch.path === '') delete normalized.path;
        if (patch.completed != null && (!existing || bytesBig(patch.completed) > bytesBig(existing.completed))) normalized.lastProgressAt = now;
        if (existing && patch.completed != null) {
          const elapsed = Math.max(1, now - Number(existing.updatedAt || now));
          const delta =
            bytesBig(patch.completed) - bytesBig(existing.completed);
          if (delta >= 0n)
            normalized.bitsPerSecond = (Number(delta) * 8000) / elapsed;
        }
        const next = existing
          ? previous.map((item) =>
              item.id === id
                ? { ...item, ...normalized, updatedAt: now }
                : item,
            )
          : [{ id, ...normalized, updatedAt: now }, ...previous];
        return next.slice(0, 500);
      });
      updateQueue((previous) => applyTransferQueueUpdate(previous, id, patch));
      setMessages((previous) =>
        previous.map((item) =>
          item.transferId === id
            ? { ...item, status: patch.status || patch.state || item.status }
            : item,
        ),
      );
    },
    [updateQueue],
  );

  const resetSession = useCallback(() => {
    runtimeRefs.collaborationGenerationRef.current += 1;
    runtimeRefs.collaborationPeerFingerprintRef.current = '';
    runtimeRefs.activeNativeSessionIdRef.current = '';
    runtimeRefs.foregroundConnectionRef.current = false;
    runtimeRefs.verifiedSessionRef.current = false;
    if (runtimeRefs.typingTimerRef.current) clearTimeout(runtimeRefs.typingTimerRef.current);
    runtimeRefs.typingTimerRef.current = null;
    resetTypingSignalState(runtimeRefs);
    setSecure(false);
    setSafetyCode('');
    setLocalVerified(false);
    setPeerVerified(false);
    setPeerName('');
    setView('home');
    setHostStage('idle');
    setJoinStage('idle');
    setOfferCode('');
    setAnswerCode('');
    setAnswerInput('');
    setJoinOfferInput('');
    setLinks([]);
    setIncomingLink(null);
    setPeerDevice(null);
    setPeerSecurityPolicy(null);
    setPeerProtocolVersion(0);
    runtimeRefs.securityPolicyHelloSentRef.current = '';
    runtimeRefs.capturePolicyAppliedRef.current = '';
    setRotationProposal(null);
    runtimeRefs.lastReadReceiptRef.current = '';
    runtimeRefs.previousReadyRef.current = false;
    runtimeRefs.firstMeetingSharedRef.current = false;
    runtimeRefs.historySnapshotSentRef.current = false;
    runtimeRefs.historyVaultReadyRef.current = false;
    runtimeRefs.deletionsSynchronizedPeerRef.current = '';
    runtimeRefs.pendingRouteProposalRef.current = '';
    runtimeRefs.pendingGroupInvitesRef.current.clear();
  }, []);

    const {
    stopStream,
    stopMediaCrypto,
    updateMediaWorkers,
    installMediaTransform,
    refreshMediaKeysForCall,
    destroyOnionSinkSlot,
    destroyOnionSinks,
    stopOnionRecorder,
    stopAllOnionRecorders,
    startOnionRecorder,
    handleOnionMediaChunk,
    endCall,
    failMediaCrypto,
  } = useMediaLifecycle({
    activeNativeSessionIdRef: runtimeRefs.activeNativeSessionIdRef,
    base64ToBytes,
    bytesToBase64,
    callRef: runtimeRefs.callRef,
    callActiveTransitionRef: runtimeRefs.callActiveTransitionRef,
    cameraStreamRef: runtimeRefs.cameraStreamRef,
    createOnionMediaSink,
    diagnostics,
    localStreamRef: runtimeRefs.localStreamRef,
    mediaFailureClosingRef: runtimeRefs.mediaFailureClosingRef,
    mediaFailureRef: runtimeRefs.mediaFailureRef,
    mediaKeyFor,
    mediaKeysRef: runtimeRefs.mediaKeysRef,
    mediaNonceFor,
    mediaWorkersRef: runtimeRefs.mediaWorkersRef,
    micContextRef: runtimeRefs.micContextRef,
    micGainRef: runtimeRefs.micGainRef,
    onionMediaFailureRef: runtimeRefs.onionMediaFailureRef,
    onionRecorderMime,
    onionRecordersRef: runtimeRefs.onionRecordersRef,
    onionScreenStreamRef: runtimeRefs.onionScreenStreamRef,
    onionSinksRef: runtimeRefs.onionSinksRef,
    pcRef: runtimeRefs.pcRef,
    pendingCandidatesRef: runtimeRefs.pendingCandidatesRef,
    prefs,
    rawMicStreamRef: runtimeRefs.rawMicStreamRef,
    ready,
    remoteStream,
    request,
    setCall,
    setCameraEnabled,
    setDeafened,
    setIncomingCall,
    setLocalStream,
    setMediaCrypto,
    setMuted,
    setRemoteOnionMainKind,
    setRemoteOnionMainUrl,
    setRemoteOnionScreenUrl,
    setRemoteStream,
    setScreenPaused,
    setScreenSharing,
    setWebRtcStats,
    supportedOnionMediaTypes,
    supportsPqMediaTransforms,
    toast,
    uuid,
  });

  useEffect(() => {
    runtimeRefs.mediaFailureRef.current = failMediaCrypto;
    return () => {
      runtimeRefs.mediaFailureRef.current = null;
    };
  }, [failMediaCrypto]);

  useEffect(() => {
    runtimeRefs.onionMediaFailureRef.current = (message) => {
      if (['idle', 'ending'].includes(runtimeRefs.callRef.current.state)) return;
      toast(
        `The Tor onion call was closed because streaming media failed: ${String(message || 'unknown onion media error').slice(0, 240)}`,
        'danger',
      );
      void endCall(true);
    };
    return () => {
      runtimeRefs.onionMediaFailureRef.current = null;
    };
  }, [endCall, toast]);

    const {
    acquireMedia,
    ensurePeerConnection,
    handleMediaSignal,
    startCall,
    acceptCall,
    rejectCall,
    toggleMute,
    toggleCamera,
    cameraBusy,
    startScreenShare,
    stopScreenShare,
    chooseScreen,
    pauseScreen,
  } = useMediaSession({
    CURRENT_SECURITY_PROTOCOL_VERSION,
    activeNativeSessionIdRef: runtimeRefs.activeNativeSessionIdRef,
    authorizeConversation,
    call,
    callRef: runtimeRefs.callRef,
    callActiveTransitionRef: runtimeRefs.callActiveTransitionRef,
    cameraEnabled,
    cameraStreamRef: runtimeRefs.cameraStreamRef,
    configureCodecPreferences,
    currentContact,
    destroyOnionSinkSlot,
    diagnostics,
    endCall,
    groupMediaControllerRef: runtimeRefs.groupMediaControllerRef,
    incomingCall,
    installMediaTransform,
    localStreamRef: runtimeRefs.localStreamRef,
    mediaKeysRef: runtimeRefs.mediaKeysRef,
    microphoneGateRef: runtimeRefs.microphoneGateRef,
    micContextRef: runtimeRefs.micContextRef,
    micGainRef: runtimeRefs.micGainRef,
    muted,
    onionScreenStreamRef: runtimeRefs.onionScreenStreamRef,
    pcRef: runtimeRefs.pcRef,
    peerProtocolVersion,
    pendingCandidatesRef: runtimeRefs.pendingCandidatesRef,
    prefs,
    rawMicStreamRef: runtimeRefs.rawMicStreamRef,
    ready,
    request,
    screenDialogTarget,
    screenPaused,
    screenSharing,
    setCall,
    setCameraEnabled,
    setHardwareMedia,
    setIncomingCall,
    setLocalStream,
    setMediaCrypto,
    setMuted,
    setRemoteStream,
    setScreenDialog,
    setScreenDialogTarget,
    setScreenPaused,
    setScreenSharing,
    setScreenSources,
    startOnionRecorder,
    stopOnionRecorder,
    stopStream,
    supportedOnionMediaTypes,
    supportsPqMediaTransforms,
    toast,
    tuneSender,
    uuid,
  });

  const callVolume = callVolumeOverride?.callId === call.callId ? callVolumeOverride.value : prefs.outputVolume;
  const callVolumeRef = useRef(callVolume);
  useEffect(() => {
    callVolumeRef.current = callVolume;
    const audioElements = [runtimeRefs.remoteAudioRef.current];
    if (call.transport === 'onion-media-v1') {
      audioElements.push(runtimeRefs.remoteVideoRef.current, runtimeRefs.remoteScreenAudioRef.current);
    }
    audioElements.filter(Boolean).forEach(element => setCallMediaVolume(element, callVolume));
  }, [call.callId, call.transport, callVolume]);

  useEffect(() => {
    if (!call.callId) { setCallPlaybackError(''); return; }
    let active = true;
    const attempts = [];
    const onion = call.transport === 'onion-media-v1';
    const audio = runtimeRefs.remoteAudioRef.current;
    if (audio) {
      if (!onion && audio.srcObject !== remoteStream) audio.srcObject = remoteStream;
      if (hasCallMediaSource(audio))
        attempts.push(playCallMedia(audio, { muted: deafened, volume: callVolumeRef.current, outputDevice: prefs.audiooutput || '' }));
    }
    const screenAudio = runtimeRefs.remoteScreenAudioRef.current;
    if (screenAudio) {
      if (onion && remoteOnionScreenUrl)
        attempts.push(playCallMedia(screenAudio, { muted: deafened, volume: callVolumeRef.current, outputDevice: prefs.audiooutput || '' }));
    }
    const video = runtimeRefs.remoteVideoRef.current;
    if (video) {
      if (!onion && video.srcObject !== remoteStream) video.srcObject = remoteStream;
      if (onion && hasCallMediaSource(video))
        attempts.push(playCallMedia(video, { muted: deafened, volume: callVolumeRef.current, outputDevice: prefs.audiooutput || '' }));
      else {
        video.muted = true;
        video.volume = 0;
      }
    }
    void Promise.allSettled(attempts).then(results => {
      if (!active) return;
      const failure = results.find(result => result.status === 'rejected' && result.reason?.name !== 'AbortError');
      if (failure) setCallPlaybackError(`Call playback could not start: ${failure.reason?.message || 'unknown playback error'}`);
      else if (results.length && results.every(result => result.status === 'fulfilled')) setCallPlaybackError('');
      if (results.some(result => result.status === 'fulfilled' && result.value.defaultOutput))
        toast('The selected audio output is unavailable. This call is using your default output.', 'neutral');
    });
    const timer = setTimeout(() => {
      if (active && runtimeRefs.micContextRef.current?.state === 'suspended')
        setCallPlaybackError('Your microphone is paused. Enable call audio to continue.');
    }, 1500);
    return () => { active = false; clearTimeout(timer); };
  }, [
    call.callId,
    call.mode,
    call.transport,
    deafened,
    prefs.audiooutput,
    remoteOnionMainUrl,
    remoteOnionMainKind,
    remoteOnionScreenUrl,
    remoteStream,
  ]);

  const resumeCallPlayback = async () => {
    try {
      const elements = [...new Set([runtimeRefs.remoteAudioRef.current, ...(call.transport === 'onion-media-v1' ? [runtimeRefs.remoteVideoRef.current, runtimeRefs.remoteScreenAudioRef.current] : [])].filter(hasCallMediaSource))];
      await Promise.all([runtimeRefs.micContextRef.current?.resume(), ...elements.map(element => element.play())]);
      setCallPlaybackError('');
    } catch (error) {
      if (error.name !== 'AbortError' && runtimeRefs.callRef.current.callId === call.callId)
        setCallPlaybackError(`Call playback could not start: ${error.message || 'unknown playback error'}`);
    }
  };

  useEffect(() => {
    if (!call.callId || call.transport !== 'onion-media-v1') return;
    const timer = setInterval(() => {
      for (const element of [runtimeRefs.remoteAudioRef.current, runtimeRefs.remoteVideoRef.current, runtimeRefs.remoteScreenAudioRef.current]) {
        try { keepCallNearLiveEdge(element); } catch {}
      }
    }, 250);
    return () => clearInterval(timer);
  }, [call.callId, call.transport, remoteOnionMainUrl, remoteOnionScreenUrl]);

  useEffect(() => {
    if (runtimeRefs.localVideoRef.current) runtimeRefs.localVideoRef.current.srcObject = localStream;
  }, [localStream, call.callId]);
  const talkControl = useCallMicrophone({ call, localStream, muted, prefs, runtimeRefs, activePane: tab === 'chat' });
  const saveCallData = call.callId !== '' && saveCallDataId === call.callId;
  useDirectCallQuality({ call, quality: prefs.callQuality, saveData: saveCallData, runtimeRefs, setWebRtcStats });

  useEffect(() => {
    const ringing = call.state === 'calling';
    if (!ringing && call.transport !== 'direct-webrtc') return;
    const recovering = call.state === 'recovering';
    if (!ringing && !recovering && call.state !== 'connecting') return;
    const timer = setTimeout(() => {
      const current = runtimeRefs.callRef.current;
      if (current.callId !== call.callId || current.state !== call.state) return;
      toast(ringing ? 'The other person did not answer.' : recovering ? 'The direct media connection did not recover. Start a new call to try again.' :
        'The direct media route timed out. Check the connection and try the call again.', 'danger');
      void endCall(true);
    }, ringing ? 45_000 : recovering ? DIRECT_MEDIA_RECOVERY_MS : DIRECT_MEDIA_TIMEOUT_MS);
    return () => clearTimeout(timer);
  }, [call.callId, call.state, call.transport, endCall, toast]);

  useNativeEventBridge({
      latestSettingsRef,
    applyChatEvent,
    clearConversationSessionData,
    currentContact,
    peerDevice,
    defender,
    endCall,
    handleMediaSignal,
    handleOnionMediaChunk,
    prefs,
    tab,
    refreshMediaKeysForCall,
    request,
    resetSession,
    runtimeRefs,
    setAnswerCode,
    setBackendOnline,
    setCompromiseAuth,
    setCompromiseStatus,
    setContacts,
    setDiagnostics,
    setGroups,
    setHostStage,
    setIdentity,
    setIdentityTransparency,
    setIncomingLink,
    setJoinStage,
    setLinkAudit,
    setLinks,
    setLocalLinkPresenceRequest,
    setLocalVerified,
    setManagedOnion,
    setMaximized,
    setMessages,
    setMountPort,
    setNetworkPrivacy,
    setOfferCode,
    setPeerName,
    setPeerDevice,
    setPeerVerified,
    setPrefs,
    setPrefsDraft,
    setRecoveryState,
    setRotation,
    setRotationProposal,
    setSafetyCode,
    setSecure,
    setSettings,
    setSettingsDraft,
    setStatus,
    setTab,
    setTorRuntime,
    setTransferQueue,
    setTransfers,
    setTrustedPeers,
    setView,
    settings,
    toast,
    updateQueue,
    updateTransfer,
  });

  const [privacyLoadError, setPrivacyLoadError] = useState('');
  const [privacyLoadAttempt, setPrivacyLoadAttempt] = useState(0);
  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      const compromise = await window.gpq.getCompromiseModeStatus();
      if (cancelled) return;
      setCompromiseStatus(compromise || {
        configured: false,
        locked: false,
        activatedAt: 0,
        unlockedAt: 0,
        failedAttempts: 0,
        backoffUntil: 0,
      });
      if (compromise?.locked) {
        setView('compromise');
        return;
      }
      const [
        storedPrefs,
        queue,
        defenderStatus,
        shell,
        acceleration,
        savedContacts,
        savedGroups,
        transparencyState,
        runtimeStatus,
        privacyState,
      ] = await Promise.all([
        window.gpq.loadUiPreferences(),
        window.gpq.loadTransferQueue(),
        window.gpq.defenderStatus(),
        window.gpq.diagnosticsSummary(),
        window.gpq.getAccelerationInfo(),
        window.gpq.loadContacts(),
        window.gpq.loadGroups(),
        window.gpq.getIdentityTransparencyState(),
        window.gpq.getTorRuntimeStatus(true),
        window.gpq.getNetworkPrivacyState(),
      ]);
      if (cancelled) return;
      const merged = { ...defaultPrefs, ...storedPrefs };
      setPrefs(merged);
      setPrefsDraft(merged);
      setOnboardingDraft({
        username: merged.username || '',
        networkMode:
          networkModeOf(merged) === 'paused'
            ? 'tor'
            : networkModeOf(merged),
      });
      setOnionVirtualPort(Number(merged.onionVirtualPort || 443));
      setOnionLocalPort(Number(merged.onionLocalPort || 17654));
      setContacts(savedContacts || []);
      setGroups(savedGroups || []);
      setIdentityTransparency(
        transparencyState || {
          protocol: 'GPQ-IdentityLog/1',
          local: null,
          peers: {},
        },
      );
      setTorRuntime((previous) => ({ ...previous, ...(runtimeStatus || {}) }));
      setNetworkPrivacy((previous) => ({
        ...previous,
        ...(privacyState || {}),
      }));
      setTransferQueue(restoreInterruptedTransferQueue(queue || []));
      setDefender(defenderStatus || { available: false });
      setShellDiagnostics(shell || { events: [] });
      setHardwareMedia((previous) => ({
        ...previous,
        ...(acceleration || {}),
      }));
      await window.gpq
        .setContentProtection(merged.screenCaptureProtection !== false)
        .catch(() => {});
      setView(merged.onboardingComplete ? 'home' : 'onboarding');
    };
    void load().catch((error) => {
      if (cancelled) return;
      setPrivacyLoadError(/vault is full/i.test(error.message)
        ? 'The encrypted key vault is full. Your existing profile is still on this device.'
        : `Local privacy state could not be loaded: ${error.message}`);
      setView('loading');
    });
    return () => {
      cancelled = true;
    };
  }, [privacyLoadAttempt]);

  useEffect(() => {
    if (!prefs.onboardingComplete) return;
    let cancelled = false;
    void window.gpq
      .getRendezvousIdentity()
      .then((identityValue) => {
        if (cancelled) return;
        setLocalRendezvous(
          identityValue || {
            nostrPubkey: '',
            rendezvousSecret: '',
            nostrTopic: '',
            magnetDht: '',
          },
        );
      })
      .catch((error) => {
        if (!cancelled) {
          toast(
            `Private rendezvous state could not be loaded: ${error.message}`,
            'danger',
          );
        }
      });
    void window.gpq
      .getManagedOnionStatus()
      .then((onionValue) => {
        if (cancelled) return;
        setManagedOnion(
          onionValue || { configured: false, active: false, onionAddress: '' },
        );
        if (
          onionValue?.onionAddress &&
          onionValue.onionAddress !== prefs.onionAddress
        ) {
          const next = { ...prefs, onionAddress: onionValue.onionAddress };
          setPrefs(next);
          setPrefsDraft(next);
          void window.gpq.saveUiPreferences(next).catch(() => {});
        }
      })
      .catch((error) => {
        if (!cancelled) {
          toast(`Managed onion state could not be loaded: ${error.message}`, 'danger');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [
    prefs.onboardingComplete,
    prefs.onionAddress,
    toast,
  ]);

  useEffect(() => {
    let cancelled = false;
    if (!ready || !peerDevice?.fingerprint) {
      runtimeRefs.previousReadyRef.current = ready;
      runtimeRefs.historyVaultReadyRef.current = false;
      return () => {
        cancelled = true;
      };
    }
    const fingerprint = peerDevice.fingerprint;
    const peerChanged = Boolean(
      runtimeRefs.historyPeerFingerprintRef.current &&
        runtimeRefs.historyPeerFingerprintRef.current !== fingerprint,
    );
    const becameReady = !runtimeRefs.previousReadyRef.current || peerChanged;
    if (peerChanged) {
      runtimeRefs.messagesRef.current = [];
      setMessages([]);
      runtimeRefs.historySnapshotSentRef.current = false;
      runtimeRefs.firstMeetingSharedRef.current = false;
      runtimeRefs.deletionsSynchronizedPeerRef.current = '';
    }
    runtimeRefs.historyPeerFingerprintRef.current = fingerprint;
    runtimeRefs.previousReadyRef.current = true;
    const generation = ++runtimeRefs.historyLoadGenerationRef.current;
    const collaborationGeneration = runtimeRefs.collaborationGenerationRef.current;
    const sendOptions = { collaborationGeneration, silent: true };
    const collaborationSessionIsCurrent = () => collaborationGeneration === runtimeRefs.collaborationGenerationRef.current;
    runtimeRefs.historyVaultReadyRef.current = false;
    const synchronize = async () => {
      const existingContact = contacts.find(
        (item) => sameDeviceFingerprint(item.fingerprint, fingerprint),
      );
      if (existingContact?.username) setPeerName(existingContact.username);
      if (existingContact?.peerSecurityPolicy)
        setPeerSecurityPolicy(
          sanitizeConversationPolicy(existingContact.peerSecurityPolicy),
        );
      if (existingContact?.peerProtocolVersion)
        setPeerProtocolVersion(Number(existingContact.peerProtocolVersion));
      if (runtimeRefs.securityPolicyHelloSentRef.current !== fingerprint) {
        runtimeRefs.securityPolicyHelloSentRef.current = fingerprint;
        try {
          await request('sendCollaborationEvent', {
            event: {
              kind: 'security_policy_hello',
              protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
              securityPolicy: sanitizeConversationPolicy(
                existingContact?.securityPolicy || {},
              ),
            },
          }, sendOptions);
        } catch {
          if (collaborationSessionIsCurrent()) runtimeRefs.securityPolicyHelloSentRef.current = '';
        }
      }
      if (!collaborationSessionIsCurrent()) return;
      if (
        !runtimeRefs.firstMeetingSharedRef.current &&
        !existingContact?.localUsernameSharedAt
      ) {
        runtimeRefs.firstMeetingSharedRef.current = true;
        try {
          await request('sendCollaborationEvent', {
            event: {
              kind: 'contact_card',
              username: normalizeUsername(prefs.username),
            },
          }, sendOptions);
          const saved = await window.gpq.saveContact({
            id: existingContact?.id || uuid(),
            fingerprint,
            localUsernameSharedAt: new Date().toISOString(),
          });
          if (!cancelled)
            setContacts((previous) => [
              ...previous.filter(
                (item) =>
                  item.id !== saved.id && !sameDeviceFingerprint(item.fingerprint, fingerprint),
              ),
              saved,
            ]);
        } catch {
          if (collaborationSessionIsCurrent()) runtimeRefs.firstMeetingSharedRef.current = false;
        }
      } else if (existingContact?.localUsernameSharedAt)
        runtimeRefs.firstMeetingSharedRef.current = true;

      if (!collaborationSessionIsCurrent()) return;
      let deletionsDelivered = true;
      if (runtimeRefs.deletionsSynchronizedPeerRef.current !== fingerprint) {
        try {
          const pending = await window.gpq.pendingDeletions(fingerprint);
          for (let offset = 0; offset < pending.length; offset += 256) {
            const operations = pending.slice(offset, offset + 256);
            await request('sendCollaborationEvent', {
              event: { kind: 'deletion_batch', operations },
            }, sendOptions);
            await window.gpq.markDeletionsSent(
              fingerprint,
              operations.map((item) => item.id),
            );
          }
          runtimeRefs.deletionsSynchronizedPeerRef.current = fingerprint;
          if (pending.length)
            toast(
              `Replayed ${pending.length} durable deletion operation(s) before history synchronization`,
              'success',
            );
        } catch (error) {
          if (!collaborationSessionIsCurrent()) return;
          deletionsDelivered = false;
          toast(
            `Durable deletions remain queued and history relay was withheld: ${error.message}`,
            'danger',
          );
        }
      }

      const stored = await window.gpq.loadVolatileHistory(fingerprint);
      if (
        cancelled ||
        generation !== runtimeRefs.historyLoadGenerationRef.current ||
        runtimeRefs.historyPeerFingerprintRef.current !== fingerprint
      )
        return;
      const current = peerChanged ? [] : runtimeRefs.messagesRef.current;
      const combined = mergeHistoryItems(current, stored);
      runtimeRefs.messagesRef.current = combined;
      setMessages(combined);
      runtimeRefs.historyVaultReadyRef.current = true;
      void window.gpq
        .replaceVolatileHistory(fingerprint, combined)
        .catch(() => {});
      if (
        !deletionsDelivered ||
        !becameReady ||
        runtimeRefs.historySnapshotSentRef.current ||
        !combined.length
      )
        return;
      runtimeRefs.historySnapshotSentRef.current = true;
      const eligible = combined
        .filter((item) => !runtimeRefs.deletedMessageIdsRef.current.has(item.id))
        .filter((item) => {
          const at = Date.parse(item.sentAt || 0) || 0;
          return item.kind === 'fileOffer'
            ? at > runtimeRefs.filesClearedAtRef.current
            : at > runtimeRefs.historyClearedAtRef.current;
        });
      void request('sendCollaborationEvent', {
        event: {
          kind: 'history_snapshot',
          snapshotVersion: 2,
          messages: historySnapshotPayload(eligible),
        },
      }, sendOptions).catch(() => {
        if (collaborationSessionIsCurrent()) runtimeRefs.historySnapshotSentRef.current = false;
      });
    };
    void synchronize().catch((error) => {
      if (cancelled || generation !== runtimeRefs.historyLoadGenerationRef.current) return;
      runtimeRefs.historyVaultReadyRef.current = true;
      toast(
        `Session state could not be synchronized: ${error.message}`,
        'danger',
      );
    });
    return () => {
      cancelled = true;
    };
  }, [
    contacts,
    peerDevice?.fingerprint,
    prefs.username,
    ready,
    request,
    toast,
  ]);

  useEffect(() => {
    if (!ready || !peerDevice?.fingerprint) return;
    let active = true;
    let running = false;
    const fingerprint = peerDevice.fingerprint;
    const collaborationGeneration = runtimeRefs.collaborationGenerationRef.current;
    const retryPending = async () => {
      if (!active || running) return;
      running = true;
      try {
        const pending = await window.gpq.pendingDeletions(fingerprint);
        for (let offset = 0; active && offset < pending.length; offset += 256) {
          const operations = pending.slice(offset, offset + 256);
          await request('sendCollaborationEvent', {
            event: { kind: 'deletion_batch', operations },
          }, { collaborationGeneration, silent: true });
          await window.gpq.markDeletionsSent(
            fingerprint,
            operations.map((item) => item.id),
          );
        }
      } catch {
      } finally {
        running = false;
      }
    };
    const timer = setInterval(() => void retryPending(), 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [peerDevice?.fingerprint, ready, request]);

  const [openedGroupInvite, setOpenedGroupInvite] = useState('');
  useEffect(() => window.gpq.onEvent(({ event, payload }) => {
    if (event === 'groupInviteLink') setOpenedGroupInvite(payload.code);
  }), []);
  useEffect(() => {
    if (!openedGroupInvite || compromiseStatus.locked || !['home', 'workspace', 'home-settings'].includes(view)) return;
    setGroupBootstrapJoinCode(openedGroupInvite);
    setOpenedGroupInvite('');
    setGroupRoomId('');
    setProfileGroup(null);
    setView('workspace');
    setTab('groups');
  }, [openedGroupInvite, compromiseStatus.locked, view, setGroupBootstrapJoinCode, setProfileGroup, setView, setTab]);

  const previewAppearance = !compromiseStatus.locked && (view === 'home-settings' ||
    ((view === 'workspace' || view === 'home') && tab === 'settings'));
  const appearance = previewAppearance ? prefsDraft : prefs;
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = appearance.theme;
    root.dataset.density = appearance.density;
    root.dataset.contrast = appearance.highContrast ? 'high' : 'normal';
    root.dataset.colorblind = appearance.colorBlindMode ? 'on' : 'off';
    root.style.setProperty('--font-scale', `${appearance.fontScale / 100}`);
    root.classList.toggle('reduced-motion', appearance.reducedMotion);
    root.classList.toggle('underline-links', appearance.underlineLinks);
  }, [appearance]);

  useEffect(() => {
    const refresh = async () => {
      try {
        const devices = await navigator.mediaDevices.enumerateDevices();
        setDeviceList({
          audioinput: devices.filter((item) => item.kind === 'audioinput'),
          videoinput: devices.filter((item) => item.kind === 'videoinput'),
          audiooutput: devices.filter((item) => item.kind === 'audiooutput'),
        });
      } catch {}
    };
    void refresh();
    navigator.mediaDevices?.addEventListener?.('devicechange', refresh);
    return () =>
      navigator.mediaDevices?.removeEventListener?.('devicechange', refresh);
  }, []);

  useEffect(() => {
    if (!ready || runtimeRefs.queuePumpRef.current) return;
    const active = transfers.some(
      (item) =>
        item.sending &&
        ['offered', 'waiting', 'transferring', 'active', 'paused'].includes(
          item.status,
        ),
    );
    if (!peerDevice?.fingerprint) return;
    const next = nextQueuedTransfer(transferQueue, peerDevice.fingerprint);
    if (!next || active) return;
    if (next.groupId) {
      const group = groups.find((item) => item.id === next.groupId);
      const approved = group?.members?.some(
        (member) =>
          member.approved && member.fingerprint === peerDevice.fingerprint,
      );
      if (!approved) {
        updateQueue((previous) =>
          previous.map((item) =>
            item.id === next.id
              ? {
                  ...item,
                  status: 'failed',
                  error:
                    'The target is no longer an approved member of this group.',
                }
              : item,
          ),
        );
        return;
      }
      if (secureSessionTransport(diagnostics, prefs) !== 'tor-onion-tcp') return;
    }
    runtimeRefs.queuePumpRef.current = true;
    const transferNativeSessionId = runtimeRefs.activeNativeSessionIdRef.current;
    const run = async () => {
      try {
        const inspected = await window.gpq.inspectFile(requireFileHandle(next.path));
        if (
          inspected.sha256 !== next.sha256 ||
          inspected.size !== next.size ||
          inspected.modifiedAt !== next.modifiedAt
        )
          throw new Error(
            'The queued source file changed; inspect and add it again',
          );
        const policyGroup = next.groupId
          ? groups.find((item) => item.id === next.groupId) || null
          : null;
        await authorizeConversation({
          contact: policyGroup ? null : currentContact,
          group: policyGroup,
          action: 'file-send',
          transport:
            secureSessionTransport(diagnostics, prefs),
          fileSize: inspected.size,
        });
        updateQueue((previous) =>
          previous.map((item) =>
            item.id === next.id
              ? { ...item, status: 'offering', error: '' }
              : item,
          ),
        );
        const result = await request('sendFile', {
          path: requireFileHandle(inspected.path),
          kind: next.kind || 'file',
          transferId: next.id,
          sha256: next.sha256,
          mime: next.mime,
          detectedType: next.detectedType,
          extension: next.extension,
          extensionMismatch: next.extensionMismatch,
          risk: next.risk,
          securityContext: {
            contactId: policyGroup ? '' : currentContact?.id || '',
            groupId: policyGroup?.id || '',
            action: 'file-send',
            transport: secureSessionTransport(diagnostics, prefs),
            fileSize: inspected.size,
            identityVerified: ready,
            protocolVersion: peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION,
          },
        }, { nativeSessionId: transferNativeSessionId });
        updateQueue((previous) =>
          previous.map((item) =>
            item.id === next.id ? { ...item, status: 'offered' } : item,
          ),
        );
        updateTransfer(next.id, {
          ...next,
          nativeSessionId: transferNativeSessionId,
          fileName: result.fileName,
          total: result.size,
          sending: true,
          status: 'offered',
          detail: 'Waiting for peer approval · GPQSeed/2 · adaptive Zstandard',
        });
        setMessages((previous) =>
          boundVisibleMessages([
            ...previous.filter((item) => item.transferId !== next.id),
            {
              id: `file-${next.id}`,
              transferId: next.id,
              kind: 'fileOffer',
              transferKind: next.kind || 'file',
              direction: 'outgoing',
              sentAt: new Date().toISOString(),
              name: result.fileName,
              size: result.size,
              status: 'offered',
              ...next,
            },
          ]),
        );
        setTab('chat');
      } catch (error) {
        updateQueue((previous) =>
          previous.map((item) =>
            item.id === next.id
              ? { ...item, status: 'failed', error: error.message }
              : item,
          ),
        );
        updateTransfer(next.id, {
          ...next,
          sending: true,
          status: 'failed',
          detail: error.message,
        });
      } finally {
        runtimeRefs.queuePumpRef.current = false;
      }
    };
    void run();
  }, [
    authorizeConversation,
    currentContact,
    diagnostics.transport,
    groups,
    peerDevice?.fingerprint,
    ready,
    request,
    transferQueue,
    transfers,
    updateQueue,
    updateTransfer,
  ]);

  useEffect(() => {
    const enter = (event) => {
      if (!ready || view !== 'workspace') return;
      event.preventDefault();
      runtimeRefs.dragDepthRef.current += 1;
      setDragging(true);
    };
    const over = (event) => {
      if (ready && view === 'workspace') event.preventDefault();
    };
    const leave = (event) => {
      if (!ready || view !== 'workspace') return;
      event.preventDefault();
      runtimeRefs.dragDepthRef.current = Math.max(0, runtimeRefs.dragDepthRef.current - 1);
      if (!runtimeRefs.dragDepthRef.current) setDragging(false);
    };
    const drop = async (event) => {
      if (!ready || view !== 'workspace') return;
      event.preventDefault();
      runtimeRefs.dragDepthRef.current = 0;
      setDragging(false);
      const files = Array.from(event.dataTransfer?.files || []).slice(0, 32);
      for (const file of files) {
        try {
          const handle = await window.gpq.getPathForFile(file);
          if (handle) await addFileToQueue(handle);
        } catch (error) {
          toast(`Unable to add ${file.name}: ${error.message}`, 'danger');
        }
      }
    };
    window.addEventListener('dragenter', enter);
    window.addEventListener('dragover', over);
    window.addEventListener('dragleave', leave);
    window.addEventListener('drop', drop);
    return () => {
      window.removeEventListener('dragenter', enter);
      window.removeEventListener('dragover', over);
      window.removeEventListener('dragleave', leave);
      window.removeEventListener('drop', drop);
    };
  });

  useEffect(
    () => () => {
      if (runtimeRefs.recorderTimerRef.current) clearInterval(runtimeRefs.recorderTimerRef.current);
      if (runtimeRefs.recorderRef.current?.state !== 'inactive')
        runtimeRefs.recorderRef.current?.stop();
      stopStream(runtimeRefs.recorderStreamRef.current);
    },
    [],
  );

    const {
    addFileToQueue,
    chooseFile,
    sendMessage,
    onDraftChange,
    chooseEmoji,
    react,
    beginEdit,
    acceptFile,
    rejectFile,
    pauseTransfer,
    retryTransfer,
    scanTransfer,
    startVoiceRecording,
    playTestTone,
    applyNetworkMode,
    chooseNetworkMode,
    saveAllSettings,
    updateRecoveryState,
    exportIdentityRecovery,
    chooseIdentityRecoveryKit,
    verifyIdentityRecoveryKit,
    restoreIdentityRecoveryKit,
    copyRecoveryCodes,
    savePrintableRecoveryCodes,
    runTorTest,
    torControlPayload,
    runTorControlTest,
    installTorRuntime,
    repairTorRuntime,
    discoverTorRuntime,
    startTorRuntime,
    stopTorRuntime,
    createOrRestoreManagedOnion,
    stopManagedOnionService,
    createOffer,
    createAnswer,
    applyAnswer,
    createOnionInvite,
    joinOnionInvite,
    hostNostrRendezvous,
    recordRouteHealth,
    lookupAndJoinNostr,
    connectContactViaNostr,
    hostDhtRendezvous,
    hostPermanentRoutes,
    lookupAndJoinDht,
    connectViaDht,
    connectContactAutomatically,
    verify,
    testConnection,
    exportDiagnostics,
    restartBackend,
    shareProfile,
    saveProfile,
    trustPeer,
    removeTrusted,
    proposeRotation,
    voteRotation,
    panic,
    configureCompromiseAuthentication,
    activateCompromise,
    unlockCompromise,
    completeOnboarding,
  } = createSessionActions({
    activateNativeSessionRef: runtimeRefs.activateNativeSessionRef,
    latestSettingsRef,
    CURRENT_SECURITY_PROTOCOL_VERSION,
    MAX_CHAT_CODE_UNITS,
    answerInput,
    authorizeConversation,
    compromiseAuth,
    compromiseStatus,
    contactLinkInput,
    currentContact,
    defaultPrefs,
    diagnostics,
    draft,
    editingId,
    emojiAliasMap,
    endCall,
    expectedPeerFingerprintRef: runtimeRefs.expectedPeerFingerprintRef,
    expirySeconds,
    formatBytes,
    groupMediaControllerRef: runtimeRefs.groupMediaControllerRef,
    groups,
    identity,
    joinOfferInput,
    managedOnion,
    networkModeOf,
    normalizeUsername,
    onboardingDraft,
    onionAddressInput,
    onionJoinInput,
    onionLocalPort,
    onionVirtualPort,
    peerDevice,
    peerProtocolVersion,
    prefs,
    prefsDraft,
    prepareChatText,
    profileDraft,
    ready,
    recorderChunksRef: runtimeRefs.recorderChunksRef,
    recorderRef: runtimeRefs.recorderRef,
    recorderStartedRef: runtimeRefs.recorderStartedRef,
    recorderStreamRef: runtimeRefs.recorderStreamRef,
    recorderTimerRef: runtimeRefs.recorderTimerRef,
    recording,
    recoveryState,
    replyingTo,
    request,
    resetSession,
    rotationChoice,
    rotationProposal,
    sanitizeChatText,
    setAnswerCode,
    setAnswerInput,
    setBackendOnline,
    setCompromiseAuth,
    setCompromiseStatus,
    setContacts,
    setDiagnostics,
    setDraft,
    setEditingId,
    setEmojiOpen,
    setHostStage,
    setJoinStage,
    setLocalVerified,
    setManagedOnion,
    setMessages,
    setNetworkModeConfirm,
    setNostrRendezvous,
    setOfferCode,
    setOnionAddressInput,
    setOnionInviteCode,
    setOnionJoinInput,
    setOnionLocalPort,
    setOnionVirtualPort,
    setPanicConfirm,
    setPeerVerified,
    setPrefs,
    setPrefsDraft,
    setProfileContact,
    setProfileDraft,
    setReactionTarget,
    setRecording,
    setRecoveryState,
    setRendezvousTest,
    setReplyingTo,
    setRole,
    setRotationProposal,
    setSettings,
    setSettingsDraft,
    setShellDiagnostics,
    setStatus,
    setTab,
    setTorRuntime,
    setTorTest,
    setTransferQueue,
    setTransfers,
    setTrustDialog,
    setTrustedPeers,
    setView,
    settingsDraft,
    stopStream,
    toast,
    trustLabel,
    typingTimerRef: runtimeRefs.typingTimerRef,
    typingStateRef: runtimeRefs.typingStateRef,
    typingLastSentAtRef: runtimeRefs.typingLastSentAtRef,
    typingSendChainRef: runtimeRefs.typingSendChainRef,
    updateQueue,
    updateTransfer,
    uuid,
  });

  const localContactCard = useCallback(
    (rendezvous = localRendezvous) => ({
      endpoints: {
        onion: prefs.onionAddress || '',
        nostrRelays: prefs.nostrRelays || [],
        nostrPubkey: rendezvous.nostrPubkey || '',
        rendezvousSecret: rendezvous.rendezvousSecret || '',
        nostrTopic: rendezvous.nostrTopic || '',
        magnetDht: rendezvous.magnetDht || prefs.magnetDht || '',
        googleStun: networkModeOf(prefs) === 'direct',
      },
    }),
    [
      localRendezvous,
      prefs.magnetDht,
      prefs.networkMode,
      prefs.nostrRelays,
      prefs.onionAddress,
      prefs.torOnly,
    ],
  );

  const localContactCardFor = useCallback(
    async (targetFingerprint) => {
      const target = String(targetFingerprint || '');
      if (!target) return localContactCard();
      const onion =
        managedOnion.active && managedOnion.onionAddress
          ? managedOnion
          : await createOrRestoreManagedOnion(false);
      if (!onion?.onionAddress)
        throw new Error(
          'A managed Tor v3 onion service is required before permanent routes can be exchanged',
        );
      const rendezvous = await window.gpq.getRendezvousIdentity({
        targetFingerprint: target,
      });
      const card = localContactCard(rendezvous);
      return {
        ...card,
        endpoints: { ...card.endpoints, onion: onion.onionAddress },
      };
    },
    [localContactCard, managedOnion],
  );

  const reconnectCollaborationGeneration = runtimeRefs.collaborationGenerationRef.current;
  useAutomaticReconnectRoutes({
    ready, fingerprint: peerDevice?.fingerprint || '', safetyCode,
    onion: managedOnion.onionAddress || prefs.onionAddress || '',
    relays: prefs.nostrRelays || [], direct: networkModeOf(prefs) === 'direct', contacts,
    getIdentity: value => window.gpq.getRendezvousIdentity(value),
    send: event => request('sendCollaborationEvent', { event }, { collaborationGeneration: reconnectCollaborationGeneration, silent: true }),
    onError: error => toast(`Reconnect routes could not be shared: ${error.message}`, 'danger'), uuid,
  });

  useEffect(() => {
    let cancelled = false;
    const gossipQueue = runtimeRefs.transparencyGossipQueueRef.current;
    const collaborationGeneration = runtimeRefs.collaborationGenerationRef.current;
    if (!ready || !peerDevice?.fingerprint || !identity?.fingerprint) {
      runtimeRefs.transparencyGossipSentRef.current = '';
      gossipQueue?.reset();
      return () => {
        cancelled = true;
      };
    }
    const committedContacts = contacts
      .filter((item) => item.permanent && item.fingerprint)
      .sort((left, right) =>
        String(left.fingerprint).localeCompare(String(right.fingerprint)),
      )
      .slice(0, 128);
    const routeStateKey = JSON.stringify({
      peer: peerDevice.fingerprint,
      safetyCode,
      onion: managedOnion.onionAddress || prefs.onionAddress || '',
      networkMode: networkModeOf(prefs),
      contacts: committedContacts.map((item) => [
        item.fingerprint,
        Number(item.routeVersion || 0),
      ]),
    });
    if (runtimeRefs.transparencyGossipSentRef.current === routeStateKey)
      return () => {
        cancelled = true;
      };
    const publish = async ({ isLatest }) => {
      const onion = managedOnion.onionAddress || prefs.onionAddress || '';
      const routeBindings = [];
      let presentedRoutes = null;
      for (const contact of committedContacts) {
        const rendezvous = await window.gpq.getRendezvousIdentity({
          targetFingerprint: contact.fingerprint,
        });
        const endpoints = {
          onion,
          nostrRelays: prefs.nostrRelays || [],
          nostrPubkey: rendezvous.nostrPubkey || '',
          rendezvousSecret: rendezvous.rendezvousSecret || '',
          nostrTopic: rendezvous.nostrTopic || '',
          magnetDht: rendezvous.magnetDht || '',
          googleStun: networkModeOf(prefs) === 'direct',
        };
        routeBindings.push({
          routeVersion: Number(contact.routeVersion || 0),
          endpoints,
        });
        if (sameDeviceFingerprint(contact.fingerprint, peerDevice.fingerprint))
          presentedRoutes = endpoints;
      }
      if (!presentedRoutes) {
        const rendezvous = await window.gpq.getRendezvousIdentity({
          targetFingerprint: peerDevice.fingerprint,
        });
        presentedRoutes = {
          onion,
          nostrRelays: prefs.nostrRelays || [],
          nostrPubkey: rendezvous.nostrPubkey || '',
          rendezvousSecret: rendezvous.rendezvousSecret || '',
          nostrTopic: rendezvous.nostrTopic || '',
          magnetDht: rendezvous.magnetDht || '',
          googleStun: networkModeOf(prefs) === 'direct',
        };
        routeBindings.push({ routeVersion: 0, endpoints: presentedRoutes });
      }
      const prepared = await window.gpq.prepareIdentityTransparency({
        routeBindings,
        presentedRoutes,
        deviceLabel: settings.displayName || prefs.username || 'Primary device',
        revokedDevices: [],
      });
      if (cancelled || !isLatest() || !runtimeRefs.verifiedSessionRef.current)
        return false;
      await request('sendCollaborationEvent', {
        event: {
          kind: 'identity_transparency',
          ...prepared.bundle,
        },
      }, { collaborationGeneration, silent: true });
      if (cancelled || !isLatest()) return false;
      runtimeRefs.transparencyGossipSentRef.current = routeStateKey;
      if (prepared.summaries)
        setIdentityTransparency(prepared.summaries);
      return true;
    };
    const scheduled = gossipQueue?.schedule(routeStateKey, publish);
    if (scheduled)
      void scheduled.catch((error) =>
        toast(
          `Signed identity history could not be gossiped: ${error.message}`,
          'danger',
        ),
      );
    return () => {
      cancelled = true;
    };
  }, [
    contacts,
    identity?.fingerprint,
    managedOnion.onionAddress,
    peerDevice?.fingerprint,
    prefs.networkMode,
    prefs.nostrRelays,
    prefs.onionAddress,
    prefs.torOnly,
    prefs.username,
    ready,
    request,
    safetyCode,
    settings.displayName,
    toast,
  ]);

    const {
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
  } = createContactActions({
    EmojiPane,
    applyDeletionLocally,
    collaborationGenerationRef: runtimeRefs.collaborationGenerationRef,
    contactConsent,
    contactDraft,
    contactLinkInput,
    contacts,
    defaultPrefs,
    endCall,
    historyPeerFingerprintRef: runtimeRefs.historyPeerFingerprintRef,
    localContactCardFor,
    messages,
    normalizeUsername,
    parseContactLink,
    peerDevice,
    pendingRouteProposalRef: runtimeRefs.pendingRouteProposalRef,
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
  });

  const clearSavedConnections = async () => {
    await endCall(false);
    await request('disconnect', {}, { silent: true }).catch(() => {});
    const result = await window.gpq.clearSavedConnections();
    setContacts([]);
    setTrustedPeers([]);
    setProfileContact(null);
    setContactConsent(null);
    setNostrContactId('');
    setDhtContactId('');
    setContactLinkInput('');
    resetSession();
    toast(`Cleared ${result.deleted} saved connections and ${result.trustedRemoved} trusted devices. Your identity, preferences, groups, and history remain.`, 'success');
    return result;
  };

    const {
    applyDirectMailboxSystemEvents,
    syncDirectMailboxContact,
    publishDirectMailboxEvent,
    publishDirectSystemEvent,
    distributeGroupRoutes,
    distributeGroupKeyRotation,
    rotateGroupMailboxKey,
    sendDirectMailboxMessage,
    sendDirectMailboxFile,
    deleteDirectMailboxEvent,
  } = useDirectMailbox({
    applyMailboxEvents,
    contactDisplay,
    contacts,
    directMailboxDraft,
    directMailboxMessages,
    eraseMailboxFilesRemovedByEvents,
    groups,
    identity,
    localContactCard,
    mailboxSyncingContactsRef: runtimeRefs.mailboxSyncingContactsRef,
    networkModeOf,
    prefs,
    profileGroup,
    sanitizeChatText,
    setContacts,
    setDirectMailboxDraft,
    setDirectMailboxMessages,
    setDirectMailboxStatus,
    setGroupMailboxMessages,
    setGroups,
    setProfileGroup,
    toast,
    uuid,
  });

    const {
    publishGroupGovernanceEnvelope,
    processGroupGovernanceEvents,
  } = useGroupGovernanceEvents({
    governanceActionLabel,
    governanceApprovalThreshold,
    groupBootstrapAdmissionPublishRef: runtimeRefs.groupBootstrapAdmissionPublishRef,
    groupsRef: runtimeRefs.groupsRef,
    identity,
    networkModeOf,
    prefs,
    profileGroup,
    setGroupGovernancePending,
    setGroups,
    setProfileGroup,
    toast,
  });

  useEffect(() => {
    runtimeRefs.groupGovernanceProcessRef.current = processGroupGovernanceEvents;
    return () => {
      if (runtimeRefs.groupGovernanceProcessRef.current === processGroupGovernanceEvents)
        runtimeRefs.groupGovernanceProcessRef.current = null;
    };
  }, [processGroupGovernanceEvents]);

    const {
    syncGroupMailboxGroup,
  } = useGroupMailboxSync({
    applyMailboxEvents,
    eraseMailboxFilesRemovedByEvents,
    groupMailboxMessages,
    groupMediaControllerRef: runtimeRefs.groupMediaControllerRef,
    identity,
    isGroupCallMailboxEvent,
    mailboxSyncingGroupsRef: runtimeRefs.mailboxSyncingGroupsRef,
    networkModeOf,
    prefs,
    processGroupGovernanceEvents,
    profileGroup,
    setGroupMailboxMessages,
    setGroupMailboxStatus,
    setGroups,
    setProfileGroup,
  });

  useEffect(() => {
    if (groupCall.transport !== 'gpq-media-relay-v1' || groupCall.state === 'idle' || !groupCall.groupId) return undefined;
    const run = () => {
      const group = runtimeRefs.groupsRef.current.find((item) => item.id === groupCall.groupId);
      if (!group) return;
      void syncGroupMailboxGroup(group, true, Math.floor((Date.now() - 15 * 60 * 1000) / 1000));
    };
    run();
    const timer = setInterval(run, 4000);
    return () => clearInterval(timer);
  }, [groupCall.groupId, groupCall.state, groupCall.transport, syncGroupMailboxGroup]);

    const {
    publishGroupMailboxEvent,
    submitGroupGovernanceProposal,
  } = useGroupMailboxPublish({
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
  });

  useEffect(() => {
    runtimeRefs.groupGovernanceSubmitRef.current = submitGroupGovernanceProposal;
    return () => {
      if (runtimeRefs.groupGovernanceSubmitRef.current === submitGroupGovernanceProposal)
        runtimeRefs.groupGovernanceSubmitRef.current = null;
    };
  }, [submitGroupGovernanceProposal]);

    const {
    voteOnGroupGovernanceProposal,
    proposeOwnGroupRouteUpdate,
    publishGroupMediaEvent,
  } = useGroupMediaPublishing({
    identity,
    localContactCard,
    networkModeOf,
    prefs,
    processGroupGovernanceEvents,
    publishGroupGovernanceEnvelope,
    submitGroupGovernanceProposal,
    toast,
  });

  useEffect(() => {
    runtimeRefs.groupMediaPublishRef.current = publishGroupMediaEvent;
    return () => {
      if (runtimeRefs.groupMediaPublishRef.current === publishGroupMediaEvent)
        runtimeRefs.groupMediaPublishRef.current = null;
    };
  }, [publishGroupMediaEvent]);

    const {
    sendGroupMailboxMessage,
    sendGroupMailboxFile,
    deleteGroupMailboxEvent,
  } = createGroupMessageActions({
    groupMailboxDrafts,
    publishGroupMailboxEvent,
    sanitizeChatText,
    setGroupMailboxDrafts,
    setGroupMailboxMessages,
    setGroupMailboxStatus,
    toast,
  });

  useEffect(() => {
    if (networkModeOf(prefs) === 'paused' || !identity?.fingerprint)
      return undefined;
    let cancelled = false;
    const run = async () => {
      for (const group of groups
        .filter((item) => item.mailboxSecret)
        .slice(0, 16)) {
        if (cancelled) return;
        if (
          group.ownerFingerprint === identity.fingerprint &&
          ((group.rotationPendingFingerprints || []).length ||
            (group.removalPendingFingerprints || []).length)
        )
          await distributeGroupKeyRotation(group, true);
        if (
          group.ownerFingerprint === identity.fingerprint &&
          (group.routePendingFingerprints || []).length
        )
          await distributeGroupRoutes(group, true);
        await syncGroupMailboxGroup(group, true);
      }
      for (const contact of contacts
        .filter(
          (item) =>
            item.fingerprint &&
            (item.mutualConsent || item.groupConsentIds?.length),
        )
        .slice(0, 16)) {
        if (cancelled) return;
        await syncDirectMailboxContact(contact, true);
      }
    };
    const initial = setTimeout(() => void run(), 1500);
    const timer = setInterval(() => void run(), 30000);
    return () => {
      cancelled = true;
      clearTimeout(initial);
      clearInterval(timer);
    };
  }, [
    contacts,
    groups,
    identity?.fingerprint,
    prefs.networkMode,
    prefs.torOnly,
    distributeGroupKeyRotation,
    distributeGroupRoutes,
    syncDirectMailboxContact,
    syncGroupMailboxGroup,
  ]);

    const {
    startGroupCall,
    acceptGroupCall,
    declineGroupCall,
  } = createGroupCallActions({
    authorizeConversation,
    callRef: runtimeRefs.callRef,
    groupMediaControllerRef: runtimeRefs.groupMediaControllerRef,
    groupsRef: runtimeRefs.groupsRef,
    identity,
    incomingGroupCall,
    networkModeOf,
    prefs,
    setIncomingGroupCall,
    toast,
  });

  useEffect(() => {
    if (groupCall.state === 'idle' || networkModeOf(prefs) === 'paused')
      return undefined;
    let active = true;
    const run = async () => {
      const group = runtimeRefs.groupsRef.current.find(
        (item) => item.id === groupCall.groupId,
      );
      if (active && group) await syncGroupMailboxGroup(group, true);
    };
    const initial = setTimeout(() => void run(), 250);
    const timer = setInterval(() => void run(), 2000);
    return () => {
      active = false;
      clearTimeout(initial);
      clearInterval(timer);
    };
  }, [
    groupCall.groupId,
    groupCall.state,
    prefs.networkMode,
    prefs.torOnly,
    syncGroupMailboxGroup,
  ]);

    const {
    publishGroupMulticastFile,
    createGroup,
    createPublicGroupBootstrapInvite,
    submitPublicGroupJoinRequest,
    syncPublicGroupJoinRequests,
    proposePublicGroupAdmission,
    publishBootstrapAdmission,
  } = createPublicGroupActions({
    createOrRestoreManagedOnion,
    groupBootstrapJoinCode,
    groupBootstrapPowDifficulty,
    groupDraft,
    identity,
    identityRef: runtimeRefs.identityRef,
    localContactCard,
    managedOnionRef: runtimeRefs.managedOnionRef,
    networkModeOf,
    normalizeUsername,
    onionLocalPort,
    onionVirtualPort,
    pendingBootstrapIntroductionsRef: runtimeRefs.pendingBootstrapIntroductionsRef,
    prefs,
    prefsRef: runtimeRefs.prefsRef,
    profileGroup,
    publishGroupMailboxEvent,
    publishedBootstrapAdmissionIdsRef: runtimeRefs.publishedBootstrapAdmissionIdsRef,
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
  });

  useEffect(() => {
    runtimeRefs.groupBootstrapAdmissionPublishRef.current = publishBootstrapAdmission;
    return () => {
      if (runtimeRefs.groupBootstrapAdmissionPublishRef.current === publishBootstrapAdmission)
        runtimeRefs.groupBootstrapAdmissionPublishRef.current = null;
    };
  }, [managedOnion, onionLocalPort, onionVirtualPort]);

    const {
    syncPendingPublicAdmission,
  } = createAdmissionSyncActions({
    identityRef: runtimeRefs.identityRef,
    pendingBootstrapJoinConnectionsRef: runtimeRefs.pendingBootstrapJoinConnectionsRef,
    profileGroup,
    request,
    setGroupBootstrapStatus,
    setGroups,
    setProfileGroup,
    setRole,
    toast,
  });

  useEffect(() => {
    if (networkModeOf(prefs) === 'paused') return undefined;
    let active = true;
    const run = async () => {
      for (const group of runtimeRefs.groupsRef.current) {
        if (!active) break;
        if (group.bootstrapPending)
          await syncPendingPublicAdmission(group, true);
        else if (group.bootstrapEnabled && group.mailboxSecret)
          await syncPublicGroupJoinRequests(group, true);
      }
    };
    const initial = setTimeout(() => void run(), 1500);
    const timer = setInterval(() => void run(), 30000);
    return () => {
      active = false;
      clearTimeout(initial);
      clearInterval(timer);
    };
  }, [identity?.fingerprint, prefs.networkMode, prefs.torOnly]);

    const {
    inviteCurrentPeerToGroup,
    answerGroupInvite,
    relayGroupIntroductions,
  } = createGroupInvitationActions({
    contacts,
    groupInvite,
    identity,
    localContactCardFor,
    normalizeUsername,
    peerDevice,
    peerName,
    pendingGroupInvitesRef: runtimeRefs.pendingGroupInvitesRef,
    prefs,
    ready,
    request,
    setGroupInvite,
    setGroups,
    toast,
  });

  useEffect(() => {
    runtimeRefs.relayGroupIntroductionsRef.current = relayGroupIntroductions;
    return () => {
      if (runtimeRefs.relayGroupIntroductionsRef.current === relayGroupIntroductions)
        runtimeRefs.relayGroupIntroductionsRef.current = null;
    };
  });

  useEffect(() => {
    const fingerprint = peerDevice?.fingerprint || '';
    if (!ready || !fingerprint) return;
    const groupId = runtimeRefs.pendingBootstrapIntroductionsRef.current.get(fingerprint);
    if (!groupId) return;
    const group = runtimeRefs.groupsRef.current.find((item) => item.id === groupId);
    if (!group) return;
    runtimeRefs.pendingBootstrapIntroductionsRef.current.delete(fingerprint);
    void runtimeRefs.relayGroupIntroductionsRef.current?.(group).catch((error) => {
      runtimeRefs.pendingBootstrapIntroductionsRef.current.set(fingerprint, groupId);
      setGroupBootstrapStatus({ groupId, state: 'failed', detail: error.message });
    });
  }, [peerDevice?.fingerprint, ready]);

    const {
    removeGroup,
    runNostrTest,
    runDhtTest,
    refreshNetworkPrivacy,
    runNetworkLeakTest,
    configureNetworkPrivacy,
  } = createGroupMaintenanceActions({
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
  });

  useEffect(() => {
    const directTransport = call.state !== 'idle' ? call.transport : '';
    const groupTransport = groupCall.state !== 'idle' ? groupCall.transport : '';
    const transport = groupTransport || directTransport;
    if (!transport) {
      if (runtimeRefs.mediaRouteWasActiveRef.current) {
        runtimeRefs.mediaRouteWasActiveRef.current = false;
        void window.gpq.reportNetworkRoute({
          channel: 'media',
          transport: networkModeOf(prefs) === 'paused' ? 'paused' : 'unknown',
          success: false,
          failoverReason: 'The active media session ended.',
        });
      }
      return;
    }
    runtimeRefs.mediaRouteWasActiveRef.current = true;
    void window.gpq.reportNetworkRoute({
      channel: 'media',
      transport,
      peer: groupTransport
        ? `${groupCall.participants.length || 0} group participant(s)`
        : peerLabel,
      latencyMs: Number(webRtcStats.rttMs || 0),
      success: true,
      failoverReason:
        groupCall.relayStatus?.failovers > 0
          ? `Automatic relay failover count: ${groupCall.relayStatus.failovers}`
          : '',
    });
  }, [
    call.state,
    call.transport,
    groupCall.participants.length,
    groupCall.relayStatus?.failovers,
    groupCall.state,
    groupCall.transport,
    peerLabel,
    prefs.directNetworkConsent,
    prefs.networkMode,
    prefs.torOnly,
    webRtcStats.rttMs,
  ]);

  const currentNetworkMode = networkModeOf(prefs);
  const draftNetworkMode = networkModeOf(prefsDraft);
  const networkPaused = currentNetworkMode === 'paused';
  const torNetworkEnabled = currentNetworkMode === 'tor';
  const directNetworkEnabled = currentNetworkMode === 'direct';
  useEffect(() => {
    if (currentNetworkMode !== 'direct') setConnectMethod(previous => ['google-stun', 'magnet-dht'].includes(previous) ? 'onion' : previous);
  }, [currentNetworkMode, setConnectMethod]);
  const torRuntimeBusy = [
    'downloading',
    'verifying',
    'extracting',
    'configuring',
    'repairing',
    'starting',
  ].includes(torRuntime.state);

  const onboardingView = <ConnectionWorkspace kind="onboarding" scope={{
      Field,
      Toggle,
      sandboxLabel,
      sandboxExercise,
      completeOnboarding,
      installTorRuntime,
      normalizeUsername,
      onboardingDraft,
      runTorTest,
      setOnboardingDraft,
      torRuntime,
      torRuntimeBusy,
      torTest,
    }} />;

  const homeView = <ConnectionWorkspace kind="home" scope={{
      Empty,
      contactDisplay,
      contacts,
      editContact,
      identityTransparency,
      localContactCard,
      prefs,
      safeContactLinkPayload,
      setTab,
      setView,
    }} />;

  const contactsView = <ConnectionWorkspace kind="contacts" scope={{
      Empty,
      Field,
      contactDisplay,
      contactLinkInput,
      contacts,
      editContact,
      identityTransparency,
      importContact,
      localContactCard,
      ready,
      requestPermanentContact,
      safeContactLinkPayload,
      setContactLinkInput,
      setDestructiveConfirm,
      setView,
    }} />;

  const connectionView = <ConnectionWorkspace kind="connection" scope={{
      openSettings,
      setTab,
      onBack: () => setView(ready ? 'workspace' : 'home'),
      Field,
      answerCode,
      answerInput,
      applyAnswer,
      compromiseStatus,
      connectContactViaNostr,
      connectMethod,
      connectViaDht,
      contactDisplay,
      contactLinkInput,
      contacts,
      createAnswer,
      createOffer,
      createOnionInvite,
      createOrRestoreManagedOnion,
      dhtContactId,
      directNetworkEnabled,
      hostDhtRendezvous,
      hostNostrRendezvous,
      hostStage,
      installTorRuntime,
      joinOfferInput,
      joinOnionInvite,
      managedOnion,
      networkPaused,
      nostrContactId,
      nostrRendezvous,
      offerCode,
      onionInviteCode,
      onionJoinInput,
      onionLocalPort,
      onionRole,
      onionVirtualPort,
      prefs,
      rendezvousTest,
      role,
      runDhtTest,
      runNostrTest,
      runTorControlTest,
      runTorTest,
      setAnswerInput,
      setConnectMethod,
      setContactLinkInput,
      setContacts,
      setDhtContactId,
      setJoinOfferInput,
      setNostrContactId,
      setOnionJoinInput,
      setOnionLocalPort,
      setOnionRole,
      setOnionVirtualPort,
      setRole,
      setView,
      toast,
      torNetworkEnabled,
      torTest,
      uuid,
    }} />;

  const verifyView = <ConnectionWorkspace kind="verification" scope={{
      onBack: async () => {
        try {
          await request('disconnect');
          resetSession();
          setView('connect');
        } catch (error) { toast(error.message || 'Could not cancel the connection', 'danger'); }
      },
      localVerified, peerVerified,
      safetyCode,
      secure, status,
      verify,
    }} />;

  const remoteOnionVideoUrl = remoteOnionMainKind === 'video' ? remoteOnionMainUrl : '';
  const selfViewHidden = hiddenSelfViewId === call.callId;
  const { compact = false, focusRemote = false, fitRemote = false } = callView?.id === call.callId ? callView : {};
  const setCallViewOptions = options => setCallView(previous => ({
    ...(previous?.id === call.callId ? previous : { id: call.callId }),
    ...options,
  }));
  const hasRemoteVideo = Boolean(remoteOnionVideoUrl || remoteOnionScreenUrl || remoteStream?.getVideoTracks().length);
  const callStage = call.state !== 'idle' && (
    <div className={`call-stage${compact ? ' call-stage-compact' : ''}${focusRemote ? ' call-stage-remote-focus' : ''}${fitRemote ? ' call-stage-fit-remote' : ''}`}>
      <div className="video-tile call-local-tile">
        {!!localStream?.getVideoTracks().length && (
          <video className={selfViewHidden ? 'call-self-view-hidden' : undefined} ref={runtimeRefs.localVideoRef} autoPlay muted playsInline />
        )}
        {(!localStream?.getVideoTracks().length || selfViewHidden) && (
          <span className="call-avatar">
            {(settings.displayName || 'Y')[0]}
          </span>
        )}
        <b>You</b>
      </div>
      <div className="video-tile call-remote-tile">
        {remoteOnionVideoUrl ? (
          <video
            key={remoteOnionVideoUrl}
            ref={runtimeRefs.remoteVideoRef}
            src={remoteOnionVideoUrl}
            data-call-audio="main"
            autoPlay
            muted={deafened}
            playsInline
            style={remoteOnionScreenUrl ? { display: 'none' } : undefined}
          />
        ) : remoteStream?.getVideoTracks().length ? (
          <video ref={runtimeRefs.remoteVideoRef} autoPlay muted playsInline />
        ) : (
          !remoteOnionScreenUrl && <span className="call-avatar">{peerLabel[0]}</span>
        )}
        {remoteOnionScreenUrl && <video key={remoteOnionScreenUrl} ref={runtimeRefs.remoteScreenAudioRef} src={remoteOnionScreenUrl} data-call-audio="screen" autoPlay muted={deafened} playsInline />}
        <b>
          {peerLabel}
          {remoteOnionScreenUrl ? ' · screen' : ''}
        </b>
      </div>
      {!(call.transport === 'onion-media-v1' && remoteOnionMainKind === 'video') && <audio
        key={
          call.transport === 'onion-media-v1' ? remoteOnionMainUrl : 'direct'
        }
        ref={runtimeRefs.remoteAudioRef}
        src={
          call.transport === 'onion-media-v1' ? remoteOnionMainUrl : undefined
        }
        autoPlay
        data-call-audio="main"
        className="remote-audio"
      />}
      <div className="call-toolbar">
        <button aria-label={muted ? 'Unmute microphone' : 'Mute microphone'} disabled={!localStream || call.state === 'ending'} aria-pressed={muted} className={muted ? 'off' : ''} onClick={toggleMute}>
          <NavIcon name={muted ? 'microphoneOff' : 'microphone'} />
        </button>
        <button
          aria-label={deafened ? 'Enable call audio' : 'Deafen call audio'}
          aria-pressed={deafened}
          className={deafened ? 'off' : ''}
          onClick={() => setDeafened((value) => !value)}
        >
          <NavIcon name={deafened ? 'volumeOff' : 'volume'} />
        </button>
        <button
          aria-label={cameraEnabled ? 'Turn camera off' : 'Turn camera on'}
          disabled={cameraBusy || call.state !== 'connected'}
          aria-pressed={cameraEnabled}
          className={!cameraEnabled ? 'off' : ''}
          onClick={() => void toggleCamera().catch(error => toast(error.message || 'Could not change camera', 'danger'))}
        >
          <NavIcon name="video" />
        </button>
        <button
          aria-label={screenSharing ? 'Stop screen sharing' : 'Share screen'}
          disabled={cameraBusy || call.state !== 'connected'}
          aria-pressed={screenSharing}
          className={screenSharing ? 'active' : ''}
          onClick={() =>
            screenSharing ? void stopScreenShare() : void chooseScreen()
          }
        >
          <NavIcon name="screen" />
        </button>
        {screenSharing && (
          <button aria-label={screenPaused ? 'Resume screen sharing' : 'Pause screen sharing'} aria-pressed={screenPaused} onClick={() => void pauseScreen()}>
            <NavIcon name={screenPaused ? 'play' : 'pause'} />
          </button>
        )}
        <button aria-label="End call" disabled={call.state === 'ending'} className="hangup" onClick={() => void endCall(true)}>
          <NavIcon name="hangup" />
        </button>
      </div>
      {callPlaybackError && <div className="call-playback-alert" role="alert"><span>{callPlaybackError}</span><button onClick={() => void resumeCallPlayback()}>Enable call audio</button></div>}
      <CallDetails key={call.callId} call={call} stats={webRtcStats}
        volume={callVolume} hasVolumeOverride={callVolumeOverride?.callId === call.callId}
        setVolume={value => setCallVolumeOverride(value === null ? null : { callId: call.callId, value })}
        resync={call.transport === 'onion-media-v1' && remoteOnionMainUrl ? () => {
          for (const element of [runtimeRefs.remoteAudioRef.current, runtimeRefs.remoteVideoRef.current, runtimeRefs.remoteScreenAudioRef.current]) {
            try { keepCallNearLiveEdge(element, 0.6); } catch {}
          }
          void resumeCallPlayback();
        } : null}
        saveData={saveCallData} setSaveData={value => setSaveCallDataId(value ? call.callId : '')}
        selfViewHidden={selfViewHidden} setSelfViewHidden={value => setHiddenSelfViewId(value ? call.callId : '')}
        hasSelfView={Boolean(localStream?.getVideoTracks().length)}
        compact={compact} onToggleCompact={() => setCallViewOptions({ compact: !compact })} focusRemote={focusRemote}
        onFocusRemote={value => setCallViewOptions({ focusRemote: value })}
        fitRemote={fitRemote} onFitRemote={value => setCallViewOptions({ fitRemote: value })}
        hasRemoteVideo={hasRemoteVideo}
        pushToTalkKey={prefs.pushToTalk && localStream && call.state !== 'ending' ? prefs.pushToTalkKey : ''}
        talkControl={talkControl} muted={muted} toast={toast} />
    </div>
  );

  const chatView = <ConversationWorkspace scope={{
      EmojiPane,
      Empty,
      FileMessage,
      MAX_CHAT_CODE_UNITS,
      MarkdownLite,
      acceptFile,
      beginEdit,
      chatMessages,
      chooseEmoji,
      chooseFile,
      defender,
      deleteFileEverywhere,
      deleteMessageEverywhere,
      draft,
      editingId,
      emojiOpen,
      formatTime,
      messages,
      onDraftChange,
      pauseTransfer,
      peerLabel,
      peerTyping,
      prefs,
      react,
      recording,
      ready,
      rejectFile,
      replyingTo,
      searchScope: safetyCode,
      scanTransfer,
      sendMessage,
      setDestructiveConfirm,
      setDraft,
      setEditingId,
      setEmojiOpen,
      setReactionTarget,
      setReplyingTo,
      setTab,
      settings,
      startVoiceRecording,
      transferMap,
      visibleEmojiForReaction,
    }} />;

  const filesView = <TransferWorkspace scope={{
      ready,
      Empty,
      TransferCard,
      acceptFile,
      rejectFile,
      messages,
      chooseFile,
      defender,
      pauseTransfer,
      prefs,
      retryTransfer,
      scanTransfer,
      transferQueue,
      transfers,
    }} />;

  const openGroupProfile = (group, section = 'chat') => {
    setGroupRoomId(group.id);
    setGroupProfileSection(section);
    setProfileGroup(group);
  };
  const closeGroupRoom = (restoreFocus = false) => {
    setGroupRoomId('');
    setProfileGroup(null);
    if (restoreFocus) requestAnimationFrame(() => document.getElementById(`group-card-${groupRoomId}`)?.focus());
  };
  const configureGroupInviteRelays = async () => {
    const current = runtimeRefs.prefsRef.current;
    if (current.nostrRelays?.length) return;
    const saved = await window.gpq.saveUiPreferences({ ...current, nostrRelays: [...defaultReconnectRelays] });
    setPrefs(saved);
    setPrefsDraft(previous => ({
      ...previous,
      nostrRelays: previous.nostrRelays?.length ? previous.nostrRelays : saved.nostrRelays
    }));
  };
  const groupsView = <GroupWorkspace scope={{
      Empty,
      Field,
      Modal,
      Toggle,
      createGroup,
      groupBootstrapJoinCode,
      groupBootstrapStatus,
      groupDraft,
      groups,
      networkPaused,
      openGroupProfile,
      openSettings,
      setGroupBootstrapJoinCode,
      setGroupDraft,
      submitPublicGroupJoinRequest,
      toast,
    }} room={openedGroup ? {
    Field, networkPaused, prefs, toast, SecurityPolicyEditor,
    formatTime, formatBytes, MarkdownLite, Empty, MAX_CHAT_CODE_UNITS, ready,
    profileGroup: openedGroup,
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
    groupMediaControllerRef: runtimeRefs.groupMediaControllerRef,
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
    groupMailboxDraft: groupMailboxDrafts[openedGroup.id] || '',
    setGroupMailboxDraft: value => setGroupMailboxDrafts(previous => ({ ...previous, [openedGroup.id]: value })),
    sendGroupMailboxMessage,
    groupMailboxStatus,
    removeGroup,
    publishGroupMulticastFile,
    proposeOwnGroupRouteUpdate,
    inviteCurrentPeerToGroup,
    relayGroupIntroductions,
    } : null} />;

  const linksView = <LocalLinksView scope={{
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
    }} />;

  const settingsView = <NetworkPrivacyWorkspace scope={{
      settingsNavigation,
      openSettings,
      prefs,
      settings,
      Field,
      Toggle,
      clearSavedConnections,
      savedConnectionCount: contacts.length,
      savedTrustedDeviceCount: trustedPeers.length,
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
      startTorRuntime,
      stopManagedOnionService,
      stopTorRuntime,
      torNetworkEnabled,
      torRuntime,
      torRuntimeBusy,
      torTest,
    }} />;

  const securityView = <SecurityWorkspace scope={{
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
    }} />;

  const activeGroupCallGroup = groups.find(
    (item) => item.id === groupCall.groupId,
  );
  const groupCallStage = groupCall.state !== 'idle' && (
    <div className="call-stage group-call-stage">
      <div className="group-call-grid">
        <StreamTile
          stream={groupLocalStream}
          label="You"
          muted
          detail={
            groupCall.screen
              ? 'Sharing screen'
              : groupCall.camera
                ? 'Camera'
                : 'Voice'
          }
        />
        {groupRemoteStreams.map((entry) => {
          const member = activeGroupCallGroup?.members?.find(
            (value) => value.fingerprint === entry.fingerprint,
          );
          return (
            <StreamTile
              key={entry.fingerprint}
              stream={entry.stream}
              url={entry.url}
              mime={entry.mime}
              audioUrl={entry.audioUrl || ''}
              label={
                member?.username
                  ? `@${member.username}`
                  : entry.fingerprint.slice(0, 12)
              }
              detail={
                entry.screen
                  ? 'Sharing screen'
                  : entry.camera
                    ? 'Camera'
                    : entry.muted
                      ? 'Muted'
                      : 'Voice'
              }
            />
          );
        })}
      </div>
      <div className="call-toolbar">
        <button
          aria-label={groupCall.muted ? 'Unmute group microphone' : 'Mute group microphone'}
          aria-pressed={groupCall.muted}
          className={groupCall.muted ? 'off' : ''}
          onClick={() => void runtimeRefs.groupMediaControllerRef.current?.toggleMute()}
        >
          <NavIcon name={groupCall.muted ? 'microphoneOff' : 'microphone'} />
        </button>
        <button
          aria-label={groupCall.camera ? 'Turn group camera off' : 'Turn group camera on'}
          aria-pressed={groupCall.camera}
          className={!groupCall.camera ? 'off' : ''}
          disabled={groupCall.screen}
          onClick={() => void runtimeRefs.groupMediaControllerRef.current?.toggleCamera()}
        >
          <NavIcon name="video" />
        </button>
        <button
          aria-label={groupCall.screen ? 'Stop group screen sharing' : 'Share screen with group'}
          aria-pressed={groupCall.screen}
          className={groupCall.screen ? 'active' : ''}
          onClick={() =>
            groupCall.screen
              ? void runtimeRefs.groupMediaControllerRef.current?.stopScreenShare()
              : void chooseScreen('group')
          }
        >
          <NavIcon name="screen" />
        </button>
        <button
          aria-label="End or leave group call"
          className="hangup"
          onClick={() => void runtimeRefs.groupMediaControllerRef.current?.stop(true)}
        >
          <NavIcon name="hangup" />
        </button>
      </div>
      <span className="quality-badge">
        <NavIcon name="lock" />{' '}
        {groupCall.transport === 'gpq-media-relay-v1'
          ? `GPQ-MediaRelay/1 · untrusted relay · layer ${Number(groupCall.sendLayer || 0) + 1}`
          : groupCall.transport === 'tor-onion-mesh-v1'
          ? 'GPQ-AEAD/3 · Tor onion pair mesh'
          : groupCall.transport === 'nostr-dht-stream-v1'
            ? 'GPQ-FullData/1 · Nostr/DHT encrypted stream'
            : 'GPQ-Media/2-group'}{' '}
        · key v{groupCall.keyVersion} · {groupCall.participants.length}{' '}
        participant(s) · {groupCall.state}
        {groupCall.highPrivacy ? ` · fixed ${Math.round(Number(groupCall.recordBytes || 0) / 1024)} KiB/${groupCall.recordIntervalMs} ms · ${Number(groupCall.outgoingMbps || 0).toFixed(2)} Mbps out` : ''}
      </span>
    </div>
  );

  const workspace = <WorkspaceView scope={{
      callStage,
      requestContactRemoval: removeContact,
      openSettings,
      sendDirectMailboxFile,
      conversationDrafts,
      setConversationDrafts,
      networkPaused,
      directMailboxMessages,
      syncDirectMailboxContact,
      publishDirectMailboxEvent,
      connectContactAutomatically,
      setView,
      DiagnosticsView,
      NetworkPrivacyView,
      call,
      chatView,
      configureNetworkPrivacy,
      contacts,
      contactsView,
      deafened,
      diagnostics,
      editContact,
      exportDiagnostics,
      filesView,
      groupsView,
      hardwareMedia,
      linksView,
      mediaCrypto,
      muted,
      navItems,
      networkPrivacy,
      normalizeUsername,
      peerDevice,
      peerLabel,
      ready,
      refreshNetworkPrivacy,
      restartBackend,
      rotation,
      runNetworkLeakTest,
      safetyCode,
      securityView,
      setDeafened,
      setTab,
      settings,
      settingsView,
      shellDiagnostics,
      startCall,
      tab,
      testConnection,
      toggleMute,
      transferQueue,
      uuid,
      webRtcStats,
    }} />;

  const compromiseLockView = <CompromiseLockView scope={{
      Field,
      compromiseAuth,
      compromiseStatus,
      setCompromiseAuth,
      unlockCompromise,
    }} />;

  const overlayScope = {
    networkModeConfirm,
    Modal,
    setNetworkModeConfirm,
    applyNetworkMode,
    incomingCall,
    rejectCall,
    peerLabel,
    acceptCall,
    incomingGroupCall,
    declineGroupCall,
    acceptGroupCall,
    incomingLink,
    setIncomingLink,
    Field,
    mountPort,
    setMountPort,
    request,
    networkPaused,
    localLinkPresenceRequest,
    setLocalLinkPresenceRequest,
    timeRemaining,
    rotationProposal,
    setRotationProposal,
    voteRotation,
    trustDialog,
    setTrustDialog,
    trustLabel,
    setTrustLabel,
    trustPeer,
    screenDialog,
    setScreenDialog,
    setScreenSources,
    setScreenDialogTarget,
    prefs,
    screenSources,
    startScreenShare,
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
    requestContactRemoval: removeContact,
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
    destructiveConfirm,
    setDestructiveConfirm,
    wipeAllConnections,
    deleteCategoryEverywhere,
    panicConfirm,
    setPanicConfirm,
    panic,
    dragging,
    Toasts,
    toasts,
  };

  return (
    <AppShell
      maximized={maximized}
      peerConnected={ready}
      status={status}
      sandboxLabel={sandboxLabel}
      torNetworkEnabled={torNetworkEnabled}
      networkPaused={networkPaused}
      compromiseLocked={compromiseStatus.locked}
      view={view}
      startupUpdatesEnabled={Boolean(prefs.onboardingComplete && view !== 'loading' && view !== 'onboarding' &&
        !compromiseStatus.locked && !networkPaused && (!torNetworkEnabled || prefs.torRuntimeAutoStart === false || torRuntime.running))}
      onMinimize={window.gpq.minimize}
      onOpenSettings={() => openSettings()}
      onMaximize={window.gpq.maximize}
      onClose={window.gpq.close}
    >
      {compromiseStatus.locked || view === 'compromise' ? (
        compromiseLockView
      ) : view === 'loading' ? (
        <main className="loading-view">
          {privacyLoadError ? <div>
            <p role="alert">{privacyLoadError}</p>
            <button onClick={() => {
              setPrivacyLoadError('');
              setPrivacyLoadAttempt(attempt => attempt + 1);
            }}>Retry loading</button>
          </div> : 'Loading encrypted local state…'}
        </main>
      ) : view === 'onboarding' ? (
        onboardingView
      ) : view === 'home' ? (
        workspace
      ) : view === 'home-settings' ? (
        <main className="home-settings-shell">
          <button className="back-button" onClick={() => setView('home')}>
            ← Back
          </button>
          {settingsView}
        </main>
      ) : view === 'connect' ? (
        connectionView
      ) : view === 'verify' ? (
        verifyView
      ) : (
        workspace
      )}
      {!compromiseStatus.locked && groupCallStage}
      <AppOverlays scope={overlayScope} />
    </AppShell>
  );
}

export default App;
