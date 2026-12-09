import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { enforceControllerScope } from './generated/controllerScopes.js';
import { queueTypingSignal } from './typingSignalScheduler.js';
import { secureSessionTransport } from './sessionTransport.js';
import { reconcileSettingsDraft } from '../../../settingsValues.js';
import { torControlRequest } from '../../../torControlRequest.js';
import { isFileHandle, requireFileHandle } from '../../../fileAccess.js';

export function createSessionActions(scope) {
  scope = enforceControllerScope('createSessionActions', scope);
  const {
    activateNativeSessionRef,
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
    expectedPeerFingerprintRef,
    expirySeconds,
    formatBytes,
    groupMediaControllerRef,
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
    recorderChunksRef,
    recorderRef,
    recorderStartedRef,
    recorderStreamRef,
    recorderTimerRef,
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
    typingTimerRef,
    typingStateRef,
    typingLastSentAtRef,
    typingSendChainRef,
    updateQueue,
    updateTransfer,
    uuid,
  } = scope
const addFileToQueue = async (path, kind = 'file') => {
    if (!path) return;
    try {
      const sourceHandle = requireFileHandle(path);
      const item = await window.gpq.inspectFile(sourceHandle);
      if (!peerDevice?.fingerprint)
        throw new Error(
          'The verified peer device identity is not available yet',
        );
      const entry = {
        id: uuid(),
        ...item,
        path: sourceHandle,
        kind,
        status: 'queued',
        completed: '0',
        createdAt: new Date().toISOString(),
        sending: true,
        peerFingerprint: peerDevice.fingerprint,
      };
      updateQueue((previous) => [...previous, entry].slice(-256));
      toast(
        `${item.fileName} added to the encrypted transfer queue`,
        'success',
      );
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const chooseFile = async () => {
    try {
      await addFileToQueue(await window.gpq.selectFile());
    } catch (error) {
      toast(`File selection failed: ${error?.message || String(error)}`, 'danger');
    }
  };

  const sendTypingState = (typing) =>
    queueTypingSignal({
      request,
      typingStateRef,
      typingLastSentAtRef,
      typingSendChainRef,
      typing,
    });

  const sendMessage = async () => {
    const text = prepareChatText(draft, emojiAliasMap);
    if (!text) return;
    try {
      if (editingId) {
        await request('editMessage', { messageId: editingId, text });
        setEditingId('');
      } else {
        const sent = await request('sendChat', {
          text,
          expiresSeconds: expirySeconds,
          replyTo: replyingTo?.id || '',
        });
        if (sent?.kind === 'message' && sent?.id)
          setMessages((previous) =>
            [
              ...previous.filter((item) => item.id !== sent.id),
              {
                ...sent,
                text: sanitizeChatText(sent.text || text),
                direction: 'outgoing',
                reactions: sent.reactions || {},
                receipt: 'sent',
              },
            ].slice(-500),
          );
      }
      setDraft('');
      setReplyingTo(null);
      setEmojiOpen(false);
      if (typingTimerRef.current) {
        clearTimeout(typingTimerRef.current);
        typingTimerRef.current = null;
      }
      await sendTypingState(false).catch(() => {});
    } catch (error) {
      toast(error?.message || 'The encrypted message could not be sent', 'danger');
    }
  };

  const onDraftChange = (value) => {
    setDraft(sanitizeChatText(value.slice(0, MAX_CHAT_CODE_UNITS)));
    if (!ready || !prefs.typingIndicators) return;
    if (typingTimerRef.current) {
      clearTimeout(typingTimerRef.current);
      typingTimerRef.current = null;
    }
    if (!value) {
      void sendTypingState(false).catch(() => {});
      return;
    }
    void sendTypingState(true).catch(() => {});
    typingTimerRef.current = setTimeout(() => {
      typingTimerRef.current = null;
      void sendTypingState(false).catch(() => {});
    }, 3000);
  };

  const chooseEmoji = (emoji) => {
    setDraft((previous) => sanitizeChatText(`${previous}${emoji}`));
    const recent = [
      emoji,
      ...prefs.recentEmoji.filter((item) => item !== emoji),
    ].slice(0, 32);
    const next = { ...prefs, recentEmoji: recent };
    setPrefs(next);
    setPrefsDraft(next);
    void window.gpq.saveUiPreferences(next);
  };

  const react = async (messageId, emoji, add = true) => {
    try {
      await request('reactMessage', { messageId, emoji, add });
    } catch (error) {
      toast(error.message || 'Unable to update reaction', 'danger');
    } finally {
      setReactionTarget('');
    }
  };

  const beginEdit = (message) => {
    setEditingId(message.id);
    setReplyingTo(null);
    setDraft(message.text || '');
    setTab('chat');
  };

  const acceptFile = async (message) => {
    const nativeSessionId = message.nativeSessionId || '';
    try {
      if (!ready || (message.peerFingerprint && !sameDeviceFingerprint(message.peerFingerprint, peerDevice?.fingerprint)))
        throw new Error('Open the original verified conversation before accepting this file.');
      const policyGroup = message.groupId
        ? groups.find((item) => item.id === message.groupId) || null
        : null;
      await authorizeConversation({
        contact: policyGroup ? null : currentContact,
        group: policyGroup,
        action: 'file-receive',
        transport:
          secureSessionTransport(diagnostics, prefs),
        fileSize: Number(message.size || 0),
      });
      await request('acceptIncoming', {
        transferId: message.transferId,
        securityContext: {
          contactId: policyGroup ? '' : currentContact?.id || '',
          groupId: policyGroup?.id || '',
          action: 'file-receive',
          transport: secureSessionTransport(diagnostics, prefs),
          fileSize: Number(message.size || 0),
          identityVerified: ready,
          protocolVersion: peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION,
        },
      }, { nativeSessionId });
      updateTransfer(message.transferId, {
        id: message.transferId,
        nativeSessionId,
        fileName: message.name,
        total: message.size,
        sending: false,
        status: 'transferring',
        acceptedAt: Date.now(),
        detail:
          message.resumableBytes && message.resumableBytes !== '0'
            ? `Resuming at ${formatBytes(message.resumableBytes)}`
            : 'Receiving verified GPQSeed/2 pieces',
      });
    } catch (error) {
      updateTransfer(message.transferId, { status: 'offered', detail: error.message });
      toast(`File acceptance failed: ${error.message}`, 'danger');
    }
  };

  const rejectFile = async (message) => {
    try {
      await request('rejectIncoming', { transferId: message.transferId }, { nativeSessionId: message.nativeSessionId || '' });
      updateTransfer(message.transferId, {
        status: 'declined',
        detail: 'Declined',
      });
    } catch (error) {
      toast(`File rejection failed: ${error.message}`, 'danger');
    }
  };

  const pauseTransfer = async (item) => {
    const id = item.id || item.transferId;
    try {
      await request('setTransferPaused', {
        transferId: id,
        paused: !item.paused,
      }, { nativeSessionId: item.nativeSessionId || '' });
    } catch (error) {
      toast(`Unable to change transfer state: ${error.message}`, 'danger');
    }
  };

  const retryTransfer = async (item) => {
    if (!peerDevice?.fingerprint || !sameDeviceFingerprint(item.peerFingerprint, peerDevice.fingerprint)) {
      toast('Reconnect to the original verified peer before retrying this file.', 'danger');
      return;
    }
    let replacement = {};
    const queued = item;
    if (!isFileHandle(queued.path) || /capability.*(?:unavailable|expired|exhausted)|file access is unavailable/i.test(queued.error || queued.detail || '')) {
      try {
        const selected = await window.gpq.selectFile();
        if (!selected) return;
        const inspected = await window.gpq.inspectFile(requireFileHandle(selected));
        if (queued.sha256 && inspected.sha256 !== queued.sha256)
          throw new Error('Choose the original file to retry this transfer. Its SHA-256 must match.');
        replacement = { ...inspected, path: selected };
      } catch (error) { toast(error.message, 'danger'); return; }
    }
    updateQueue((previous) =>
      previous.map((entry) =>
        entry.id === item.id && sameDeviceFingerprint(entry.peerFingerprint, peerDevice.fingerprint)
          ? { ...entry, ...replacement, status: 'queued', error: '' }
          : entry,
      ),
    );
    updateTransfer(item.id, { status: 'queued', error: '', detail: 'Retrying the original file', completed: '0' });
  };

  const scanTransfer = async (item) => {
    try {
      const result = await window.gpq.defenderScan(item.path);
      updateTransfer(item.id, {
        defender: result.clean ? 'clean' : 'threat',
        detail: result.clean
          ? 'Windows Defender found no threat'
          : 'Windows Defender reported a threat',
      });
      toast(
        result.clean
          ? 'Windows Defender found no threat'
          : 'Windows Defender reported a threat',
        result.clean ? 'success' : 'danger',
      );
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const startVoiceRecording = async () => {
    if (recording.active) {
      recorderRef.current?.stop();
      return;
    }
    try {
      const audio = {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      };
      if (prefs.audioinput) audio.deviceId = { exact: prefs.audioinput };
      const stream = await navigator.mediaDevices.getUserMedia({
        audio,
        video: false,
      });
      const mime = ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus'].find(
        (type) => MediaRecorder.isTypeSupported(type),
      );
      if (!mime)
        throw new Error(
          'This Chromium build does not provide a supported Opus recording container',
        );
      const recorder = new MediaRecorder(stream, {
        mimeType: mime,
        audioBitsPerSecond: 64000,
      });
      recorderRef.current = recorder;
      recorderStreamRef.current = stream;
      recorderChunksRef.current = [];
      recorderStartedRef.current = Date.now();
      recorder.ondataavailable = (event) => {
        if (event.data?.size) recorderChunksRef.current.push(event.data);
      };
      recorder.onstop = async () => {
        if (recorderTimerRef.current) clearInterval(recorderTimerRef.current);
        stopStream(stream);
        setRecording({ active: false, elapsedMs: 0 });
        const blob = new Blob(recorderChunksRef.current.splice(0), {
          type: mime,
        });
        if (!blob.size) return;
        try {
          const saved = await window.gpq.saveVoiceClip(
            await blob.arrayBuffer(),
            mime.split(';')[0],
            Date.now() - recorderStartedRef.current,
          );
          await addFileToQueue(saved.path, 'voice');
        } catch (error) {
          toast(error.message, 'danger');
        }
      };
      recorder.start(500);
      setRecording({ active: true, elapsedMs: 0 });
      recorderTimerRef.current = setInterval(
        () =>
          setRecording({
            active: true,
            elapsedMs: Date.now() - recorderStartedRef.current,
          }),
        250,
      );
    } catch (error) {
      toast(`Microphone recording failed: ${error.message}`, 'danger');
    }
  };

  const playTestTone = async () => {
    try {
      const context = new AudioContext();
      const oscillator = context.createOscillator();
      const gain = context.createGain();
      gain.gain.value = Math.max(0.02, (prefs.outputVolume / 100) * 0.15);
      oscillator.frequency.value = 440;
      oscillator.connect(gain).connect(context.destination);
      oscillator.start();
      oscillator.stop(context.currentTime + 0.45);
      setTimeout(() => context.close().catch(() => {}), 800);
    } catch {
      toast('Unable to play the test tone', 'danger');
    }
  };

  const applyNetworkMode = async (modeValue) => {
    const mode = ['tor', 'paused', 'direct'].includes(modeValue)
      ? modeValue
      : 'paused';
    setNetworkModeConfirm('');
    try {
      const currentMode = networkModeOf(prefs);
      let saved;
      if (mode === 'paused' && currentMode !== 'paused') {
        saved = await window.gpq.setNetworkMode('paused');
        saved = await window.gpq.saveUiPreferences({
          ...prefsDraft,
          networkMode: 'paused',
          torOnly: false,
          directNetworkConsent: false,
        });
      } else {
        const staged = await window.gpq.saveUiPreferences({
          ...prefsDraft,
          networkMode: currentMode,
          torOnly: currentMode === 'tor',
          directNetworkConsent: currentMode === 'direct',
        });
        saved =
          currentMode === mode ? staged : await window.gpq.setNetworkMode(mode);
      }
      const backend = await request('saveSettings', {
        ...settingsDraft,
        torOnly: mode === 'tor',
        torSocksHost: saved.torSocksHost,
        torSocksPort: saved.torSocksPort,
        uploadLimitKbps: saved.uploadLimitKbps,
        downloadLimitKbps: saved.downloadLimitKbps,
        concurrentTransfers: saved.concurrentTransfers,
        keyRotationHours: Number(settingsDraft.keyRotationHours || 1),
        trafficCamouflage: saved.trafficCamouflage,
        highPrivacyRecordBytes: saved.highPrivacyRecordBytes,
        highPrivacyIntervalMs: saved.highPrivacyIntervalMs,
        highPrivacyMaxDeliveryDelayMs: saved.highPrivacyMaxDeliveryDelayMs,
        highPrivacyFilePaddingRecords: saved.highPrivacyFilePaddingRecords,
        highPrivacyStartPaddingRecords: saved.highPrivacyStartPaddingRecords,
        highPrivacyStopPaddingRecords: saved.highPrivacyStopPaddingRecords,
        highPrivacyGroupCalls: saved.highPrivacyGroupCalls === true,
        highPrivacyGroupEpochMs: saved.highPrivacyGroupEpochMs,
        highPrivacyGroupStopPaddingEpochs: saved.highPrivacyGroupStopPaddingEpochs,
        serviceProfiles: saved.serviceProfiles,
      });
      setPrefs(saved);
      setPrefsDraft(saved);
      setSettings(backend.settings || settingsDraft);
      setSettingsDraft(backend.settings || settingsDraft);
      if (mode === 'tor')
        toast(
          'Tor mode enabled. All client-created external connections must use Tor; UDP and direct WebRTC are disabled.',
          'success',
        );
      else if (mode === 'direct')
        toast(
          'Direct or own-VPN networking enabled. UDP, Google STUN, DHT, and direct WebRTC are available.',
          'success',
        );
      else
        toast(
          'Networking paused. Every active client connection was terminated.',
          'success',
        );
      return saved;
    } catch (error) {
      toast(error.message || String(error), 'danger');
      throw error;
    }
  };

  const chooseNetworkMode = (mode) => {
    if (mode === 'paused') {
      void applyNetworkMode('paused').catch(() => {});
      return;
    }
    setNetworkModeConfirm(mode);
  };

  const saveAllSettings = async () => {
    try {
      const ui = await window.gpq.saveUiPreferences(prefsDraft);
      const backend = await request('saveSettings', {
        ...settingsDraft,
        torOnly: ui.torOnly,
        torSocksHost: ui.torSocksHost,
        torSocksPort: ui.torSocksPort,
        uploadLimitKbps: ui.uploadLimitKbps,
        downloadLimitKbps: ui.downloadLimitKbps,
        concurrentTransfers: ui.concurrentTransfers,
        keyRotationHours: Number(settingsDraft.keyRotationHours || 1),
        trafficCamouflage: ui.trafficCamouflage,
        highPrivacyRecordBytes: ui.highPrivacyRecordBytes,
        highPrivacyIntervalMs: ui.highPrivacyIntervalMs,
        highPrivacyMaxDeliveryDelayMs: ui.highPrivacyMaxDeliveryDelayMs,
        highPrivacyFilePaddingRecords: ui.highPrivacyFilePaddingRecords,
        highPrivacyStartPaddingRecords: ui.highPrivacyStartPaddingRecords,
        highPrivacyStopPaddingRecords: ui.highPrivacyStopPaddingRecords,
        highPrivacyGroupCalls: ui.highPrivacyGroupCalls === true,
        highPrivacyGroupEpochMs: ui.highPrivacyGroupEpochMs,
        highPrivacyGroupStopPaddingEpochs: ui.highPrivacyGroupStopPaddingEpochs,
        serviceProfiles: ui.serviceProfiles,
      }, { silent: true });
      setPrefs(ui);
      setPrefsDraft(current => reconcileSettingsDraft(current, prefsDraft, ui));
      const observed = latestSettingsRef.current;
      const savedSettings = backend.settings || settingsDraft;
      latestSettingsRef.current = savedSettings;
      setSettings(savedSettings);
      setSettingsDraft(current => reconcileSettingsDraft(current, settingsDraft, savedSettings, observed));
      toast('Settings saved', 'success');
      return { ok: true };
    } catch (error) {
      const detail = error?.message || 'The preferences could not be applied.';
      toast(`Could not finish saving settings: ${detail}`, 'danger');
      return { ok: false, error: detail };
    }
  };

  const updateRecoveryState = (patch) =>
    setRecoveryState((previous) => ({ ...previous, ...patch }));

  const exportIdentityRecovery = async () => {
    if (recoveryState.exportPassword !== recoveryState.exportConfirm) {
      toast('The recovery passwords do not match', 'danger');
      return;
    }
    updateRecoveryState({ busy: true, phase: 'exporting', verification: null });
    try {
      const result = await window.gpq.exportRecoveryKit({
        password: recoveryState.exportPassword,
        confirmPassword: recoveryState.exportConfirm,
        includeRecoveryCodes: recoveryState.includeRecoveryCodes,
      });
      if (!result) return;
      updateRecoveryState({
        exportPassword: '',
        exportConfirm: '',
        lastExport: result,
      });
      toast('Encrypted identity recovery kit written and fully decrypted for verification', 'success');
    } catch (error) {
      toast(error.message || String(error), 'danger');
    } finally {
      updateRecoveryState({ busy: false });
    }
  };

  const chooseIdentityRecoveryKit = async () => {
    updateRecoveryState({ busy: true, phase: 'selecting', verification: null });
    try {
      const selected = await window.gpq.selectRecoveryKit();
      if (!selected) return;
      updateRecoveryState({
        selectedPath: selected.path,
        selectedMetadata: selected.metadata,
        unlockPassword: '',
        recoveryCodes: '',
      });
    } catch (error) {
      toast(error.message || String(error), 'danger');
    } finally {
      updateRecoveryState({ busy: false });
    }
  };

  const verifyIdentityRecoveryKit = async () => {
    if (!recoveryState.selectedPath) {
      toast('Select a recovery kit first', 'danger');
      return;
    }
    updateRecoveryState({ busy: true, phase: 'verifying', verification: null });
    try {
      const result = await window.gpq.verifyRecoveryKit({
        path: recoveryState.selectedPath,
        password: recoveryState.unlockPassword,
        recoveryCodes: recoveryState.recoveryCodes,
      });
      updateRecoveryState({ verification: result, unlockPassword: '' });
      toast('Recovery kit decrypted and validated successfully', 'success');
    } catch (error) {
      toast(error.message || String(error), 'danger');
    } finally {
      updateRecoveryState({ busy: false });
    }
  };

  const restoreIdentityRecoveryKit = async () => {
    if (!recoveryState.selectedPath) {
      toast('Select a recovery kit first', 'danger');
      return;
    }
    if (
      !window.confirm(
        'Restore this identity recovery kit? Current contacts, groups, identity keys, trusted devices, onion identity, rendezvous identity, and settings will be replaced. Networking will remain paused.',
      )
    )
      return;
    updateRecoveryState({ busy: true, phase: 'importing' });
    try {
      const result = await window.gpq.importRecoveryKit({
        path: recoveryState.selectedPath,
        password: recoveryState.unlockPassword,
        recoveryCodes: recoveryState.recoveryCodes,
      });
      toast(
        `Recovery restored: ${result.contacts} contacts and ${result.groups} groups. Reloading with networking paused.`,
        'success',
      );
      setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      toast(error.message || String(error), 'danger');
      updateRecoveryState({ busy: false });
    }
  };

  const copyRecoveryCodes = async () => {
    const codes = recoveryState.lastExport?.recoveryCodes || [];
    if (!codes.length) return;
    await window.gpq.copyText(codes.join('\n'));
    toast('Recovery codes copied', 'success');
  };

  const savePrintableRecoveryCodes = async () => {
    const exported = recoveryState.lastExport;
    if (!exported?.recoveryCodes?.length) return;
    updateRecoveryState({ busy: true, phase: 'saving-codes' });
    try {
      const saved = await window.gpq.saveRecoveryCodes({
        recoveryId: exported.recoveryId,
        createdAt: exported.createdAt,
        codes: exported.recoveryCodes,
      });
      if (saved) toast('Printable recovery codes saved', 'success');
    } catch (error) {
      toast(error.message || String(error), 'danger');
    } finally {
      updateRecoveryState({ busy: false });
    }
  };

  const runTorTest = async () => {
    setTorTest({ state: 'testing', detail: 'Testing local Tor SOCKS proxy…' });
    try {
      const result = await window.gpq.testTor(
        prefsDraft.torSocksHost,
        prefsDraft.torSocksPort,
      );
      setTorTest({
        state: 'ok',
        detail: `${result.detail} (${result.latencyMs} ms)`,
      });
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
    }
  };

  const torControlPayload = (extra = {}) => torControlRequest({
    host: prefsDraft.torControlHost || '127.0.0.1',
    port: Number(prefsDraft.torControlPort || 9051),
    cookiePath: prefsDraft.torControlCookiePath !== prefs.torControlCookiePath ? prefsDraft.torControlCookiePath : undefined,
    virtualPort: Number(onionVirtualPort || prefsDraft.onionVirtualPort || 443),
    localPort: Number(onionLocalPort || prefsDraft.onionLocalPort || 17654),
    ...extra,
  });

  const runTorControlTest = async () => {
    setTorTest({
      state: 'testing',
      detail: 'Testing Tor ControlPort authentication…',
    });
    try {
      const result = await window.gpq.testTorControl(torControlPayload());
      setTorTest({
        state: 'ok',
        detail: `${result.detail}${result.version ? ` Tor ${result.version}.` : ''} (${result.latencyMs} ms)`,
      });
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
    }
  };

  const installTorRuntime = async (forceDownload = false) => {
    setTorTest({
      state: 'testing',
      detail: forceDownload
        ? 'Downloading and reinstalling a verified Tor Expert Bundle…'
        : 'Installing or repairing the app-managed Tor runtime…',
    });
    try {
      const result = await window.gpq.installTor({
        forceDownload: Boolean(forceDownload),
      });
      setTorRuntime((previous) => ({ ...previous, ...result }));
      if (result.preferences) {
        const merged = { ...defaultPrefs, ...result.preferences };
        setPrefs(merged);
        setPrefsDraft(merged);
        setOnionVirtualPort(Number(merged.onionVirtualPort || 443));
        setOnionLocalPort(Number(merged.onionLocalPort || 17654));
      }
      setTorTest({
        state: 'ok',
        detail: `${result.detail || 'Tor is ready.'}${result.signatureFingerprint ? ` Verified with Tor Browser Developers key ${result.signatureFingerprint}.` : ''}`,
      });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const repairTorRuntime = async () => {
    setTorTest({ state: 'testing', detail: 'Checking and repairing Tor…' });
    try {
      const result = await window.gpq.repairTor();
      setTorRuntime((previous) => ({ ...previous, ...result }));
      if (result.preferences) {
        const merged = { ...defaultPrefs, ...result.preferences };
        setPrefs(merged);
        setPrefsDraft(merged);
      }
      setTorTest({ state: 'ok', detail: result.detail || 'Tor was repaired and restarted.' });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const discoverTorRuntime = async () => {
    setTorTest({ state: 'testing', detail: 'Searching for existing Tor installations…' });
    try {
      const result = await window.gpq.discoverTor();
      setTorRuntime((previous) => ({ ...previous, ...result }));
      setTorTest({ state: result.installed || result.discovered?.length ? 'ok' : 'failed', detail: result.detail });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const startTorRuntime = async () => {
    setTorTest({ state: 'testing', detail: 'Starting app-managed Tor…' });
    try {
      const result = await window.gpq.startTorRuntime();
      setTorRuntime((previous) => ({ ...previous, ...result }));
      if (result.preferences) {
        const merged = { ...defaultPrefs, ...result.preferences };
        setPrefs(merged);
        setPrefsDraft(merged);
      }
      setTorTest({ state: 'ok', detail: result.detail || 'Tor is running.' });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const stopTorRuntime = async () => {
    setTorTest({ state: 'testing', detail: 'Stopping app-managed Tor…' });
    try {
      const result = await window.gpq.stopTorRuntime();
      setTorRuntime((previous) => ({ ...previous, ...(result || {}), running: false }));
      setTorTest({ state: 'ok', detail: result?.detail || 'Tor is stopped.' });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const createOrRestoreManagedOnion = async (rotate, runtimePreferences) => {
    setTorTest({
      state: 'testing',
      detail: rotate
        ? 'Rotating the managed Tor v3 onion service…'
        : 'Creating or restoring the managed Tor v3 onion service…',
    });
    try {
      const result = await window.gpq.createManagedOnion(
        torControlPayload({
          rotate: Boolean(rotate),
          ...(runtimePreferences && {
            host: runtimePreferences.torControlHost,
            port: runtimePreferences.torControlPort,
            cookiePath: undefined,
          }),
        }),
      );
      const next = {
        ...(runtimePreferences || prefsDraft),
        onionAddress: result.onionAddress,
        onionVirtualPort: result.virtualPort,
        onionLocalPort: result.localPort,
      };
      const saved = await window.gpq.saveUiPreferences(next);
      setManagedOnion(result);
      setPrefs(saved);
      setPrefsDraft(saved);
      setOnionAddressInput(result.onionAddress);
      setOnionVirtualPort(result.virtualPort);
      setOnionLocalPort(result.localPort);
      setTorTest({
        state: 'ok',
        detail: `${result.restored ? 'Restored' : 'Created'} ${result.onionAddress}. Tor keeps the private key inside operating-system-protected storage.`,
      });
      return result;
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
      return null;
    }
  };

  const stopManagedOnionService = async (destroyKey) => {
    setTorTest({
      state: 'testing',
      detail: destroyKey
        ? 'Destroying the managed onion key…'
        : 'Stopping the managed onion service…',
    });
    try {
      const result = destroyKey
        ? await window.gpq.destroyManagedOnion(torControlPayload())
        : await window.gpq.stopManagedOnion(torControlPayload());
      const next = destroyKey
        ? { ...prefsDraft, onionAddress: '' }
        : prefsDraft;
      if (destroyKey) {
        const saved = await window.gpq.saveUiPreferences(next);
        setPrefs(saved);
        setPrefsDraft(saved);
        setOnionAddressInput('');
      }
      setManagedOnion(result);
      setTorTest({
        state: 'ok',
        detail: destroyKey
          ? 'The onion private key was destroyed and the service removed.'
          : 'The onion service was removed from Tor. Its protected key remains available for restoration.',
      });
    } catch (error) {
      setTorTest({ state: 'failed', detail: error.message || String(error) });
    }
  };

  const createOffer = async () => {
    setRole('host');
    setHostStage('gathering');
    setOfferCode('');
    setAnswerInput('');
    try {
      await request('createOffer');
    } catch {
      setHostStage('idle');
    }
  };

  const createAnswer = async () => {
    if (!joinOfferInput.trim())
      return toast('Paste the host invite first', 'danger');
    setRole('join');
    setJoinStage('gathering');
    setAnswerCode('');
    try {
      await request('createAnswer', { code: joinOfferInput.trim() });
    } catch {
      setJoinStage('idle');
    }
  };

  const applyAnswer = async () => {
    if (!answerInput.trim())
      return toast('Paste the returned answer first', 'danger');
    setHostStage('connecting');
    try {
      await request('applyAnswer', { code: answerInput.trim() });
    } catch {
      setHostStage('answer');
    }
  };

  const createOnionInvite = async () => {
    try {
      // A saved onion address is not proof that the service exists in the current
      // Tor process. Restore/register it first on every manual invitation.
      let onion = managedOnion?.active ? managedOnion : await createOrRestoreManagedOnion(false);
      if (!onion?.active || !/^[a-z2-7]{56}\.onion$/.test(String(onion.onionAddress || '').trim().toLowerCase()))
        throw new Error('The managed Tor onion service is not active');
      const result = await request('createOnionOffer', {
        onionAddress: onion.onionAddress,
        virtualPort: Number(onion.virtualPort || onionVirtualPort),
        localPort: Number(onion.localPort || onionLocalPort),
      });
      setOnionAddressInput(result.onionAddress || onion.onionAddress || '');
      setOnionInviteCode(result.inviteCode || '');
      setRole('host');
      toast(
        'Tor onion service is active and the GPQO2 invite is ready. Keep this window open while the peer connects.',
        'success',
      );
    } catch (error) {
      const message = String(error?.message || error || 'Unable to create the onion invitation');
      setOnionInviteCode('');
      toast(`Onion invite failed: ${message}`, 'danger');
    }
  };

  const joinOnionInvite = async () => {
    if (!onionJoinInput.trim())
      return toast('Paste the GPQO1 or GPQO2 onion invite first', 'danger');
    try {
      await request('joinOnion', { inviteCode: onionJoinInput.trim() });
      setRole('join');
      toast('Connecting through Tor. A newly published onion service can take several minutes to become reachable; Ocra will keep retrying automatically.', 'success');
    } catch (error) {
      const message = String(error?.message || error || 'Unable to join the onion invitation');
      toast(`Onion connection failed: ${message}`, 'danger');
    }
  };

  const hostNostrRendezvous = async (targetContact) => {
    if (networkModeOf(prefs) === 'paused')
      return toast(
        'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
        'danger',
      );
    const relays = Array.isArray(prefs.nostrRelays) ? prefs.nostrRelays : [];
    if (!relays.length)
      return toast('Add at least one Nostr relay in Settings first', 'danger');
    setNostrRendezvous({
      state: 'testing',
      detail:
        'Preparing the managed onion service and publishing an encrypted rendezvous record…',
    });
    try {
      let onion = managedOnion.active
        ? managedOnion
        : await createOrRestoreManagedOnion(false);
      if (!onion?.onionAddress)
        throw new Error('The managed onion service is not active');
      const offer = await request('createOnionOffer', {
        onionAddress: onion.onionAddress,
        virtualPort: Number(onion.virtualPort || onionVirtualPort),
        localPort: Number(onion.localPort || onionLocalPort),
      });
      setOnionInviteCode(offer.inviteCode || '');
      const targetFingerprint = targetContact?.mutualConsent
        ? targetContact.fingerprint || ''
        : '';
      const published = await window.gpq.publishNostrRendezvous({
        relays,
        inviteCode: offer.inviteCode,
        expiresSeconds: 900,
        authorFingerprint: identity?.fingerprint || '',
        targetFingerprint,
      });
      setRole('host');
      setNostrRendezvous({
        state: 'ok',
        detail: `Encrypted onion invitation published to ${published.accepted.length} Nostr relay(s) until ${new Date(published.expiresAt).toLocaleTimeString()}.`,
      });
      toast(
        'Nostr rendezvous published. The relay received only signed ciphertext.',
        'success',
      );
    } catch (error) {
      setNostrRendezvous({
        state: 'failed',
        detail: error.message || String(error),
      });
    }
  };

  const recordRouteHealth = async (contact, route, succeeded, detail = '') => {
    if (!contact?.id || !['onion', 'nostr', 'dht', 'stun'].includes(route))
      return contact;
    const previous = contact.routeHealth?.[route] || {};
    const now = new Date().toISOString();
    const routeHealth = {
      ...(contact.routeHealth || {}),
      [route]: {
        successes: Number(previous.successes || 0) + (succeeded ? 1 : 0),
        failures: Number(previous.failures || 0) + (succeeded ? 0 : 1),
        lastSuccessAt: succeeded ? now : previous.lastSuccessAt || '',
        lastFailureAt: succeeded ? previous.lastFailureAt || '' : now,
        lastError: succeeded ? '' : String(detail || '').slice(0, 240),
      },
    };
    const saved = await window.gpq.saveContact({
      ...contact,
      lastSeen: succeeded ? now : contact.lastSeen || '',
      routeHealth,
    });
    setContacts((previousContacts) => [
      ...previousContacts.filter((item) => item.id !== saved.id),
      saved,
    ]);
    setProfileContact((previousProfile) =>
      previousProfile?.id === saved.id ? saved : previousProfile,
    );
    return saved;
  };

  const lookupAndJoinNostr = async (contact) => {
    const endpoints = contact?.endpoints || {};
    if (networkModeOf(prefs) === 'paused')
      throw new Error(
        'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
      );
    if (
      !endpoints.nostrRelays?.length ||
      !endpoints.nostrPubkey ||
      !endpoints.rendezvousSecret
    )
      throw new Error(
        'This saved connection has no complete Nostr rendezvous capability',
      );
    const found = await window.gpq.lookupNostrRendezvous({
      relays: endpoints.nostrRelays,
      nostrPubkey: endpoints.nostrPubkey,
      rendezvousSecret: endpoints.rendezvousSecret,
      expectedFingerprint: contact.fingerprint || '',
      localFingerprint: identity?.fingerprint || '',
    });
    setOnionJoinInput(found.inviteCode);
    await request('joinOnion', {
      inviteCode: found.inviteCode,
      securityContext: {
        contactId: contact?.id || '',
        action: 'connect',
        transport: 'nostr',
        identityVerified: Boolean(contact?.fingerprint),
        protocolVersion: Number(contact?.peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION),
      },
    });
    setRole('join');
    return found;
  };

  const connectContactViaNostr = async (contact) => {
    try {
      await authorizeConversation({
        contact,
        action: 'connect',
        transport: 'nostr',
        identityVerified: Boolean(contact?.fingerprint),
      });
    } catch (error) {
      toast(error.message, 'danger');
      return false;
    }
    expectedPeerFingerprintRef.current = contact?.fingerprint || '';
    setNostrRendezvous({
      state: 'testing',
      detail: `Looking for @${contact?.username || 'saved contact'} on the configured Nostr relays…`,
    });
    try {
      const found = await lookupAndJoinNostr(contact);
      await recordRouteHealth(contact, 'nostr', true);
      setNostrRendezvous({
        state: 'ok',
        detail: `Authenticated rendezvous found through ${found.relay}. Connecting through Tor now.`,
      });
      toast(
        'The Nostr record was signed, decrypted, validated, and handed to the Tor onion transport.',
        'success',
      );
      return true;
    } catch (error) {
      await recordRouteHealth(contact, 'nostr', false, error.message).catch(
        () => {},
      );
      setNostrRendezvous({
        state: 'failed',
        detail: error.message || String(error),
      });
      return false;
    }
  };

  const hostDhtRendezvous = async (targetContact) => {
    if (networkModeOf(prefs) !== 'direct')
      return toast(
        networkModeOf(prefs) === 'tor'
          ? 'Magnet DHT uses UDP, which Tor cannot carry. Enable the direct or own-VPN option to use it.'
          : 'Networking is paused. Enable direct or own-VPN networking to use Magnet DHT.',
        'danger',
      );
    setRendezvousTest({
      state: 'testing',
      detail:
        'Preparing the managed onion service and publishing signed encrypted BEP44 records…',
    });
    try {
      let onion = managedOnion.active ? managedOnion : null;
      if (!onion && (prefs.torRuntimeManaged || !prefs.torControlCookiePath)) {
        const runtime = await startTorRuntime();
        if (!runtime?.preferences) throw new Error('Could not start Tor for this invite. Check Tor settings for details.');
        onion = await createOrRestoreManagedOnion(false, runtime.preferences);
      } else if (!onion) {
        onion = await createOrRestoreManagedOnion(false);
      }
      if (!onion?.onionAddress)
        throw new Error('The managed onion service is not active');
      const offer = await request('createOnionOffer', {
        onionAddress: onion.onionAddress,
        virtualPort: Number(onion.virtualPort || onionVirtualPort),
        localPort: Number(onion.localPort || onionLocalPort),
      });
      setOnionInviteCode(offer.inviteCode || '');
      const targetFingerprint = targetContact?.mutualConsent
        ? targetContact.fingerprint || ''
        : '';
      const published = await window.gpq.publishDhtRendezvous({
        inviteCode: offer.inviteCode,
        expiresSeconds: 900,
        authorFingerprint: identity?.fingerprint || '',
        targetFingerprint,
      });
      setRole('host');
      setRendezvousTest({
        state: 'ok',
        detail: `Published ${published.chunks} signed encrypted BEP44 record(s) with at least ${published.minimumReplicas} replica(s) until ${new Date(published.expiresAt).toLocaleTimeString()}.`,
      });
      toast(
        'DHT rendezvous published. DHT nodes received signed ciphertext only.',
        'success',
      );
      return published;
    } catch (error) {
      setRendezvousTest({
        state: 'failed',
        detail: error.message || String(error),
      });
    }
  };

  const hostPermanentRoutes = async (contact) => {
    if (!contact?.mutualConsent || !contact.fingerprint)
      return toast(
        'Mutual permanent consent and a verified fingerprint are required',
        'danger',
      );
    try {
      const onion =
        managedOnion.active && managedOnion.onionAddress
          ? managedOnion
          : await createOrRestoreManagedOnion(false);
      if (!onion?.onionAddress)
        throw new Error('The managed onion service is not active');
      const offer = await request('createOnionOffer', {
        onionAddress: onion.onionAddress,
        virtualPort: Number(onion.virtualPort || onionVirtualPort),
        localPort: Number(onion.localPort || onionLocalPort),
      });
      setOnionInviteCode(offer.inviteCode || '');
      setRole('host');
      if (networkModeOf(prefs) === 'paused')
        throw new Error(
          'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
        );
      const results = [];
      const relays = Array.isArray(prefs.nostrRelays) ? prefs.nostrRelays : [];
      if (relays.length) {
        try {
          const nostr = await window.gpq.publishNostrRendezvous({
            relays,
            inviteCode: offer.inviteCode,
            expiresSeconds: 900,
            authorFingerprint: identity?.fingerprint || '',
            targetFingerprint: contact.fingerprint,
          });
          results.push(`Nostr ${nostr.accepted.length} relay(s)`);
        } catch (error) {
          results.push(`Nostr failed: ${error.message}`);
        }
      }
      if (networkModeOf(prefs) === 'direct') {
        try {
          const dht = await window.gpq.publishDhtRendezvous({
            inviteCode: offer.inviteCode,
            expiresSeconds: 900,
            authorFingerprint: identity?.fingerprint || '',
            targetFingerprint: contact.fingerprint,
          });
          results.push(`DHT ${dht.chunks} record(s)`);
        } catch (error) {
          results.push(`DHT failed: ${error.message}`);
        }
      }
      if (!results.length) {
        await window.gpq.copyText(offer.inviteCode);
        results.push('fresh GPQO2 invitation copied');
      }
      const succeeded = results.some((item) => !item.includes('failed'));
      const detail = results.join(' · ');
      setRendezvousTest({ state: succeeded ? 'ok' : 'failed', detail });
      toast(
        succeeded
          ? `Permanent onion rendezvous hosted with backups: ${detail}`
          : `The onion listener started, but backup publication failed: ${detail}`,
        succeeded ? 'success' : 'danger',
      );
      return succeeded;
    } catch (error) {
      setRendezvousTest({
        state: 'failed',
        detail: error.message || String(error),
      });
      toast(error.message || String(error), 'danger');
      return false;
    }
  };

  const lookupAndJoinDht = async (contact) => {
    if (networkModeOf(prefs) !== 'direct')
      throw new Error(
        networkModeOf(prefs) === 'tor'
          ? 'Magnet DHT uses UDP, which Tor cannot carry'
          : 'Networking is paused',
      );
    const magnet = contact?.endpoints?.magnetDht || contactLinkInput.trim();
    if (!magnet)
      throw new Error('Paste a DHT capability or choose a saved connection');
    const found = await window.gpq.lookupDhtRendezvous({
      magnet,
      expectedFingerprint: contact?.fingerprint || '',
      localFingerprint: identity?.fingerprint || '',
    });
    setOnionJoinInput(found.inviteCode);
    await request('joinOnion', {
      inviteCode: found.inviteCode,
      securityContext: {
        contactId: contact?.id || '',
        action: 'connect',
        transport: 'dht',
        identityVerified: Boolean(contact?.fingerprint),
        protocolVersion: Number(contact?.peerProtocolVersion || CURRENT_SECURITY_PROTOCOL_VERSION),
      },
    });
    setRole('join');
    return found;
  };

  const connectViaDht = async (contact) => {
    try {
      await authorizeConversation({
        contact,
        action: 'connect',
        transport: 'dht',
        identityVerified: Boolean(contact?.fingerprint),
      });
    } catch (error) {
      toast(error.message, 'danger');
      return false;
    }
    expectedPeerFingerprintRef.current = contact?.fingerprint || '';
    setRendezvousTest({
      state: 'testing',
      detail: contact
        ? `Looking for @${contact.username || 'saved contact'} through signed BEP44 records…`
        : 'Looking up the signed encrypted BEP44 rendezvous records…',
    });
    try {
      const found = await lookupAndJoinDht(contact);
      if (contact) await recordRouteHealth(contact, 'dht', true);
      setRendezvousTest({
        state: 'ok',
        detail: `Verified and reconstructed ${found.chunks} DHT record(s). Connecting through Tor now.`,
      });
      toast(
        'The DHT records were signature-checked, decrypted, validated, and handed to the Tor onion transport.',
        'success',
      );
      return true;
    } catch (error) {
      if (contact)
        await recordRouteHealth(contact, 'dht', false, error.message).catch(
          () => {},
        );
      setRendezvousTest({
        state: 'failed',
        detail: error.message || String(error),
      });
      return false;
    }
  };

  const connectContactAutomatically = async (contact) => {
    if (!contact) return false;
    expectedPeerFingerprintRef.current = contact.fingerprint || '';
    if (networkModeOf(prefs) === 'paused') {
      toast(
        'Networking is paused. Enable Tor or explicitly enable direct or own-VPN networking first.',
        'danger',
      );
      return false;
    }
    const sessions = await window.gpq.listNativeSessions();
    for (const session of sessions) {
      if (session.label === 'Saved connection listener' && sameDeviceFingerprint(session.expectedFingerprint, contact.fingerprint) && session.ready && !session.closed) {
        if (await activateNativeSessionRef.current?.(session.nativeSessionId, contact.fingerprint, true)) return true;
      }
    }
    const candidates = [];
    if (
      contact.endpoints?.nostrRelays?.length &&
      contact.endpoints?.nostrPubkey &&
      contact.endpoints?.rendezvousSecret
    )
      candidates.push({
        route: 'nostr',
        run: () => lookupAndJoinNostr(contact),
      });
    if (networkModeOf(prefs) === 'direct' && contact.endpoints?.magnetDht)
      candidates.push({ route: 'dht', run: () => lookupAndJoinDht(contact) });
    if (!candidates.length) {
      toast(
        'This connection has no automatic onion rendezvous capability. Exchange updated DHT or Nostr routes while connected.',
        'danger',
      );
      return false;
    }
    candidates.sort((left, right) => {
      const score = (route) => {
        const health = contact.routeHealth?.[route] || {};
        const recent = Date.parse(health.lastSuccessAt || 0) || 0;
        return (
          Number(health.successes || 0) * 5 -
          Number(health.failures || 0) * 2 +
          recent / 1e13 +
          (route === 'dht' ? 0.1 : 0)
        );
      };
      return score(right.route) - score(left.route);
    });
    const failures = [];
    let healthContact = contact;
    for (const candidate of candidates) {
      try {
        await authorizeConversation({
          contact,
          action: 'connect',
          transport: candidate.route,
          identityVerified: Boolean(contact?.fingerprint),
        });
        const found = await candidate.run();
        healthContact = await recordRouteHealth(
          healthContact,
          candidate.route,
          true,
        );
        setRendezvousTest({
          state: 'ok',
          detail: `Automatic ${candidate.route.toUpperCase()} rendezvous succeeded; the authenticated session is connecting through Tor onion transport.`,
        });
        toast(
          `Automatic failover selected ${candidate.route.toUpperCase()} and connected through onion transport.`,
          'success',
        );
        return Boolean(found);
      } catch (error) {
        failures.push(`${candidate.route.toUpperCase()}: ${error.message}`);
        healthContact = await recordRouteHealth(
          healthContact,
          candidate.route,
          false,
          error.message,
        ).catch(() => healthContact);
      }
    }
    const detail = failures.join(' · ').slice(0, 500);
    setRendezvousTest({ state: 'failed', detail });
    toast(`All saved rendezvous routes failed. ${detail}`, 'danger');
    return false;
  };

  const verify = async (value) => {
    try {
      const state = await request('getState');
      if (!state?.secure || !state?.safetyCode || !state?.sessionBinding) {
        setStatus(state?.status || 'Finishing the encrypted ML-KEM-768 + X25519 handshake');
        toast('The encrypted session is still negotiating. Wait for the safety code before confirming.', 'info');
        return false;
      }
      const result = await request('verifySafety', { verified: value });
      setLocalVerified(Boolean(result.localVerified));
      setPeerVerified(Boolean(result.peerVerified));
      if (result.readyToContinue) {
        setTab('chat');
        setView('workspace');
      }
      return true;
    } catch (error) {
      const message = String(error?.message || error || 'Safety verification failed');
      if (/encrypted session is not established|secure session is not established/i.test(message)) {
        setStatus('Finishing the encrypted ML-KEM-768 + X25519 handshake');
        toast('The encrypted session is still negotiating. Wait for the safety code before confirming.', 'info');
        return false;
      }
      toast(message, 'danger');
      return false;
    }
  };

  const testConnection = async () => {
    try {
      const result = await request('connectionTest');
      setDiagnostics(result.diagnostics || {});
      setShellDiagnostics(await window.gpq.diagnosticsSummary());
      toast('Connection test started', 'success');
    } catch {}
  };

  const exportDiagnostics = async () => {
    const path = await window.gpq.exportDiagnostics();
    if (path)
      toast(
        'Diagnostics exported without message contents or secrets',
        'success',
      );
  };

  const restartBackend = async () => {
    await endCall(false);
    await window.gpq.restartBackend();
    setBackendOnline(false);
    setStatus('Restarting native backend');
    resetSession();
  };

  const shareProfile = async (profile) => {
    if (!currentContact?.id || !currentContact?.fingerprint)
      throw new Error('Save and verify the connected peer before granting a Local Link capability');
    const allowedAddresses = String(
      profile.allowedAddresses || '127.0.0.1, 127.1.0.1, ::1',
    )
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
      .slice(0, 16);
    const sourceKind = profile.sourceKind === 'group' ? 'group' : 'contact';
    const sourceGroup = sourceKind === 'group'
      ? groups.find((group) => group.id === profile.sourceGroupId)
      : null;
    if (sourceKind === 'group') {
      if (!sourceGroup) throw new Error('Choose a permanent group for this capability');
      const approved = new Set(
        (sourceGroup.members || [])
          .filter((member) => member.approved)
          .map((member) => member.fingerprint),
      );
      if (!approved.has(currentContact.fingerprint))
        throw new Error('The connected contact is not an approved member of the selected group');
    }
    const transport = secureSessionTransport(diagnostics, prefs);
    await request('shareLocalPort', {
      securityContext: {
        contactId: sourceKind === 'contact' ? currentContact.id : '',
        groupId: sourceGroup?.id || '',
        action: 'local-link',
        transport,
        identityVerified: ready,
        protocolVersion: CURRENT_SECURITY_PROTOCOL_VERSION,
      },
      profile: {
        label: profile.name,
        protocol: profile.protocol,
        targetAddress: profile.targetAddress,
        targetPort: Number(profile.targetPort),
        allowedAddresses,
        maxConnections: profile.oneUse ? 1 : Number(profile.maxConnections),
        bandwidthKbps: Number(profile.bandwidthKbps),
        idleTimeoutSeconds: Number(profile.idleTimeoutSeconds),
        minutes: Number(profile.expiresMinutes),
        oneUse: Boolean(profile.oneUse),
        requireUserPresence: profile.requireUserPresence !== false,
        sourceKind,
        sourceFingerprint: currentContact.fingerprint,
        sourceGroupId: sourceGroup?.id || '',
      },
    });
  };

  const saveProfile = () => {
    const id = profileDraft.id || uuid();
    const normalized = { ...profileDraft, id };
    const serviceProfiles = [
      ...prefsDraft.serviceProfiles.filter((item) => item.id !== id),
      normalized,
    ];
    setPrefsDraft({ ...prefsDraft, serviceProfiles });
    setProfileDraft({ ...profileDraft, id });
  };

  const trustPeer = async () => {
    const label = trustLabel.trim().slice(0, 64);
    if (!label) return;
    const result = await request('trustCurrentPeer', { label });
    setTrustedPeers(result.trustedPeers || []);
    setTrustDialog(false);
  };

  const removeTrusted = async (fingerprint) => {
    const result = await request('removeTrustedPeer', { fingerprint });
    setTrustedPeers(result.trustedPeers || []);
  };

  const proposeRotation = async () => {
    await request('proposeKeyRotation', { hours: Number(rotationChoice) });
    toast(`Proposed ${rotationChoice}-hour session-key rotation`, 'success');
  };

  const voteRotation = async (accept) => {
    if (!rotationProposal) return;
    await request('voteKeyRotation', {
      proposalId: rotationProposal.proposalId,
      accept,
    });
    setRotationProposal(null);
  };

  const panic = async () => {
    await request('panicWipe').catch(() => {});
    await window.gpq.clearPrivateData().catch(() => {});
    setPanicConfirm(false);
    resetSession();
  };


  const configureCompromiseAuthentication = async () => {
    if (compromiseAuth.password !== compromiseAuth.confirm)
      return toast('The local authentication passwords do not match', 'danger');
    setCompromiseAuth((previous) => ({ ...previous, busy: true }));
    try {
      const result = await window.gpq.configureCompromiseMode({
        password: compromiseAuth.password,
        currentPassword: compromiseAuth.currentPassword,
      });
      setCompromiseStatus(result);
      setCompromiseAuth((previous) => ({
        ...previous,
        password: '',
        confirm: '',
        currentPassword: '',
        busy: false,
      }));
      toast('Local compromise-mode authentication is configured', 'success');
    } catch (error) {
      setCompromiseAuth((previous) => ({ ...previous, busy: false }));
      toast(error.message || String(error), 'danger');
    }
  };

  const activateCompromise = async () => {
    if (!compromiseStatus.configured)
      return toast(
        'Configure a local unlock password before activating compromise mode',
        'danger',
      );
    if (
      !window.confirm(
        'Activate compromise mode now? Networking, calls, transfers, volatile history, session keys, managed Tor, temporary media, and the open encrypted vault will be closed immediately.',
      )
    )
      return;
    setCompromiseAuth((previous) => ({ ...previous, busy: true }));
    try {
      await endCall(false).catch(() => {});
      await groupMediaControllerRef.current?.stop(false).catch(() => {});
      const result = await window.gpq.activateCompromiseMode();
      setCompromiseStatus(result);
      setMessages([]);
      setTransfers([]);
      setTransferQueue([]);
      resetSession();
      setView('compromise');
    } catch (error) {
      setCompromiseAuth((previous) => ({ ...previous, busy: false }));
      toast(error.message || String(error), 'danger');
    }
  };

  const unlockCompromise = async () => {
    setCompromiseAuth((previous) => ({ ...previous, busy: true }));
    try {
      const result = await window.gpq.unlockCompromiseMode({
        password: compromiseAuth.unlockPassword,
      });
      setCompromiseStatus(result);
      setCompromiseAuth((previous) => ({
        ...previous,
        unlockPassword: '',
        busy: false,
      }));
    } catch (error) {
      const statusValue = await window.gpq
        .getCompromiseModeStatus()
        .catch(() => compromiseStatus);
      setCompromiseStatus(statusValue);
      setCompromiseAuth((previous) => ({ ...previous, busy: false }));
      toast(error.message || String(error), 'danger');
    }
  };

  const completeOnboarding = async () => {
    const username = normalizeUsername(onboardingDraft.username);
    if (!username)
      return toast(
        'Choose a username using letters, numbers, periods, or underscores',
        'danger',
      );
    const selectedMode =
      ['direct', 'paused'].includes(onboardingDraft.networkMode) ? onboardingDraft.networkMode : 'tor';
    const currentMode = networkModeOf(prefs);
    try {
      const configured = await window.gpq.saveUiPreferences({
        ...prefs,
        username,
        onboardingComplete: false,
        screenCaptureProtection: true,
        networkMode: currentMode,
        torOnly: currentMode === 'tor',
        directNetworkConsent: currentMode === 'direct',
      });
      setPrefs(configured);
      setPrefsDraft(configured);
      const routed =
        currentMode === selectedMode
          ? configured
          : await window.gpq.setNetworkMode(selectedMode);
      const saved = await window.gpq.saveUiPreferences({
        ...routed,
        username,
        onboardingComplete: false,
        screenCaptureProtection: true,
      });
      const backend = await request('saveSettings', {
        ...settingsDraft,
        torOnly: selectedMode === 'tor',
        torSocksHost: saved.torSocksHost,
        torSocksPort: saved.torSocksPort,
        uploadLimitKbps: saved.uploadLimitKbps,
        downloadLimitKbps: saved.downloadLimitKbps,
        concurrentTransfers: saved.concurrentTransfers,
        keyRotationHours: Number(settingsDraft.keyRotationHours || 1),
        trafficCamouflage: saved.trafficCamouflage,
        highPrivacyRecordBytes: saved.highPrivacyRecordBytes,
        highPrivacyIntervalMs: saved.highPrivacyIntervalMs,
        highPrivacyMaxDeliveryDelayMs: saved.highPrivacyMaxDeliveryDelayMs,
        highPrivacyFilePaddingRecords: saved.highPrivacyFilePaddingRecords,
        highPrivacyStartPaddingRecords: saved.highPrivacyStartPaddingRecords,
        highPrivacyStopPaddingRecords: saved.highPrivacyStopPaddingRecords,
        highPrivacyGroupCalls: saved.highPrivacyGroupCalls === true,
        highPrivacyGroupEpochMs: saved.highPrivacyGroupEpochMs,
        highPrivacyGroupStopPaddingEpochs: saved.highPrivacyGroupStopPaddingEpochs,
        serviceProfiles: saved.serviceProfiles,
      });
      await window.gpq.setContentProtection(true);
      const completed = await window.gpq.saveUiPreferences({ ...saved, onboardingComplete: true });
      setPrefs(completed);
      setPrefsDraft(completed);
      setSettings(backend.settings || settingsDraft);
      setSettingsDraft(backend.settings || settingsDraft);
      setView('home');
      toast(
        selectedMode === 'tor'
          ? 'Tor mode enabled for every supported client connection.'
          : selectedMode === 'paused' ? 'Your workspace is ready. Networking is paused.' : 'Direct or own-VPN networking enabled.',
        'success',
      );
    } catch (error) {
      toast(error.message, 'danger');
    }
  };
  return {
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
  }
}
