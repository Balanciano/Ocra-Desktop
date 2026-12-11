import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';
import { useEffect, useRef } from 'react';
import { createGpqEventSwitchAdapter } from '../../../ipc/eventAdapters.js';
import { boundVisibleMessages } from '../../../messageSafety.js';
import { networkModeOf } from '../appSupport.jsx';
import { reconcileSettingsDraft } from '../../../settingsValues.js';

export function useNativeEventBridge(scope) {
  const rendererReadySignaled = useRef(false);
  const {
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
  } = scope;
  useEffect(() => {
    const scopedEvents = new Set(['ready','status','connectionCode','secureEstablished','safetyVerification','peerSafetyVerification','peerIdentity','peerDeviceIdentity','chatEvent','mediaSignal','onionMediaChunk','mediaKeyEpoch','incomingFile','transferProgress','transferState','transferFinished','localLinkOffered','localLinkState','localLinkRemoved','localLinkAudit','localLinkPresenceRequired','keyRotationProposal','keyRotationState','diagnostics','settingsChanged','disconnected','panicWiped','protocolError']);
    const activate = async (id, fingerprint, explicit = false) => {
      if (!explicit && runtimeRefs.foregroundConnectionRef.current) return false;
      const sessions = await window.gpq.listNativeSessions();
      if (!sessions.some(session => session.nativeSessionId === id && session.label === 'Saved connection listener' && sameDeviceFingerprint(session.expectedFingerprint, fingerprint))) return false;
      const contacts = await window.gpq.loadContacts();
      if (!contacts.some(contact => sameDeviceFingerprint(contact.fingerprint, fingerprint) && contact.permanent && contact.mutualConsent)) return false;
      const state = await window.gpq.nativeGetState({ nativeSessionId: id });
      if (!state.secure || !state.identity?.peerSignatureValid || !sameDeviceFingerprint(state.identity.peerFingerprint, fingerprint)) return false;
      if (!explicit && runtimeRefs.foregroundConnectionRef.current) return false;
      if (explicit && runtimeRefs.foregroundConnectionRef.current && runtimeRefs.activeNativeSessionIdRef.current !== id) {
        await endCall(true);
        await request('disconnect');
      }
      if (runtimeRefs.activeNativeSessionIdRef.current !== id) runtimeRefs.collaborationGenerationRef.current += 1;
      runtimeRefs.activeNativeSessionIdRef.current = id;
      runtimeRefs.foregroundConnectionRef.current = true;
      eventAdapter({ event: 'ready', payload: { ...state, nativeSessionId: id } });
      eventAdapter({ event: 'peerDeviceIdentity', payload: { nativeSessionId: id, fingerprint, signatureValid: true, trusted: Boolean(state.identity.peerTrusted), changed: false, algorithm: state.identity.algorithm || 'ML-DSA-65' } });
      return true;
    };
    runtimeRefs.activateNativeSessionRef.current = activate;
    const eventAdapter = createGpqEventSwitchAdapter(({ event, payload = {} }) => {
        const activeId = runtimeRefs.activeNativeSessionIdRef.current;
        if (payload.nativeSessionId && payload.nativeSessionId !== activeId) {
          if (event === 'peerDeviceIdentity' && payload.signatureValid && !payload.changed && !runtimeRefs.foregroundConnectionRef.current)
            void activate(payload.nativeSessionId, payload.fingerprint).catch(error => toast(`Reconnect could not open: ${error.message}`, 'danger'));
          return;
        }
        if (!payload.nativeSessionId && activeId && scopedEvents.has(event)) return;
        if (event === 'nativeSessionClosed') {
          if (payload.nativeSessionId === activeId) { void endCall(false); resetSession(); }
          return;
        }
        if (event === 'networkModeChanging') {
          const closing = [runtimeRefs.groupMediaControllerRef.current?.stop(false)];
          if (runtimeRefs.callRef.current.state !== 'idle') closing.push(endCall(false));
          void Promise.allSettled(closing).finally(() =>
            window.gpq
              .acknowledgeNetworkQuiescence(payload.token)
              .catch(() => {}),
          );
          return;
        }
        if (event === 'ready') {
          runtimeRefs.collaborationPeerFingerprintRef.current = payload.secure && payload.identity?.peerSignatureValid ? payload.identity.peerFingerprint || '' : '';
          runtimeRefs.foregroundConnectionRef.current = Boolean(payload.secure || payload.diagnostics?.role && payload.diagnostics.role !== 'none');
          setBackendOnline(true);
          setStatus(payload.status || 'Ready');
          if (payload.settings) {
            latestSettingsRef.current = payload.settings;
            setSettings(payload.settings);
            setSettingsDraft(payload.settings);
          }
          setIdentity(payload.identity || null);
          setTrustedPeers(payload.trustedPeers || []);
          setRotation(payload.keyRotation || { hours: 1 });
          setDiagnostics(payload.diagnostics || {});
          setSecure(Boolean(payload.secure));
          setSafetyCode(payload.safetyCode || '');
          setPeerName(payload.peerName || '');
          setLocalVerified(Boolean(payload.localVerified));
          setPeerVerified(Boolean(payload.peerVerified));
          if (payload.secure) {
            if (payload.readyToContinue) {
              runtimeRefs.verifiedSessionRef.current = true;
              setTab('chat');
              setView('workspace');
              void request('trustCurrentPeer', { label: payload.peerName || 'Safety-verified peer' })
                .then((result) => setTrustedPeers(result.trustedPeers || []))
                .catch(() => {});
            } else setView('verify');
          }
        } else if (event === 'status') setStatus(payload.status || '');
        else if (event === 'connectionCode') {
          runtimeRefs.foregroundConnectionRef.current = true;
          if (payload.kind === 'offer') {
            setOfferCode(payload.code);
            setHostStage('answer');
          } else {
            setAnswerCode(payload.code);
            setJoinStage('answer');
          }
        } else if (event === 'secureEstablished') {
          runtimeRefs.collaborationGenerationRef.current += 1;
          runtimeRefs.foregroundConnectionRef.current = true;
          runtimeRefs.verifiedSessionRef.current = false;
          setSecure(true);
          setSafetyCode(payload.safetyCode || '');
          setLocalVerified(false);
          setPeerVerified(false);
          setView('verify');
        } else if (
          event === 'safetyVerification' ||
          event === 'peerSafetyVerification'
        ) {
          setLocalVerified(Boolean(payload.localVerified));
          setPeerVerified(Boolean(payload.peerVerified));
          if (payload.readyToContinue) {
            runtimeRefs.verifiedSessionRef.current = true;
            setTab('chat');
            setView('workspace');
            void request('trustCurrentPeer', { label: 'Safety-verified peer' })
              .then((result) => setTrustedPeers(result.trustedPeers || []))
              .catch(() => {});
            toast('Safety numbers verified. Opening Messages.', 'success');
          }
        } else if (event === 'peerIdentity')
          setPeerName(payload.displayName || '');
        else if (event === 'peerDeviceIdentity') {
          runtimeRefs.collaborationPeerFingerprintRef.current = payload.signatureValid ? payload.fingerprint : '';
          setPeerDevice(payload);
        }
        else if (event === 'chatEvent') applyChatEvent(payload);
        else if (event === 'incomingFile') {
          // A fresh authenticated offer starts another attempt even when this
          // transfer ID was previously declined or failed. Terminal states
          // otherwise deliberately reject delayed progress events.
          setTransfers(previous => previous.map(item => item.id === payload.transferId
            ? { ...item, status: 'queued' }
            : item));
          const message = {
            id: `file-${payload.transferId}`,
            transferId: payload.transferId,
            transferKind: payload.kind || 'file',
            direction: 'incoming',
            sentAt: new Date().toISOString(),
            name: payload.fileName,
            size: payload.size,
            status: 'offered',
            ...payload,
            kind: 'fileOffer',
            nativeSessionId: payload.nativeSessionId || '',
            peerFingerprint: peerDevice?.fingerprint || currentContact?.fingerprint || '',
          };
          setMessages((previous) =>
            boundVisibleMessages([
              ...previous.filter(
                (item) => item.transferId !== payload.transferId,
              ),
              message,
            ]),
          );
          updateTransfer(payload.transferId, {
            id: payload.transferId,
            fileName: payload.fileName,
            size: payload.size,
            total: payload.size,
            completed: payload.resumableBytes || '0',
            sending: false,
            kind: payload.kind || 'file',
            status: 'offered',
            ...payload,
            nativeSessionId: payload.nativeSessionId || '',
            peerFingerprint: peerDevice?.fingerprint || currentContact?.fingerprint || '',
            detail: 'Waiting for your approval',
            error: '',
            paused: false,
            verified: false,
            path: '',
          });
          if (tab !== 'files') setTab('chat');
        } else if (event === 'transferProgress') {
          updateTransfer(payload.transferId, {
            fileName: payload.fileName,
            completed: payload.completed,
            total: payload.total,
            sending: payload.sending,
            kind: payload.kind,
            wireBytes: payload.wireBytes,
            status: 'transferring',
            paused: false,
          });
        } else if (event === 'transferState')
          updateTransfer(payload.transferId, {
            fileName: payload.fileName,
            sending: payload.sending,
            paused: payload.paused,
            status: payload.paused ? 'paused' : 'waiting',
            detail: payload.detail,
          });
        else if (event === 'transferFinished') {
          updateTransfer(payload.transferId, {
            fileName: payload.fileName,
            path: payload.path,
            sending: payload.sending,
            verified: payload.verified,
            status: payload.verified ? 'complete' : 'failed',
            detail: payload.detail,
            kind: payload.kind,
            mime: payload.mime,
          });
          if (payload.sending)
            updateQueue((previous) =>
              previous.map((item) =>
                item.id === payload.transferId
                  ? {
                      ...item,
                      status: payload.verified ? 'complete' : 'failed',
                      error: payload.verified ? '' : payload.detail,
                    }
                  : item,
              ),
            );
          if (!payload.verified) {
            toast(`File transfer failed for ${payload.fileName || 'file'}: ${payload.detail || 'The encrypted transfer did not complete'}`, 'danger');
          }
          if (!payload.sending && payload.verified && payload.path) {
            void window.gpq
              .inspectFile(payload.path)
              .then((inspected) =>
                updateTransfer(payload.transferId, {
                  ...inspected,
                  path: payload.path,
                  status: 'complete',
                  verified: true,
                  detail:
                    'SHA-256 verified; file type independently checked on this device',
                }),
              )
              .catch((error) =>
                toast(
                  `Local file inspection failed: ${error.message}`,
                  'danger',
                ),
              );
            if (defender.available && prefs.defenderMode === 'auto')
              void window.gpq
                .defenderScan(payload.path)
                .then((result) =>
                  toast(
                    result.clean
                      ? 'Windows Defender found no threat'
                      : 'Windows Defender reported a threat',
                    result.clean ? 'success' : 'danger',
                  ),
                )
                .catch((error) => toast(error.message, 'danger'));
          }
        } else if (event === 'mediaSignal') {
          void handleMediaSignal(payload).catch(async (error) => {
            const current = runtimeRefs.callRef.current;
            if (current.callId !== payload.callId || current.state === 'ending') return;
            toast(`Call setup failed: ${error.message}`, 'danger');
            await endCall(true);
          });
        }
        else if (event === 'onionMediaChunk') handleOnionMediaChunk(payload);
        else if (event === 'mediaKeyEpoch') {
          const { callId } = runtimeRefs.callRef.current;
          if (callId && runtimeRefs.pcRef.current)
            void refreshMediaKeysForCall(callId).catch(async (error) => {
              if (runtimeRefs.callRef.current.callId !== callId) return;
              toast(
                `Media key rotation failed: ${error.message}. The call was closed to prevent unwrapped or stale-key media.`,
                'danger',
              );
              await endCall(true);
            });
        } else if (event === 'localLinkOffered') {
          setIncomingLink(payload);
          setMountPort(payload.targetPort || 3000);
        } else if (event === 'localLinkState')
          setLinks((previous) =>
            [
              { ...payload, id: payload.shareId || payload.id },
              ...previous.filter(
                (item) => item.id !== (payload.shareId || payload.id),
              ),
            ].slice(0, 100),
          );
        else if (event === 'localLinkRemoved')
          setLinks((previous) =>
            previous.filter((item) => item.id !== payload.shareId),
          );
        else if (event === 'localLinkAudit')
          setLinkAudit((previous) => [payload, ...previous].slice(0, 500));
        else if (event === 'localLinkPresenceRequired')
          setLocalLinkPresenceRequest(payload);
        else if (event === 'keyRotationProposal') setRotationProposal(payload);
        else if (event === 'keyRotationState') setRotation(payload);
        else if (event === 'diagnostics') setDiagnostics(payload);
        else if (event === 'settingsChanged') {
          const previous = latestSettingsRef.current;
          latestSettingsRef.current = payload;
          setSettings(payload);
          setSettingsDraft(current => reconcileSettingsDraft(current, previous, payload));
        } else if (event === 'disconnected' || event === 'panicWiped') {
          void endCall(false);
          runtimeRefs.collaborationGenerationRef.current += 1;
          runtimeRefs.collaborationPeerFingerprintRef.current = '';
          runtimeRefs.activeNativeSessionIdRef.current = '';
          runtimeRefs.foregroundConnectionRef.current = false;
          setLocalLinkPresenceRequest(null);
          if (currentContact)
            void clearConversationSessionData({ contact: currentContact });
          if (event === 'disconnected' && runtimeRefs.verifiedSessionRef.current) {
            runtimeRefs.verifiedSessionRef.current = false;
            setSecure(false);
            setLocalVerified(false);
            setPeerVerified(false);
            setStatus('Verified encrypted session disconnected. Reconnect to send new messages.');
            setTab('chat');
            setView('workspace');
            toast('The encrypted session disconnected. The conversation remains visible; reconnect to continue.', 'danger');
          } else {
            runtimeRefs.verifiedSessionRef.current = false;
            resetSession();
          }
        } else if (event === 'compromiseModeActivated') {
          setCompromiseStatus(payload);
          setCompromiseAuth((previous) => ({
            ...previous,
            password: '',
            confirm: '',
            currentPassword: '',
            unlockPassword: '',
            busy: false,
          }));
          void endCall(false);
          void runtimeRefs.groupMediaControllerRef.current?.stop(false);
          setMessages([]);
          setTransfers([]);
          setTransferQueue([]);
          setContacts([]);
          setGroups([]);
          setIdentity(null);
          setTrustedPeers([]);
          setIdentityTransparency({
            protocol: 'GPQ-IdentityLog/1',
            local: null,
            peers: {},
          });
          setRecoveryState({
            busy: false,
            exportPassword: '',
            exportConfirm: '',
            includeRecoveryCodes: true,
            selectedPath: '',
            selectedMetadata: null,
            unlockPassword: '',
            recoveryCodes: '',
            lastExport: null,
            verification: null,
          });
          resetSession();
          setView('compromise');
        } else if (event === 'compromiseModeUnlocked') {
          setCompromiseStatus(payload);
          setCompromiseAuth((previous) => ({
            ...previous,
            unlockPassword: '',
            busy: false,
          }));
        } else if (event === 'backendCrash') {
          setBackendOnline(false);
          setStatus('Native backend crashed and is recovering');
          toast(payload.message || 'Native backend stopped', 'danger');
        } else if (event === 'windowState')
          setMaximized(Boolean(payload.maximized));
        else if (event === 'networkModeChanged') {
          const mode = networkModeOf(payload);
          setPrefs((previous) => ({
            ...previous,
            networkMode: mode,
            torOnly: mode === 'tor',
            directNetworkConsent: mode === 'direct',
          }));
          setPrefsDraft((previous) => ({
            ...previous,
            networkMode: mode,
            torOnly: mode === 'tor',
            directNetworkConsent: mode === 'direct',
          }));
          if (mode === 'paused') {
            void endCall(false);
            void runtimeRefs.groupMediaControllerRef.current?.stop(false);
          }
        } else if (event === 'torRuntimeStatus') {
          setTorRuntime((previous) => ({ ...previous, ...payload }));
        } else if (event === 'managedOnionStatus') {
          setManagedOnion(payload);
          if (payload.onionAddress) {
            setPrefs((previous) => ({
              ...previous,
              onionAddress: payload.onionAddress,
            }));
            setPrefsDraft((previous) => ({
              ...previous,
              onionAddress: payload.onionAddress,
            }));
          }
        } else if (event === 'networkPrivacyUpdate') {
          setNetworkPrivacy((previous) => ({ ...previous, ...payload }));
        } else if (event === 'protocolError')
          toast(payload.message || 'Protocol error', 'danger');
    }, {
      onError: (error) => toast(`Event handled safely: ${error.message}`, 'danger'),
    });
    const unsubscribe = window.gpq.onEvent(eventAdapter);
    if (!rendererReadySignaled.current) {
      rendererReadySignaled.current = true;
      void window.gpq.ready().catch(() => { rendererReadySignaled.current = false; });
    }
    if (!runtimeRefs.nativeStateBootstrapRef.current) {
      runtimeRefs.nativeStateBootstrapRef.current = true;
      void request('getState')
        .then((payload) => {
          setBackendOnline(true);
          setStatus(payload.status || 'Ready');
          latestSettingsRef.current = payload.settings || settings;
          setSettings(payload.settings || settings);
          setSettingsDraft(payload.settings || settings);
          setIdentity(payload.identity || null);
          setTrustedPeers(payload.trustedPeers || []);
          setRotation(payload.keyRotation || { hours: 1 });
          setDiagnostics(payload.diagnostics || {});
          setSecure(Boolean(payload.secure));
          setSafetyCode(payload.safetyCode || '');
          setPeerName(payload.peerName || '');
          setLocalVerified(Boolean(payload.localVerified));
          setPeerVerified(Boolean(payload.peerVerified));
          if (payload.secure) {
            if (payload.readyToContinue) {
              runtimeRefs.verifiedSessionRef.current = true;
              setTab('chat');
              setView('workspace');
              void request('trustCurrentPeer', { label: payload.peerName || 'Safety-verified peer' })
                .then((result) => setTrustedPeers(result.trustedPeers || []))
                .catch(() => {});
            } else setView('verify');
          }
        })
        .catch(() => { runtimeRefs.nativeStateBootstrapRef.current = false; });
    }
    return unsubscribe;
  }, [
    applyChatEvent,
    clearConversationSessionData,
    currentContact,
    defender.available,
    peerDevice?.fingerprint,
    endCall,
    handleMediaSignal,
    handleOnionMediaChunk,
    prefs.defenderMode,
    refreshMediaKeysForCall,
    request,
    resetSession,
    settings,
    tab,
    toast,
    updateQueue,
    updateTransfer,
  ]);
}
