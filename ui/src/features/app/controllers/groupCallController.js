import { enforceControllerScope } from './generated/controllerScopes.js';

export function createGroupCallActions(scope) {
  scope = enforceControllerScope('createGroupCallActions', scope);
  const {
    authorizeConversation,
    callRef,
    groupMediaControllerRef,
    groupsRef,
    identity,
    incomingGroupCall,
    networkModeOf,
    prefs,
    setIncomingGroupCall,
    toast,
  } = scope
const startGroupCall = async (group, mode) => {
    try {
      if (prefs.trafficCamouflage === 'high-privacy' && prefs.highPrivacyGroupCalls !== true)
        throw new Error(
          'Enable explicit high-privacy group calls before starting a group call in this traffic profile',
        );
      if (callRef.current.state !== 'idle')
        throw new Error('End the direct call before starting a group call');
      const highPrivacyGroupCall =
        prefs.trafficCamouflage === 'high-privacy' && prefs.highPrivacyGroupCalls === true;
      const highPrivacyRelaySelected = highPrivacyGroupCall && prefs.highPrivacyGroupRelayMode !== 'onion-mesh';
      const scalableRelaySelected =
        highPrivacyRelaySelected ||
        (!highPrivacyGroupCall &&
          (prefs.groupMediaTransport === 'scalable-relay' ||
            (prefs.groupMediaTransport === 'auto' && (group.mediaRelays || []).length > 0)));
      if (scalableRelaySelected && !(group.mediaRelays || []).length)
        throw new Error('This group has no quorum-approved scalable media relays');
      if (highPrivacyRelaySelected && (group.members || []).filter((member) => member.approved).length > 16)
        throw new Error('Scalable high-privacy relay calls support at most 16 approved participants');
      if (highPrivacyRelaySelected && prefs.highPrivacyGroupRelayMode === 'split-trust' && (group.mediaRelays || []).length < 2)
        throw new Error('Split-trust high-privacy calls require at least two quorum-approved relays');
      const relaySelected = !highPrivacyGroupCall && prefs.groupMediaTransport === 'relay';
      const relayUsesNostr = relaySelected && (prefs.nostrRelays || []).length > 0;
      const relayUsesDht =
        relaySelected && !relayUsesNostr && networkModeOf(prefs) === 'direct';
      const groupTransport = highPrivacyGroupCall && !highPrivacyRelaySelected
        ? 'tor-onion-mesh-v1'
        : scalableRelaySelected
        ? 'media-relay'
        : relayUsesNostr
          ? 'nostr'
          : relayUsesDht
            ? 'dht'
            : networkModeOf(prefs) === 'tor'
              ? 'tor-onion-mesh-v1'
              : 'direct-webrtc';
      await authorizeConversation({
        group,
        action: 'call',
        transport: groupTransport,
        identityVerified: (group.members || [])
          .filter((member) => member.approved)
          .every((member) => Boolean(member.fingerprint)),
        warnCapture: true,
      });
      const missingRoutes = (group.members || []).filter((member) => {
        if (!member.approved || member.fingerprint === identity?.fingerprint)
          return false;
        if (scalableRelaySelected) return false;
        if (relayUsesNostr) return !member.mailboxNostrPubkey;
        if (relayUsesDht) return !member.mailboxMagnetDht;
        return (
          !member.mailboxNostrPubkey ||
          (networkModeOf(prefs) === 'direct' && !member.mailboxMagnetDht)
        );
      });
      if (missingRoutes.length)
        throw new Error(
          `Wait for ${missingRoutes.length} approved member route(s) before starting the group mesh`,
        );
      if ((group.routePendingFingerprints || []).length)
        throw new Error(
          `Wait for ${(group.routePendingFingerprints || []).length} member(s) to acknowledge route bundle v${group.mailboxRouteVersion || 1}`,
        );
      await groupMediaControllerRef.current?.start(group, mode);
      toast(`Encrypted ${mode} group media session started`, 'success');
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const acceptGroupCall = async () => {
    if (!incomingGroupCall) return;
    const group = groupsRef.current.find(
      (item) => item.id === incomingGroupCall.groupId,
    );
    if (!group) return setIncomingGroupCall(null);
    try {
      if (prefs.trafficCamouflage === 'high-privacy' && prefs.highPrivacyGroupCalls !== true)
        throw new Error(
          'Enable explicit high-privacy group calls before joining a group call in this traffic profile',
        );
      if (callRef.current.state !== 'idle')
        throw new Error('End the direct call before joining a group call');
      await authorizeConversation({
        group,
        action: 'call',
        transport:
          incomingGroupCall.transport ||
          (networkModeOf(prefs) === 'tor'
            ? 'tor-onion-mesh-v1'
            : 'direct-webrtc'),
        identityVerified: (group.members || [])
          .filter((member) => member.approved)
          .every((member) => Boolean(member.fingerprint)),
        warnCapture: true,
      });
      await groupMediaControllerRef.current?.accept(group, incomingGroupCall);
      toast(`Joined ${group.name} with encrypted group media`, 'success');
    } catch (error) {
      toast(error.message, 'danger');
    }
  };

  const declineGroupCall = async () => {
    if (!incomingGroupCall) return;
    const group = groupsRef.current.find(
      (item) => item.id === incomingGroupCall.groupId,
    );
    try {
      if (group)
        await groupMediaControllerRef.current?.decline(
          group,
          incomingGroupCall,
        );
    } catch {}
    setIncomingGroupCall(null);
  };
  return {
    startGroupCall,
    acceptGroupCall,
    declineGroupCall,
  }
}
