import { GroupMeshMediaController } from './groupMeshMedia.js';
import {
  TorGroupMediaController,
  TOR_GROUP_TRANSPORT,
} from './torGroupMedia.js';
import {
  RelayGroupMediaController,
  RELAY_GROUP_TRANSPORT,
} from './relayGroupMedia.js';
import {
  SecureRelayGroupMediaController,
  SECURE_RELAY_GROUP_TRANSPORT,
} from './secureRelayGroupMedia.js';

export class AdaptiveGroupMediaController {
  constructor(options = {}) {
    this.options = options;
    this.active = '';
    const childOptions = (kind) => ({
      ...options,
      onIncoming: (value) => {
        if (value) this.active = kind;
        options.onIncoming?.(value);
      },
      onState: (state) => {
        if (state.state !== 'idle') this.active = kind;
        if (this.active === kind || state.state !== 'idle')
          options.onState?.(state);
        if (state.state === 'idle' && this.active === kind) this.active = '';
      },
      onLocalStream: (stream) => {
        if (this.active === kind || stream) options.onLocalStream?.(stream);
      },
      onRemoteStreams: (streams) => {
        if (this.active === kind || streams?.length)
          options.onRemoteStreams?.(streams);
      },
    });
    this.direct = new GroupMeshMediaController(childOptions('direct'));
    this.tor = new TorGroupMediaController(childOptions('tor'));
    this.relay = new RelayGroupMediaController(childOptions('relay'));
    this.secureRelay = new SecureRelayGroupMediaController(childOptions('secure-relay'));
  }

  preferred(group = null) {
    const preferences = this.options.getPreferences?.() || {};
    if (preferences.trafficCamouflage === 'high-privacy' && preferences.highPrivacyGroupCalls === true) return preferences.highPrivacyGroupRelayMode === 'onion-mesh' ? this.tor : this.secureRelay;
    if (preferences.groupMediaTransport === 'scalable-relay') return this.secureRelay;
    if (preferences.groupMediaTransport === 'relay') return this.relay;
    if (preferences.groupMediaTransport === 'onion') return this.tor;
    if (preferences.groupMediaTransport === 'direct') return this.direct;
    if (Array.isArray(group?.mediaRelays) && group.mediaRelays.length) return this.secureRelay;
    return preferences.networkMode === 'tor' ? this.tor : this.direct;
  }

  selected() {
    if (this.active === 'secure-relay') return this.secureRelay;
    if (this.active === 'relay') return this.relay;
    if (this.active === 'tor') return this.tor;
    if (this.active === 'direct') return this.direct;
    return this.preferred();
  }

  activate(controller) {
    this.active =
      controller === this.secureRelay
        ? 'secure-relay'
        : controller === this.relay
          ? 'relay'
        : controller === this.tor
          ? 'tor'
          : 'direct';
    return controller;
  }

  async start(group, mode) {
    return await this.activate(this.preferred(group)).start(group, mode);
  }

  controllerForInvitation(invitation) {
    if (invitation?.transport === SECURE_RELAY_GROUP_TRANSPORT) return this.secureRelay;
    if (invitation?.transport === RELAY_GROUP_TRANSPORT) return this.relay;
    if (invitation?.transport === TOR_GROUP_TRANSPORT) return this.tor;
    return this.direct;
  }

  async accept(group, invitation) {
    return await this.activate(this.controllerForInvitation(invitation)).accept(
      group,
      invitation,
    );
  }

  async decline(group, invitation) {
    return await this.controllerForInvitation(invitation).decline(
      group,
      invitation,
    );
  }

  async handleEvents(group, events) {
    await this.direct.handleEvents(group, events);
    await this.tor.handleEvents(group, events);
    await this.relay.handleEvents(group, events);
    await this.secureRelay.handleEvents(group, events);
  }

  toggleMute() {
    return this.selected().toggleMute();
  }

  toggleCamera() {
    return this.selected().toggleCamera();
  }

  shareScreenSource(sourceId) {
    return this.selected().shareScreenSource(sourceId);
  }

  stopScreenShare() {
    return this.selected().stopScreenShare();
  }

  async stop(publish = true) {
    const controller = this.selected();
    await controller.stop(publish);
    this.active = '';
  }

  async destroy() {
    await Promise.allSettled([
      this.direct.stop(false),
      this.tor.destroy(),
      this.relay.destroy(),
      this.secureRelay.destroy(),
    ]);
    this.active = '';
  }
}
