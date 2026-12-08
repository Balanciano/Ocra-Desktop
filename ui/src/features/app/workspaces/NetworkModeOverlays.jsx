import React from 'react';

export function NetworkModeOverlays({ scope }) {
  const {
    networkModeConfirm,
    Modal,
    setNetworkModeConfirm,
    applyNetworkMode,
  } = scope;
  return (
    <>
    {networkModeConfirm === 'tor' && (
      <Modal
        title="Enable Tor for all client connections?"
        onClose={() => setNetworkModeConfirm('')}
      >
        <p>
          Ocra will test the local Tor SOCKS proxy, terminate every
          active session, clear pooled connections, and then force all
          supported app-created external traffic through Tor.
        </p>
        <p>The following features will be unavailable and grayed out:</p>
        <ul>
          <li>Mainline Magnet DHT and other direct UDP discovery</li>
          <li>Google STUN and direct one-to-one WebRTC setup</li>
          <li>Direct WebRTC group voice, video, and screen sharing</li>
          <li>Local Links targeting non-loopback LAN addresses</li>
          <li>Windows Defender scanning that may use cloud protection</li>
        </ul>
        <p>
          Onion sessions, onion calls, Nostr invitations, Nostr mailboxes,
          Nostr full-data objects and streams, chat, files, and group key
          distribution remain available through Tor.
        </p>
        <div className="button-row">
          <button onClick={() => setNetworkModeConfirm('')}>Cancel</button>
          <button
            className="primary"
            onClick={() => void applyNetworkMode('tor').catch(() => {})}
          >
            Test Tor and enable
          </button>
        </div>
      </Modal>
    )}
    {networkModeConfirm === 'direct' && (
      <Modal
        title="Enable direct or own-VPN networking?"
        onClose={() => setNetworkModeConfirm('')}
      >
        <p>
          This enables UDP, Magnet DHT, Google STUN, direct WebRTC, and LAN
          Local Links. These connections will not use Ocra's Tor
          proxy. The application cannot verify whether another VPN protects
          them.
        </p>
        <p>
          Not using any proxy or VPN is not advised. Changing modes terminates
          every active connection before the new route is used.
        </p>
        <div className="button-row">
          <button onClick={() => setNetworkModeConfirm('')}>Cancel</button>
          <button
            className="primary"
            onClick={() => void applyNetworkMode('direct').catch(() => {})}
          >
            Use with my own VPN/without TOR
          </button>
        </div>
      </Modal>
    )}
    </>
  );
}
