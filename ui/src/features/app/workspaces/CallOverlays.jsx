import React from 'react';

export function CallOverlays({ scope }) {
  const {
    Modal,
    incomingCall,
    rejectCall,
    peerLabel,
    acceptCall,
    incomingGroupCall,
    declineGroupCall,
    acceptGroupCall,
    screenDialog,
    setScreenDialog,
    setScreenSources,
    setScreenDialogTarget,
    prefs,
    screenSources,
    startScreenShare,
    call,
  } = scope;
  return (
    <>
    {incomingCall && (
      <Modal
        title={`Incoming ${incomingCall.mode} call`}
        onClose={rejectCall}
      >
        <div className="incoming-call">
          <span className="avatar large">{peerLabel[0]}</span>
          <strong>{peerLabel}</strong>
          <p>
            {incomingCall.transport === 'onion-media-v1'
              ? 'Microphone, camera, and screen fragments will stay inside the authenticated GPQ-AEAD/3 Tor onion application stream. ICE, RTP, and direct WebRTC are not used.'
              : 'Call signaling and every encoded microphone, camera, and screen-share frame require GPQ-Media/2 application-layer encryption.'}
          </p>
          <div className="button-row">
            <button className="danger" onClick={rejectCall}>
              Decline
            </button>
            <button className="primary" onClick={acceptCall}>
              Accept
            </button>
          </div>
        </div>
      </Modal>
    )}
    {incomingGroupCall && (
      <Modal
        title={`Incoming ${incomingGroupCall.mode} group call`}
        onClose={() => void declineGroupCall()}
      >
        <div className="incoming-call">
          <span className="avatar large">
            {String(incomingGroupCall.groupName || 'G')[0]?.toUpperCase()}
          </span>
          <strong>{incomingGroupCall.groupName || 'Encrypted group'}</strong>
          <p>
            {incomingGroupCall.transport === 'tor-onion-mesh-v1'
              ? 'Call signaling is authenticated through the encrypted group mailbox. Each participant pair uses a separate post-quantum-authenticated Tor onion session carrying GPQ-AEAD/3 media fragments; ICE, RTP, STUN, and direct UDP are not used.'
              : 'Call signaling is authenticated through the encrypted group mailbox. Every encoded WebRTC frame is wrapped with a direction-specific AES-256-GCM key derived from the post-quantum-distributed group key.'}
          </p>
          <div className="button-row">
            <button
              className="danger"
              onClick={() => void declineGroupCall()}
            >
              Decline
            </button>
            <button
              className="primary"
              onClick={() => void acceptGroupCall()}
            >
              Join encrypted mesh
            </button>
          </div>
        </div>
      </Modal>
    )}
    {screenDialog && (
      <Modal
        title="Share a screen or window"
        onClose={() => {
          setScreenDialog(false);
          setScreenSources([]);
          setScreenDialogTarget('direct');
        }}
        wide
      >
        <div className="screen-options">
          <span>{prefs.screenQuality} quality</span>
          <span>{prefs.screenFrameRate} FPS</span>
          <span>
            {prefs.shareSystemAudio
              ? 'System audio requested'
              : 'No system audio'}
          </span>
          <span>Cursor {prefs.screenCursor}</span>
        </div>
        <p className="screen-share-note">If Windows blocks a protected Ocra source, capture exclusion is paused only for the active share and restored when sharing stops.</p>
        <div className="source-grid">
          {screenSources.map((source) => (
            <button
              key={source.id}
              onClick={() => void startScreenShare(source.id)}
            >
              <img src={source.thumbnail} alt="" />
              <span>{source.name}</span>
            </button>
          ))}
        </div>
      </Modal>
    )}
    </>
  );
}
