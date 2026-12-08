import React from 'react';

export function LocalLinkOverlays({ scope }) {
  const {
    Modal,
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
  } = scope;
  return (
    <>
    {incomingLink && (
      <Modal
        title="Local Link approval"
        onClose={() => setIncomingLink(null)}
      >
        <div className="link-approval">
          <strong>{incomingLink.label}</strong>
          <p>
            {String(incomingLink.protocol || 'tcp').toUpperCase()} ·{' '}
            {incomingLink.targetAddress}:{incomingLink.targetPort}
          </p>
          <ul>
            <li>Lifetime connection limit: {incomingLink.maxConnections}</li>
            <li>Allowed source: {incomingLink.sourceKind === 'group' ? `group ${String(incomingLink.sourceGroupId || '').slice(0, 8)}` : 'this verified contact'}</li>
            <li>{incomingLink.requireUserPresence ? 'Every connection requires host approval' : 'Connections may open without another host prompt'}</li>
            <li>
              Bandwidth limit:{' '}
              {incomingLink.bandwidthKbps
                ? `${incomingLink.bandwidthKbps} Kbit/s`
                : 'Unlimited'}
            </li>
            <li>Idle timeout: {incomingLink.idleTimeoutSeconds}s</li>
            <li>
              {incomingLink.oneUse
                ? 'One use only'
                : 'Reusable until expiration'}
            </li>
          </ul>
          <Field label="Local port">
            <input
              type="number"
              min="1"
              max="65535"
              value={mountPort}
              onChange={(event) => setMountPort(Number(event.target.value))}
            />
          </Field>
          <div className="button-row">
            <button
              onClick={async () => {
                await request('rejectLocalLink', {
                  shareId: incomingLink.shareId,
                });
                setIncomingLink(null);
              }}
            >
              Decline
            </button>
            <button
              className="primary"
              disabled={networkPaused}
              onClick={async () => {
                await request('acceptLocalLink', {
                  shareId: incomingLink.shareId,
                  mountOptions: { localPort: mountPort },
                });
                setIncomingLink(null);
              }}
            >
              Approve and mount
            </button>
          </div>
        </div>
      </Modal>
    )}
    {localLinkPresenceRequest && (
      <Modal
        title="Local Link connection request"
        onClose={() => setLocalLinkPresenceRequest(null)}
      >
        <div className="link-approval">
          <strong>{localLinkPresenceRequest.label || 'Local service'}</strong>
          <p>
            A verified {localLinkPresenceRequest.sourceKind === 'group' ? 'group member' : 'contact'} wants to open a new {String(localLinkPresenceRequest.protocol || 'tcp').toUpperCase()} connection to {localLinkPresenceRequest.targetAddress}:{localLinkPresenceRequest.targetPort}.
          </p>
          <p>
            Approval expires {timeRemaining(Number(localLinkPresenceRequest.expiresAt || 0) - Date.now())}.
          </p>
          <div className="button-row">
            <button
              onClick={async () => {
                await request('denyLocalLinkConnection', {
                  shareId: localLinkPresenceRequest.shareId,
                  streamId: localLinkPresenceRequest.streamId,
                });
                setLocalLinkPresenceRequest(null);
              }}
            >
              Deny
            </button>
            <button
              className="primary"
              onClick={async () => {
                await request('approveLocalLinkConnection', {
                  shareId: localLinkPresenceRequest.shareId,
                  streamId: localLinkPresenceRequest.streamId,
                });
                setLocalLinkPresenceRequest(null);
              }}
            >
              Approve once
            </button>
          </div>
        </div>
      </Modal>
    )}
    </>
  );
}
