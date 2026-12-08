import React from 'react';

export function SecurityOverlays({ scope }) {
  const {
    Modal,
    Field,
    rotationProposal,
    setRotationProposal,
    voteRotation,
    trustDialog,
    setTrustDialog,
    trustLabel,
    setTrustLabel,
    trustPeer,
    destructiveConfirm,
    setDestructiveConfirm,
    wipeAllConnections,
    deleteCategoryEverywhere,
    panicConfirm,
    setPanicConfirm,
    panic,
  } = scope;
  return (
    <>
    {rotationProposal && (
      <Modal
        title="Session-key rotation vote"
        onClose={() => setRotationProposal(null)}
      >
        <p>
          The peer proposes rotating session keys every{' '}
          <b>{rotationProposal.hours} hours</b>. Both peers must agree.
        </p>
        <div className="button-row">
          <button onClick={() => void voteRotation(false)}>Reject</button>
          <button className="primary" onClick={() => void voteRotation(true)}>
            Accept
          </button>
        </div>
      </Modal>
    )}
    {trustDialog && (
      <Modal title="Trust this device" onClose={() => setTrustDialog(false)}>
        <p>
          This label is stored only on this computer and is never sent to the
          peer.
        </p>
        <Field label="Local device label">
          <input
            autoFocus
            maxLength={64}
            value={trustLabel}
            onChange={(event) => setTrustLabel(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') void trustPeer();
            }}
          />
        </Field>
        <div className="button-row">
          <button onClick={() => setTrustDialog(false)}>Cancel</button>
          <button
            className="primary"
            disabled={!trustLabel.trim()}
            onClick={() => void trustPeer()}
          >
            Trust device
          </button>
        </div>
      </Modal>
    )}
    {destructiveConfirm && (
      <Modal
        title="Delete encrypted data on both clients?"
        onClose={() => setDestructiveConfirm(null)}
      >
        <p>
          {destructiveConfirm === 'connections'
            ? 'This destroys the local contact-vault master key, removes encrypted contacts and connection metadata, clears cache, and returns to first-run setup. It cannot erase copies exported outside Ocra.'
            : 'The deletion is applied locally, stored as an encrypted per-item tombstone, retried before any history relay on future verified connections, and erased from the ledger only after the peer acknowledges it.'}
        </p>
        <div className="button-row">
          <button onClick={() => setDestructiveConfirm(null)}>Cancel</button>
          <button
            className="danger"
            onClick={() =>
              destructiveConfirm === 'connections'
                ? void wipeAllConnections()
                : void deleteCategoryEverywhere(
                    destructiveConfirm === 'messages'
                      ? 'delete_all_messages'
                      : destructiveConfirm === 'files'
                        ? 'delete_all_files'
                        : 'delete_all',
                  )
            }
          >
            Delete
          </button>
        </div>
      </Modal>
    )}
    {panicConfirm && (
      <Modal
        title="Panic wipe this session?"
        onClose={() => setPanicConfirm(false)}
      >
        <p>
          This immediately closes networking and media, destroys live session
          keys, clears the in-memory conversation, and clears ephemeral
          Electron data. It cannot erase copies already saved by the peer or
          operating system.
        </p>
        <div className="button-row">
          <button onClick={() => setPanicConfirm(false)}>Cancel</button>
          <button className="danger" onClick={panic}>
            Wipe now
          </button>
        </div>
      </Modal>
    )}
    </>
  );
}
