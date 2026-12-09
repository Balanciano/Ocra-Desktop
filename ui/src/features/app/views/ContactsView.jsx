import NavIcon from '../../../visuals/NavIcon.jsx';
import React from 'react'

export default function ContactsView({ scope }) {
  const {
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
  } = scope
  return <section className="page contacts-page">
      <div className="page-heading">
        <div>
          <span>ENCRYPTED LOCAL VAULT</span>
          <h1>Connections</h1>
          <p>
            Nicknames and local trust labels never leave this device. Permanent
            endpoint exchange requires mutual consent.
          </p>
        </div>
        <button className="primary" onClick={() => setView('connect')}>
          Add connection
        </button>
      </div>
      <div className="contact-tools">
        <Field label="Import contact card">
          <textarea
            value={contactLinkInput}
            onChange={(event) =>
              setContactLinkInput(event.target.value.slice(0, 4096))
            }
            placeholder="gpqcontact:…"
          />
        </Field>
        <div className="button-row">
          <button onClick={() => void importContact()}>Import locally</button>
          <button
            onClick={() =>
              void window.gpq.copyText(
                safeContactLinkPayload(localContactCard()),
              )
            }
          >
            Copy route-only card
          </button>
          {ready && (
            <button
              className="primary"
              onClick={() => void requestPermanentContact()}
            >
              Request permanent connection
            </button>
          )}
        </div>
      </div>
      <div className="contacts-grid">
        {contacts.length ? (
          contacts.map((contact) => (
            <button className="contact-card" key={contact.id} onClick={() => editContact(contact)}>
              <span className="avatar peer">
                {contactDisplay(contact)[0]?.toUpperCase()}
              </span>
              <div>
                <strong>{contactDisplay(contact)}</strong>
                <small>@{contact.username || 'unknown'}</small>
                {(identityTransparency.peers?.[contact.fingerprint]?.warnings || []).some(
                  (item) => item.active !== false && item.severity !== 'notice',
                ) && <small className="transparency-warning-label"><NavIcon name="warning" /> identity history warning</small>}
                <p>
                  {contact.endpoints?.onion
                    ? 'Onion'
                    : contact.endpoints?.nostrRelays?.length
                      ? 'Nostr rendezvous'
                      : contact.endpoints?.magnetDht
                        ? 'DHT rendezvous'
                        : contact.endpoints?.googleStun
                          ? 'Google STUN/direct'
                          : 'No endpoint'}
                </p>
              </div>
            </button>
          ))
        ) : (
          <Empty
            icon="contacts"
            title="No saved connections"
            detail="Connection records are encrypted with separate item keys protected by the operating-system credential store."
          />
        )}
      </div>
      <div className="danger-zone">
        <h3>Local connection vault</h3>
        <p>
          Deleting all connections destroys the vault master key first, removes
          encrypted records and queue metadata, clears Chromium storage and
          cache, and wipes native buffers where possible.
        </p>
        <button
          className="danger"
          onClick={() => setDestructiveConfirm('connections')}
        >
          Delete all connections and local private data
        </button>
      </div>
    </section>
}
