import NavIcon from '../../../visuals/NavIcon.jsx';
import React from 'react'
import BrandMark from '../../../visuals/BrandMark.jsx'

export default function HomeView({ scope }) {
  const {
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
  } = scope
  return <main className="home-shell">
      <aside className="home-connections">
        <div className="home-brand">
          <BrandMark className="home-logo" />
          <div>
            <strong>Ocra</strong>
            <small>@{prefs.username || 'local'}</small>
          </div>
        </div>
        <button className="primary" onClick={() => setView('connect')}>
          ＋ Add connection
        </button>
        <h3>Connections</h3>
        {contacts.length ? (
          contacts.map((contact) => (
            <button
              className="contact-row"
              key={contact.id}
              onClick={() => editContact(contact)}
            >
              <span className="avatar peer">
                {contactDisplay(contact)[0]?.toUpperCase()}
              </span>
              <div>
                <strong>{contactDisplay(contact)}</strong>
                <small>
                  @{contact.username || 'unknown'} ·{' '}
                  {contact.permanent ? 'permanent' : 'local card'}
                </small>
                {(identityTransparency.peers?.[contact.fingerprint]?.warnings || []).some(
                  (item) => item.active !== false && item.severity !== 'notice',
                ) && <small className="transparency-warning-label"><NavIcon name="warning" /> identity history warning</small>}
              </div>
            </button>
          ))
        ) : (
          <Empty
            icon="contacts"
            title="No connections"
            detail="Add an onion, Nostr, DHT, or direct connection card."
          />
        )}
        <div className="home-side-actions">
          <button
            onClick={() => {
              setTab('settings');
              setView('home-settings');
            }}
          >
            <NavIcon name="settings" /> Settings
          </button>
          <button
            onClick={() =>
              void window.gpq.copyText(
                safeContactLinkPayload(localContactCard()),
              )
            }
          >
            Copy private route card
          </button>
        </div>
      </aside>
      <section className="home-chat">
        <header>
          <div>
            <strong>Messages</strong>
            <span>No active encrypted session</span>
          </div>
        </header>
        <div className="home-empty">
          <span><NavIcon name="chat" /></span>
          <h2>Select or add a connection</h2>
          <p>
            Chat history is AES-256-GCM encrypted in process memory and never
            written to disk. A running client can return it as one encrypted
            batch when the same verified device reconnects.
          </p>
          <button className="primary" onClick={() => setView('connect')}>
            Choose connection method
          </button>
        </div>
      </section>
    </main>
}
