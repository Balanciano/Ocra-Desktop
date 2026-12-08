import React from 'react';
import NavIcon from './NavIcon.jsx';
export default function ConnectionHero({ onConnect }) {
  return <section className="connection-hero">
    <div className="hero-copy"><span className="empty-chat-icon"><NavIcon name="chat" /></span>
      <h1>A space for your conversations.</h1>
      <p>Choose a person from the list, or add a connection<br />to start something new.</p>
      <button className="primary hero-connect" onClick={onConnect}>＋ Add a connection</button>
      <small>Private connections. No account required.</small>
    </div>
  </section>;
}
