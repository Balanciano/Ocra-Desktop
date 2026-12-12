import React from 'react';
import NavIcon from './NavIcon.jsx';

export default function ConnectionHero({ hasContacts, paused, onSearch, onConnect, onGroups, onNetwork }) {
  const actions = [
    hasContacts && ['search', 'Find a conversation', 'Search by name or username', onSearch],
    ['compose', 'Add a connection', 'Exchange an invite or find someone by link', onConnect],
    ['groups', 'Open groups', 'Join with an invite or create a group', onGroups],
    paused && ['offline', 'Network settings', 'Choose how to connect when you’re ready', onNetwork],
  ].filter(Boolean);
  return <section className="connection-hero inbox-home">
    <div className="inbox-start">
      <svg className="inbox-art" aria-hidden="true" viewBox="0 0 144 84" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round">
        <path fill="currentColor" fillOpacity=".1" d="M37 9h44q12 0 12 12v19q0 12-12 12H53L37 64V52q-12 0-12-12V21Q25 9 37 9Z"/>
        <path d="M41 25h30M41 35h14M9 24h6M12 21v6m103-14h8m-4-4v8M130 58h6"/>
        <path fill="var(--bg1)" d="M77 28h30q12 0 12 12v14q0 12-12 12v10L93 66H77q-12 0-12-12V40q0-12 12-12Z"/>
        <rect x="84" y="45" width="16" height="12" rx="3" fill="currentColor" fillOpacity=".15"/>
        <path d="M87 45v-3a5 5 0 0 1 10 0v3m-5 5v2"/>
      </svg>
      <h1>{hasContacts ? 'Pick up a conversation' : 'Welcome to Ocra'}</h1>
      <p>{hasContacts ? 'Select a chat from Messages or start a new one.' : 'Private messaging and calls without an account.'}</p>
      <div className="inbox-actions">
        {actions.map(([icon, title, description, action]) => <button key={icon} onClick={action} aria-label={title}>
          <span><NavIcon name={icon} /></span>
          <span><strong>{title}</strong><small>{description}</small></span>
          <NavIcon name="chevron" />
        </button>)}
      </div>
    </div>
  </section>;
}
