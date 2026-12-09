import React, { useState } from 'react';
import NavIcon from '../../../visuals/NavIcon.jsx';

const methods = [
  ['onion', 'Tor onion', 'Private connection through Tor'],
  ['google-stun', 'Direct connection', 'Exchange an invite and answer'],
  ['nostr', 'Nostr relay', 'Find a saved contact through a relay'],
  ['magnet-dht', 'Magnet DHT', 'Find a peer using a capability link'],
];

export default function ConnectionView({ scope }) {
  const {
    Field, answerCode, answerInput, applyAnswer, connectContactViaNostr,
    connectMethod, connectViaDht, contactDisplay, contactLinkInput, contacts,
    createAnswer, createOffer, createOnionInvite, createOrRestoreManagedOnion,
    dhtContactId, directNetworkEnabled, hostDhtRendezvous, hostNostrRendezvous,
    installTorRuntime, joinOfferInput, joinOnionInvite, managedOnion,
    networkPaused, nostrContactId, nostrRendezvous, offerCode, onionInviteCode,
    onionJoinInput, onionLocalPort, onionRole, onionVirtualPort, prefs,
    rendezvousTest, role, runDhtTest, runNostrTest, runTorControlTest, runTorTest,
    setAnswerInput, setConnectMethod, setContactLinkInput, setContacts,
    setDhtContactId, setJoinOfferInput, setNostrContactId, setOnionJoinInput,
    setOnionLocalPort, setOnionRole, setOnionVirtualPort, setRole, setView,
    setTab, onBack, toast, torNetworkEnabled, torTest, uuid, openSettings,
  } = scope;
  const [busy, setBusy] = useState('');
  const [dhtRole, setDhtRole] = useState('join');
  const [dhtTarget, setDhtTarget] = useState('');
  const [dhtInvite, setDhtInvite] = useState(null);
  const [dhtDiagnosticLink, setDhtDiagnosticLink] = useState('');
  const dhtContacts = contacts.filter(contact => contact.endpoints?.magnetDht);
  const dhtContact = dhtContacts.find(contact => contact.id === dhtContactId);
  const magnet = contactLinkInput.trim();
  const hasOcraCapability = magnet.startsWith('magnet:?') &&
    new URLSearchParams(magnet.slice(8)).get('x.gpqv') === '1';
  const dhtTestLink = (dhtRole === 'join' && (dhtContact?.endpoints?.magnetDht || (hasOcraCapability && magnet))) || dhtDiagnosticLink;
  const run = async (name, operation) => {
    if (busy) return;
    setBusy(name);
    try { await operation(); } catch (error) { toast(error?.message || 'This operation could not be completed', 'danger'); }
    finally { setBusy(''); }
  };
  const settings = () => openSettings();
  const method = methods.find(item => item[0] === connectMethod) || methods[0];
  const directBlocked = ['google-stun', 'magnet-dht'].includes(connectMethod) && !directNetworkEnabled;
  const unavailable = networkPaused || directBlocked;
  const action = (name, operation, disabled = false, primary = false) => <button
    type="button" className={primary ? 'primary' : ''} disabled={Boolean(busy) || disabled}
    onClick={() => void run(name, operation)}>{busy === name ? 'Working…' : name}</button>;
  const code = (label, value, onChange, placeholder) => <Field label={label}>
    <textarea rows={3} spellCheck={false} readOnly={!onChange} value={value}
      aria-label={label} placeholder={placeholder}
      onChange={onChange ? event => onChange(event.target.value.slice(0, 65536)) : undefined} />
  </Field>;
  const status = (value) => value?.detail ? <p className={`connection-feedback ${value.state || ''}`} role="status">{value.detail}</p> : null;

  return <main className="connection-page">
    <header className="flow-page-header">
      <button className="flow-back" onClick={onBack}>← Back to workspace</button>
      <span>ADD A CONNECTION</span>
      <button className="flow-settings" onClick={settings}>Network settings <NavIcon name="external" /></button>
    </header>
    <div className="connection-layout">
      <aside className="connection-intro">
        <span className="eyebrow">CONNECT ON YOUR TERMS</span>
        <h1>Add a connection</h1>
        <p>Choose how to connect. Once you meet, compare safety codes to verify the other device.</p>
        <nav className="connection-options" aria-label="Connection method">
          {methods.map(([id, label, detail]) => <button key={id} aria-pressed={connectMethod === id}
            className={connectMethod === id ? 'selected' : ''} onClick={() => setConnectMethod(id)}>
            <span className="method-indicator" />
            <span><strong>{label}</strong><small>{detail}</small></span><span>›</span>
          </button>)}
        </nav>
        <small className="connection-mode-label"><i />{networkPaused ? 'Networking paused' : torNetworkEnabled ? 'Routing through Tor' : 'Direct networking enabled'}</small>
      </aside>
      <section className="connection-panel" aria-label={`${method[1]} setup`}>
        <header className="connection-panel-heading"><span>CONNECTION METHOD</span><h2>{method[1]}</h2><p>{method[2]}.</p></header>
        {unavailable && <div className="connection-notice" role="status">
          <strong>{networkPaused ? 'Choose a network mode first' : 'This method needs direct networking'}</strong>
          <p>{networkPaused ? 'Your workspace is offline. Enable Tor or direct networking in Settings before connecting.' : 'Tor cannot carry the UDP traffic used by this method. Choose Tor onion here, or explicitly enable direct networking in Settings.'}</p>
          <button onClick={settings}>Open network settings <NavIcon name="external" /></button>
        </div>}
        {connectMethod === 'onion' && <>
          <div className="flow-segments" aria-label="Onion session role">
            <button aria-pressed={onionRole === 'host'} className={onionRole === 'host' ? 'active' : ''} onClick={() => setOnionRole('host')}>Create an invite</button>
            <button aria-pressed={onionRole === 'join'} className={onionRole === 'join' ? 'active' : ''} onClick={() => setOnionRole('join')}>Use an invite</button>
          </div>
          {onionRole === 'host' ? <div className="connection-form">
            <p>Create an onion service, then share its one-time invite with the other person.</p>
            <div className={`connection-service-state ${managedOnion.active ? 'active' : ''}`}><i /><div><strong>{managedOnion.active ? 'Onion service ready' : managedOnion.configured ? 'Onion service stopped' : 'Set up your onion service'}</strong><small>{managedOnion.active ? 'You can create an invitation.' : 'Tor must be running to make your service available.'}</small></div></div>
            <div className="flow-actions">
              {action(managedOnion.configured ? 'Restore onion service' : 'Create onion service', () => createOrRestoreManagedOnion(false), unavailable, !managedOnion.active)}
              {action('Create invite', createOnionInvite, unavailable || (!managedOnion.active && !prefs.onionAddress), managedOnion.active)}
            </div>
            {onionInviteCode && <div className="invite-result">{code('Your one-time invite', onionInviteCode)}{action('Copy invite', () => window.gpq.copyText(onionInviteCode))}<small>Send this invite privately. The other person chooses “Use an invite”.</small></div>}
            <details className="connection-advanced"><summary>Tor tools and port settings</summary>
              <div className="connection-port-grid"><Field label="Onion virtual port"><input type="number" min="1" max="65535" value={onionVirtualPort} onChange={event => setOnionVirtualPort(Number(event.target.value))} /></Field>
              <Field label="Local application port"><input type="number" min="1" max="65535" value={onionLocalPort} onChange={event => setOnionLocalPort(Number(event.target.value))} /></Field></div>
              <div className="flow-actions">{action('Install or repair Tor', () => installTorRuntime(false), networkPaused)}{action('Test ControlPort', runTorControlTest, unavailable)}{action('Test Tor', runTorTest, unavailable)}</div>
            </details>
          </div> : <div className="connection-form">
            <p>Paste the onion invitation sent by the other person.</p>
            {code('Onion invitation', onionJoinInput, setOnionJoinInput, 'Paste GPQO2:… or GPQO1:…')}
            <div className="flow-actions">{action('Connect through Tor', joinOnionInvite, unavailable || !onionJoinInput.trim(), true)}</div>
          </div>}
          {status(torTest)}
        </>}
        {connectMethod === 'google-stun' && <>
          <div className="flow-segments" aria-label="Direct session role"><button aria-pressed={role === 'host'} className={role === 'host' ? 'active' : ''} onClick={() => setRole('host')}>Create an invite</button><button aria-pressed={role === 'join'} className={role === 'join' ? 'active' : ''} onClick={() => setRole('join')}>Use an invite</button></div>
          {role === 'host' ? <div className="connection-form">
            <div className="connection-step"><span>1</span><div><h3>Share your invite</h3><p>Create a one-time code and send it to the other person.</p>
              {offerCode ? <>{code('Your direct invite', offerCode)}{action('Copy invite', () => window.gpq.copyText(offerCode))}</> : action('Create invite', createOffer, unavailable, true)}
            </div></div>
            <div className="connection-step"><span>2</span><div><h3>Paste their answer</h3><p>They will return an answer after opening your invite.</p>
              {code('Returned answer', answerInput, setAnswerInput, 'Paste the answer code')}
              {action('Connect', applyAnswer, unavailable || !offerCode || !answerInput.trim(), true)}
            </div></div>
          </div> : <div className="connection-form">
            {code('Direct invitation', joinOfferInput, setJoinOfferInput, 'Paste the host’s invite code')}
            <div className="flow-actions">{action('Create answer', createAnswer, unavailable || !joinOfferInput.trim(), true)}</div>
            {answerCode && <div className="invite-result">{code('Your answer', answerCode)}{action('Copy answer', () => window.gpq.copyText(answerCode))}<small>Return this answer to the person who created the invite.</small></div>}
          </div>}
        </>}
        {connectMethod === 'nostr' && <div className="connection-form">
          <p>Use the relay information on a saved contact card to find a peer. Configure your relay addresses in Network settings.</p>
          <Field label="Saved contact"><select value={nostrContactId} onChange={event => setNostrContactId(event.target.value)}><option value="">Choose a saved contact</option>{contacts.filter(contact => contact.endpoints?.nostrRelays?.length && contact.endpoints?.nostrPubkey && contact.endpoints?.rendezvousSecret).map(contact => <option key={contact.id} value={contact.id}>{contactDisplay(contact)}</option>)}</select></Field>
          <div className="flow-actions">{action('Find and connect', () => connectContactViaNostr(contacts.find(item => item.id === nostrContactId)), unavailable || !nostrContactId, true)}</div>
          <details className="connection-advanced"><summary>Relay tools</summary><div className="flow-actions">{action('Test first relay', () => runNostrTest((prefs.nostrRelays || [])[0] || ''), unavailable)}{action('Publish onion invite', () => hostNostrRendezvous(contacts.find(item => item.id === nostrContactId)), unavailable)}</div></details>
          {status(nostrRendezvous)}{status(rendezvousTest)}
        </div>}
        {connectMethod === 'magnet-dht' && <div className="connection-form">
          <div className="flow-segments" aria-label="Magnet DHT role">
            <button disabled={Boolean(busy)} aria-pressed={dhtRole === 'host'} className={dhtRole === 'host' ? 'active' : ''} onClick={() => setDhtRole('host')}>Create an invite</button>
            <button disabled={Boolean(busy)} aria-pressed={dhtRole === 'join'} className={dhtRole === 'join' ? 'active' : ''} onClick={() => setDhtRole('join')}>Use an invite</button>
          </div>
          <p>Magnet DHT finds the invite over direct networking. The connection then opens over Tor.</p>
          {dhtRole === 'host' ? <>
            {contacts.some(contact => contact.mutualConsent && contact.fingerprint) &&
              <Field label="Invite recipient"><select disabled={Boolean(busy)} value={dhtTarget} onChange={event => {
                setDhtTarget(event.target.value);
                setDhtInvite(null);
              }}><option value="">Anyone with the link</option>{contacts.filter(contact => contact.mutualConsent && contact.fingerprint)
                .map(contact => <option key={contact.id} value={contact.id}>{contactDisplay(contact)}</option>)}</select></Field>}
            <div className="flow-actions">
              {action('Publish invite', async () => {
                setDhtInvite(null);
                const invite = await hostDhtRendezvous(contacts.find(contact => contact.id === dhtTarget));
                if (invite?.magnet) setDhtInvite(invite);
              }, unavailable, true)}
            </div>
            {dhtInvite && <div className="invite-result">
              {code('Your published Magnet DHT link', dhtInvite.magnet)}
              {action('Copy link', () => window.gpq.copyText(dhtInvite.magnet))}
              <small>Share this link privately. It expires at {new Date(dhtInvite.expiresAt).toLocaleTimeString()}.</small>
            </div>}
            {rendezvousTest.state === 'failed' && /\b(?:Tor|onion)\b/i.test(rendezvousTest.detail) &&
              <button type="button" onClick={() => openSettings('network', 'tor-service')}>Open Tor settings</button>}
          </> : <>
            {dhtContacts.length > 0 && <Field label="Saved contact"><select value={dhtContact?.id || ''} onChange={event => setDhtContactId(event.target.value)}><option value="">Use an invite link instead</option>{dhtContacts.map(contact => <option key={contact.id} value={contact.id}>{contactDisplay(contact)}</option>)}</select></Field>}
            {!dhtContact && <>
              {code('Magnet DHT link', contactLinkInput, value => setContactLinkInput(value.slice(0, 4096)), 'Paste an Ocra magnet:? link')}
              {magnet && !hasOcraCapability && <p className="setting-note" role="status">Use the Ocra link from the person who published the invite.</p>}
            </>}
            <div className="flow-actions">
              {!dhtContact && action('Paste link', async () => setContactLinkInput((await window.gpq.readText()).trim().slice(0, 4096)))}
              {action('Find and connect', () => connectViaDht(dhtContact), unavailable || (!dhtContact && !hasOcraCapability), true)}
            </div>
          </>}
          <details className="connection-advanced">
            <summary>Discovery tools</summary>
            <div className="flow-actions">
              {action('Generate test capability', async () => setDhtDiagnosticLink(await window.gpq.generateMagnet()), unavailable)}
              {action('Test discovery', () => runDhtTest(dhtTestLink), unavailable || !dhtTestLink)}
              {dhtRole === 'join' && !dhtContact && action('Save capability', async () => {
                const saved = await window.gpq.saveContact({ id: uuid(), username: '', nickname: '', dateAdded: new Date().toISOString(), endpoints: { onion: '', nostrRelays: [], magnetDht: magnet, googleStun: false } });
                setContacts(previous => [...previous, saved]); toast('Capability saved', 'success');
              }, !hasOcraCapability)}
            </div>
            {dhtDiagnosticLink && code('Test capability', dhtDiagnosticLink)}
          </details>
          {status(rendezvousTest)}
        </div>}
        <footer className="connection-footer">Next: compare safety codes on both devices.</footer>
      </section>
    </div>
  </main>;
}
