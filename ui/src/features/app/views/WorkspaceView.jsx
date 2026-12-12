import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ConnectionHero from '../../../visuals/ConnectionHero.jsx';
import NavIcon from '../../../visuals/NavIcon.jsx';
import SavedConversation from './SavedConversation.jsx';
import BrandMark from '../../../visuals/BrandMark.jsx';
import { useDismissibleDetails } from '../../../useDismissibleDetails.js';
import { matchesConversation, conversationPreview, showLiveConversation } from '../../../conversationListModel.js';
import { ConversationActions } from './ConversationActions.jsx';
import { sameDeviceFingerprint } from '../../../../../electron/deviceFingerprint.mjs';

export default function WorkspaceView({ scope }) {
  const { contacts, navItems, tab, setTab, setView, ready, peerLabel, peerDevice, editContact, uuid, normalizeUsername, settings, call, startCall, transferQueue,
    DiagnosticsView, NetworkPrivacyView, diagnostics, webRtcStats, shellDiagnostics, mediaCrypto, hardwareMedia, testConnection, exportDiagnostics, restartBackend, networkPrivacy, refreshNetworkPrivacy, runNetworkLeakTest, configureNetworkPrivacy,
    chatView, callStage, contactsView, groupsView, filesView, linksView, settingsView, securityView, openSettings,
    networkPaused, directMailboxMessages, syncDirectMailboxContact, publishDirectMailboxEvent, connectContactAutomatically, sendDirectMailboxFile, conversationDrafts: drafts, setConversationDrafts: setDrafts, requestContactRemoval } = scope;
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [showDetail, setShowDetail] = useState(false);
  const [actionTarget, setActionTarget] = useState(null);
  const closeActions = useCallback(() => setActionTarget(null), []);
  const searchRef = useRef(null);
  const detailRef = useRef(null);
  const moreRef = useRef(null);
  const listRef = useRef(null);
  useDismissibleDetails(moreRef);
  const selected = contacts.find(contact => contact.id === selectedId);
  const savedLiveContact = ready ? contacts.find(contact => sameDeviceFingerprint(contact.fingerprint, peerDevice?.fingerprint)) : null;
  const isLive = ready && (!selected || sameDeviceFingerprint(selected.fingerprint, peerDevice?.fingerprint));
  const name = contact => contact.nickname || contact.username || 'Saved connection';
  const [filter, setFilter] = useState('All');
  const resetList = () => { setSearch(''); setFilter('All'); searchRef.current?.focus(); };
  const filtered = useMemo(() => contacts.filter(contact => {
    if (!matchesConversation(contact, search)) return false;
    if (filter === 'Drafts') return !!drafts[contact.id]?.trim();
    if (filter === 'Files') return directMailboxMessages[contact.id]?.some(item => item.kind === 'file');
    return true;
  }), [contacts, search, filter, drafts, directMailboxMessages]);
  const showLive = filter === 'All' && showLiveConversation(ready, peerDevice, contacts, search, peerLabel);
  const heading = tab === 'chat' ? isLive ? peerLabel : selected ? name(selected) : 'Messages' : navItems.find(item => item[0] === tab)?.[1] || 'Workspace';
  const openPeer = () => editContact(selected || savedLiveContact || { id: uuid(), fingerprint: peerDevice?.fingerprint || '', username: normalizeUsername(peerLabel), nickname: '', dateAdded: new Date().toISOString(), endpoints: {} });
  const selectContact = contact => { setSelectedId(contact?.id || ''); setShowDetail(true); requestAnimationFrame(() => detailRef.current?.focus()); };
  const showActions = (event, contact, anchor = false) => {
    event.preventDefault();
    const trigger = event.currentTarget.querySelector('.conversation-item') || event.currentTarget;
    const rect = trigger.getBoundingClientRect();
    setActionTarget({ contact, trigger, x: anchor ? rect.left + 12 : event.clientX, y: anchor ? rect.bottom : event.clientY });
  };
  const navigateConversations = event => {
    if (event.isComposing || event.nativeEvent.isComposing) return;
    if (event.key === 'Escape' && !actionTarget) { event.preventDefault(); resetList(); return; }
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End', 'Enter'].includes(event.key) || event.altKey || event.ctrlKey || event.metaKey) return;
    const buttons = [...(listRef.current?.querySelectorAll('.conversation-item') || [])];
    if (!buttons.length) return;
    if (event.key === 'Enter' && event.target === searchRef.current) { event.preventDefault(); buttons[0].click(); return; }
    if (event.key === 'Enter') return;
    if (event.target === searchRef.current && ['Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const current = buttons.indexOf(document.activeElement);
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : current < 0 ? event.key === 'ArrowUp' ? buttons.length - 1 : 0 : Math.max(0, Math.min(buttons.length - 1, current + (event.key === 'ArrowDown' ? 1 : -1)));
    buttons[next].focus(); buttons[next].scrollIntoView({ block: 'nearest' });
  };
  useEffect(() => { if (ready) setShowDetail(true); }, [ready]);
  useEffect(closeActions, [tab, search, closeActions]);
  useEffect(() => {
    const key = event => { if (!document.querySelector('[aria-modal="true"]') && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setTab('chat'); setShowDetail(false); setFilter('All'); requestAnimationFrame(() => searchRef.current?.select()); } };
    window.addEventListener('keydown', key); return () => window.removeEventListener('keydown', key);
  }, [setTab]);
  const navButton = ([id, label]) => <button key={id} className={tab === id ? 'active' : ''} aria-label={label} title={label} aria-current={tab === id ? 'page' : undefined}
    onClick={event => { event.currentTarget.closest('details')?.removeAttribute('open'); setTab(id); if (id === 'chat') setShowDetail(false); requestAnimationFrame(() => (id === 'chat' ? searchRef.current : detailRef.current)?.focus()); }}><NavIcon name={id} /><span>{label}</span>{id === 'files' && transferQueue.some(item => item.status === 'queued') && <b className="rail-badge">{transferQueue.filter(item => item.status === 'queued').length}</b>}</button>;
  const views = { contacts: contactsView, groups: groupsView, files: filesView, links: linksView, settings: settingsView, security: securityView,
    diagnostics: <DiagnosticsView diagnostics={diagnostics} webRtcStats={webRtcStats} shellDiagnostics={shellDiagnostics} mediaCrypto={mediaCrypto} hardwareMedia={hardwareMedia} onTest={testConnection} onExport={exportDiagnostics} onRestart={restartBackend} />,
    privacy: <NetworkPrivacyView value={networkPrivacy} onRefresh={() => void refreshNetworkPrivacy()} onRunLeakTest={() => void runNetworkLeakTest()} onConfigure={value => void configureNetworkPrivacy(value)} /> };
  const conversation = isLive ? chatView : selected ? <SavedConversation key={selected.id} contact={selected} messages={directMailboxMessages[selected.id] || []} draft={drafts[selected.id] || ''}
    onDraft={value => setDrafts(previous => ({ ...previous, [selected.id]: typeof value === 'function' ? value(previous[selected.id] || '') : value }))}
    networkPaused={networkPaused} onProfile={openPeer} onEnableNetwork={() => openSettings()} onAttach={sendDirectMailboxFile} onConnect={() => connectContactAutomatically(selected)} onSync={syncDirectMailboxContact} onPublish={publishDirectMailboxEvent} /> : <ConnectionHero hasContacts={!!contacts.length} paused={networkPaused}
      onSearch={resetList} onGroups={() => setTab('groups')} onNetwork={() => openSettings()} onConnect={() => setView('connect')} />;

  return <main className={`workspace modern-workspace messenger-shell ${showDetail ? 'show-conversation' : ''}`}>
    <a className="skip-link" href="#workspace-content" onClick={() => { setShowDetail(true); requestAnimationFrame(() => detailRef.current?.focus()); }}>Skip to conversation or content</a>
    <aside className="messenger-rail" aria-label="Main navigation">
      <button className="rail-brand" aria-label="Ocra messages" onClick={() => { setTab('chat'); setShowDetail(false); }}><BrandMark /></button>
      <nav className="modern-nav rail-nav" aria-label="Workspace navigation">
        {navItems.filter(([id]) => ['chat','contacts','groups','files','links'].includes(id)).map(navButton)}
        <div className="rail-space" />
        {navItems.filter(([id]) => id === 'settings').map(navButton)}
        <details ref={moreRef} className="rail-more" onKeyDown={event => { if (event.key === 'Escape') { event.currentTarget.open = false; event.currentTarget.querySelector('summary').focus(); event.stopPropagation(); } }}><summary aria-label="More tools"><NavIcon name="more" /><span>More</span></summary><div className="rail-more-menu">{navItems.filter(([id]) => ['diagnostics','privacy','security'].includes(id)).map(navButton)}</div></details>
      </nav>
      <button className="rail-account" aria-label="Your settings" title="Your settings" onClick={() => setTab('settings')}>{(settings.displayName || 'You')[0].toUpperCase()}</button>
    </aside>
    <section className="main-pane modern-main-pane messenger-main">
      <div className={`workspace-content ${tab === 'chat' ? 'with-conversations' : ''}`}>
        {tab === 'chat' && <aside className="conversation-list" aria-label="Conversations">
          <div className="conversation-list-heading"><h1>Messages</h1><button className="sidebar-connect" aria-label="New connection" title="New connection" onClick={() => setView('connect')}><NavIcon name="compose" /></button></div>
          <div className="conversation-search"><NavIcon name="search" /><input ref={searchRef} type="search" value={search} onChange={event => setSearch(event.target.value)} onKeyDown={navigateConversations} placeholder="Search people" aria-label="Search conversations by name or username" aria-keyshortcuts="Control+k Meta+k" />{!search && <kbd aria-hidden="true">Ctrl K</kbd>}{search && <button className="search-clear" aria-label="Clear conversation search" onClick={() => { setSearch(''); searchRef.current?.focus(); }}><NavIcon name="close" /></button>}</div>
          {(contacts.length > 0 || filter !== 'All') && <div role="group" aria-label="Filter conversations" className="inbox-filters">
            {['All', 'Drafts', 'Files'].map(item => <button key={item} aria-pressed={filter === item}
              onClick={() => { closeActions(); setFilter(item); }}>{item}</button>)}
          </div>}
          <div ref={listRef} onKeyDown={navigateConversations} className="conversation-list-items">
            {showLive && <button className={`conversation-item ${isLive && !selected ? 'selected' : ''}`} aria-current={isLive && !selected ? 'true' : undefined} onClick={() => selectContact(null)}><span className="avatar peer">{peerLabel[0]?.toUpperCase()}</span><span><strong>{peerLabel}</strong><small>Verified connection</small></span><i className="contact-online" aria-label="Online" /></button>}
            {filtered.map(contact => {
              const expanded = actionTarget?.contact.id === contact.id;
              const live = Boolean(ready && sameDeviceFingerprint(contact.fingerprint, peerDevice?.fingerprint));
              const current = selectedId === contact.id || (!selected && live && savedLiveContact?.id === contact.id);
              return <div className="saved-conversation-row" key={contact.id}
                onContextMenu={event => {
                  event.preventDefault();
                  if (!expanded) showActions(event, contact, !event.clientX && !event.clientY);
                }}
                onPointerUp={event => {
                  if (event.pointerType === 'mouse' && event.button === 2 && !expanded) showActions(event, contact);
                }}>
                <button className={`conversation-item ${current ? 'selected' : ''}`}
                  aria-current={current ? 'true' : undefined} onClick={() => selectContact(contact)}
                  aria-keyshortcuts="Shift+F10"
                  onKeyDown={event => { if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) showActions(event, contact, true); }}>
                  <span className={`avatar ${live ? 'peer' : ''}`}>{name(contact)[0].toUpperCase()}</span><span><strong>{name(contact)}</strong><small>{conversationPreview(contact, drafts[contact.id], directMailboxMessages[contact.id], live)}</small></span>{live && <i className="contact-online" aria-label="Online" />}
                </button>
                <button type="button" className="conversation-more" aria-label={`Actions for ${name(contact)}`}
                  aria-haspopup="menu" aria-expanded={expanded}
                  onClick={event => expanded ? closeActions() : showActions(event, contact, true)}><NavIcon name="more" /></button>
              </div>;
            })}
            {!filtered.length && !showLive && <div className="conversation-list-empty" role="status">
              {search || filter !== 'All' ? <>
                <strong>{search ? 'No people found' : filter === 'Drafts' ? 'No unsent drafts' : 'No shared files'}</strong>
                <p>{search ? 'Check the name or clear your filters.' : filter === 'Drafts' ? 'Unsent messages in saved chats will appear here.' : 'Saved chats with file attachments will appear here.'}</p>
                <button onClick={resetList}>Show all conversations</button>
              </> : <>
                <strong>No conversations yet</strong>
                <p>People you save will appear here.</p>
                <button className="new-chat-compact" onClick={() => setView('connect')}>Add a connection</button>
              </>}
            </div>}
          </div>
          <button className="conversation-network" onClick={() => openSettings()}><i className={networkPaused ? '' : 'online'} /><span>{networkPaused ? 'Offline' : 'Networking enabled'}</span><span>Network settings <NavIcon name="chevron" /></span></button>
        </aside>}
        <section ref={detailRef} id="workspace-content" tabIndex={-1} className="workspace-detail" aria-label={heading}>
          {tab === 'chat' && <header className="channel-header modern-channel-header">
            <button className="mobile-chat-back" aria-label="Back to conversations" onClick={() => { setShowDetail(false); requestAnimationFrame(() => searchRef.current?.focus()); }}><NavIcon name="back" /></button>
            <div className="conversation-heading">{tab === 'chat' && (isLive || selected) && <span className="avatar peer">{heading[0]?.toUpperCase()}</span>}<div><h2>{heading}</h2><span>{tab === 'chat' && selected && !isLive && <NavIcon name="links" />}{tab === 'chat' ? isLive ? 'Verified · end-to-end encrypted' : selected ? 'Saved connection' : 'Your private conversations' : 'Your workspace'}</span></div></div>
            {(isLive || selected) && <div className="header-actions">
              <button title={isLive ? 'Voice call' : 'Connect first to start a voice call'} aria-label="Voice call" disabled={!isLive || call.state !== 'idle'} onClick={() => void startCall('voice')}><NavIcon name="phone" /></button>
              <button title={isLive ? 'Video call' : 'Connect first to start a video call'} aria-label="Video call" disabled={!isLive || call.state !== 'idle'} onClick={() => void startCall('video')}><NavIcon name="video" /></button>
              {(isLive || selected) && <button className="conversation-details" aria-label="Connection details" onClick={openPeer}><NavIcon name="info" /></button>}
            </div>}
          </header>}
          {callStage}
          {tab === 'chat' ? conversation : views[tab] || securityView}
        </section>
      </div>
    </section>
    {tab === 'chat' && actionTarget && <ConversationActions target={actionTarget} onClose={closeActions} onOpen={selectContact}
      onDetails={editContact} onRemove={requestContactRemoval} />}
  </main>;
}
