import React, { useMemo, useRef, useState } from 'react';
import NavIcon from '../../../visuals/NavIcon.jsx';
import EmojiGlyph from '../../../visuals/EmojiGlyph.jsx';
import { MarkdownLite } from '../../../markdownLite.jsx';
import ConversationArtwork from '../../../visuals/ConversationArtwork.jsx';
import { useAutoSizingTextarea } from '../../../autoSizingTextarea.js';
import { useDismissibleDetails } from '../../../useDismissibleDetails.js';
import { ConversationAttachmentsButton, ConversationFindBar, ConversationFindButton, ConversationPin, ConversationPinsButton, useConversationFind } from './ConversationFind.jsx';
import { JumpToLatest, useConversationScroll } from './ConversationScroll.jsx';
import { DayDivider, MessageTime } from './MessageTime.jsx';
import { ComposerFormatting, useComposerFormatting } from './ComposerFormatting.jsx';
import CopyMessage from './CopyMessage.jsx';

export default function SavedConversation({ contact, messages, draft, onDraft, networkPaused, onConnect, onProfile, onEnableNetwork, onAttach, onSync, onPublish }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [action, setAction] = useState('');
  const [notice, setNotice] = useState('');
  const sending = useRef(false);
  const pendingAction = useRef(false);
  const inputRef = useRef(null);
  const emojiRef = useRef(null);
  const formatting = useComposerFormatting(inputRef, draft, onDraft, 16000, contact.id);
  useAutoSizingTextarea(inputRef, draft);
  useDismissibleDetails(emojiRef);
  const visibleMessages = useMemo(() => messages.filter(item => item.kind !== 'delete' && item.kind !== 'receipt'), [messages]);
  const search = useConversationFind(visibleMessages, contact.id);
  const scroll = useConversationScroll(visibleMessages, contact.id, search);
  const runAction = async (kind, operation) => {
    if (pendingAction.current) return;
    pendingAction.current = true; setAction(kind); setError(''); setNotice('');
    try {
      const result = await operation();
      if (kind === 'connect') {
        if (result === false) throw new Error('A live connection could not be started. Open Connection details to check this person’s saved routes.');
        setNotice('Connection requested. Complete safety verification when prompted.');
      }
      if (kind === 'sync') {
        if (result?.ok === false) throw new Error(result.error || 'Messages could not be checked. Try again.');
        setNotice(result?.ok ? result.warnings?.length ? `Mailbox checked. ${result.warnings.join(' · ')}` : 'Mailbox checked.' : 'Another mailbox check may already be in progress.');
      }
    } catch (failure) { setError(failure.message || 'The action could not be completed. Try again.'); }
    finally { pendingAction.current = false; setAction(''); }
  };
  const attach = () => runAction('attach', () => onAttach(contact));
  const name = contact.nickname || contact.username || 'Saved connection';
  const hasMailbox = Boolean(contact.fingerprint && contact.endpoints?.rendezvousSecret && (contact.endpoints?.magnetDht || (contact.endpoints?.nostrRelays?.length && contact.endpoints?.nostrPubkey)));
  const checkMessages = () => networkPaused ? onEnableNetwork() : !hasMailbox ? onProfile() : runAction('sync', () => onSync(contact));
  const send = async () => {
    const text = draft.trim();
    if (!text || sending.current || pendingAction.current || networkPaused || !hasMailbox) return;
    sending.current = true; setBusy(true); setError(''); setNotice('');
    try { await onPublish(contact, { kind: 'message', text, expiresSeconds: 900 }); onDraft(previous => previous.trim() === text ? '' : previous); if (!search.open) scroll.jump(); }
    catch (failure) { setError(failure.message || 'Message could not be sent. Your draft has been kept.'); }
    finally { sending.current = false; setBusy(false); }
  };
  const connectButton = <button className="primary" disabled={Boolean(action)} aria-busy={action === 'connect'}
    onClick={() => networkPaused ? onEnableNetwork() : void runAction('connect', onConnect)}>
    <NavIcon name={networkPaused ? 'settings' : 'send'} />
    {networkPaused ? 'Network settings' : action === 'connect' ? 'Connecting…' : 'Start live connection'}
  </button>;
  return <section className="saved-conversation">
    {!networkPaused && <div className="conversation-notice"><NavIcon name="security" /><span>{hasMailbox ? 'Encrypted mailbox · Start a live connection for calls and file sharing.' : 'Start a live connection and verify safety codes before messaging this person.'}</span>{visibleMessages.length > 0 && connectButton}{hasMailbox && visibleMessages.length > 0 && <button disabled={Boolean(action)} onClick={() => void checkMessages()}>{action === 'sync' ? 'Checking…' : 'Check messages'}</button>}</div>}
    {visibleMessages.length > 0 && <div className="conversation-find-toggle">
      <ConversationFindButton search={search} /> <ConversationAttachmentsButton search={search} /> <ConversationPinsButton search={search} />
    </div>}
    <ConversationFindBar search={search} />
    <div ref={search.listRef} onScroll={scroll.updatePosition} className="saved-message-list" role="log" aria-label={`Messages with ${name}`} aria-live="polite" aria-relevant="additions text" tabIndex={0}>
      {visibleMessages.map((item, index) => <React.Fragment key={item.id}>
        <DayDivider value={item.sentAt} previous={visibleMessages[index - 1]?.sentAt} />
        <article className={`saved-message ${item.direction === 'outgoing' ? 'outgoing' : ''}${search.activeId === item.id ? ' conversation-find-match' : ''}`}>
        <div><strong>{item.direction === 'outgoing' ? 'You' : name}</strong><MessageTime value={item.sentAt} /><ConversationPin search={search} id={item.id} /><CopyMessage text={item.text || item.name} /></div>
        {item.kind === 'file' ? <p>{item.name || 'Shared file'}{item.path && <button onClick={() => void window.gpq.showItem(item.path)}>Show file</button>}</p> : <MarkdownLite text={item.text || ''} />}
      </article></React.Fragment>)}
      {!visibleMessages.length && <div className="conversation-start">
        <ConversationArtwork />
        <div className="conversation-intro"><h1>{name}</h1>
          <p>{networkPaused ? 'You’re offline. You can still write a draft.' : 'This is the beginning of your conversation.'}</p>
        </div>
        <div className="conversation-start-actions">
          {connectButton}
          {networkPaused ? <button onClick={() => inputRef.current?.focus()}><NavIcon name="compose" />Write a draft</button>
            : <button disabled={Boolean(action)} aria-busy={action === 'sync'} onClick={() => void checkMessages()}>
              <NavIcon name="chat" />{action === 'sync' ? 'Checking…' : !hasMailbox ? 'Connection details' : 'Check for messages'}
            </button>}
        </div>
      </div>}
    </div>
    <JumpToLatest scroll={scroll} search={search} />
    {notice && <p className="conversation-feedback" role="status">{notice}</p>}
    {error && <p className="conversation-error" role="alert">{error}</p>}
    <div className="saved-composer"><button className="composer-attach" aria-label="Attach file" title="Attach file" disabled={Boolean(action) || networkPaused || !hasMailbox} onClick={() => void attach()}><NavIcon name="attachment" /></button><textarea ref={inputRef} rows={1} aria-label={`Message ${name}`} placeholder={networkPaused ? 'Write a draft…' : `Message ${name}`} value={draft} onChange={event => onDraft(event.target.value.slice(0,16000))} maxLength={16000}
      onKeyDown={event => {
        if (event.nativeEvent.isComposing || event.keyCode === 229) return;
        formatting.shortcut(event);
        if (!event.defaultPrevented && event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); void send(); }
      }} />
      <details ref={emojiRef} className="composer-emoji" onKeyDown={event => { if (event.key === 'Escape') { event.currentTarget.open = false; inputRef.current.focus(); event.stopPropagation(); } }}><summary aria-label="Choose emoji" title="Emoji"><NavIcon name="smile" /></summary><div className="emoji-quick" role="group" aria-label="Emojis">{[['Smiling face','😊'],['Thumbs up','👍'],['Heart','❤️'],['Celebration','🎉'],['Wave','👋'],['Check mark','✅'],['Laughing face','😄'],['Thinking face','🤔']].map(([label, emoji]) => <button key={label} aria-label={label} onClick={() => { onDraft(previous => (previous + emoji).slice(0,16000)); emojiRef.current.open = false; inputRef.current.focus(); }}><EmojiGlyph emoji={emoji} /></button>)}</div></details>
      <button className="composer-image" aria-label="Attach image" title="Attach image" disabled={Boolean(action) || networkPaused || !hasMailbox} onClick={() => void attach()}><NavIcon name="image" /></button>
      <button className="primary" aria-label={busy ? 'Sending message' : 'Send message'} disabled={busy || Boolean(action) || networkPaused || !hasMailbox || !draft.trim()} onClick={() => void send()}><NavIcon name="send" /></button></div>
    <small className="composer-help">{networkPaused ? <><i />Offline <span>·</span> Your draft stays here while Ocra is open.</> : !hasMailbox ? 'Start a verified live connection to send. Your draft stays here.' : 'Enter to send · Shift + Enter for a new line'}</small>
    <ComposerFormatting formatting={formatting} draft={draft} disabled={busy} />
  </section>;
}
