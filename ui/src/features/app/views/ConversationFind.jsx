import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { MessageTime } from './MessageTime.jsx';

const PAGE_SIZE = 20;

function isAttachment(message) {
  return message.kind === 'file' || message.kind === 'fileOffer';
}

function matchesAttachmentType(message, type) {
  if (type === 'any') return true;
  if (!isAttachment(message)) return false;
  const mime = message.mime?.toLowerCase();
  if (type === 'media') {
    return message.transferKind === 'voice' || /^(image|video|audio)\//.test(mime || '') ||
      /\.(?:png|jpe?g|gif|webp|bmp|avif|heic|mp4|webm|mov|mkv|mp3|wav|ogg|opus|flac|m4a)$/i.test(message.name || '');
  }
  return /\.(?:pdf|txt|md|csv|rtf|docx?|odt|xlsx?|ods|pptx?|odp)$/i.test(message.name || '');
}

export function useConversationFind(messages, scope) {
  const [stored, setStored] = useState(null);
  const { open = false, query = '', selected = '', category = 'all', sender = 'any', day = '', fileType = 'any', showResults = false } = stored && stored.scope === scope ? stored : {};
  const [pinState, setPinState] = useState(null);
  const pins = pinState?.scope === scope ? pinState.ids : undefined;
  useEffect(() => {
    setPinState(previous => {
      if (!previous || previous.scope !== scope) return null;
      const present = new Set(messages.map(message => message.id));
      const ids = new Set([...previous.ids].filter(id => present.has(id)));
      return ids.size === previous.ids.size ? previous : { scope, ids };
    });
  }, [scope, messages]);
  const togglePin = id => setPinState(previous => {
    const ids = new Set(previous?.scope === scope ? previous.ids : []);
    if (ids.has(id)) ids.delete(id);
    else ids.add(id);
    return { scope, ids };
  });
  const listRef = useRef(null);
  const inputRef = useRef(null);
  const buttonRef = useRef(null);
  const term = query.trim().normalize('NFC').toLowerCase();
  const hasAttachments = useMemo(() => messages.some(isAttachment), [messages]);
  const hasFilters = Boolean(day || term || category !== 'all' || sender !== 'any' || fileType !== 'any');
  const matches = useMemo(() => {
    if (!hasFilters) return [];
    const localDay = day && new Date(day + 'T00:00:00').toDateString();
    return messages.filter(message => {
      if (day && (message.sentAt == null || new Date(message.sentAt).toDateString() !== localDay)) return false;
      const file = isAttachment(message);
      if (sender !== 'any' && sender !== (message.direction === 'outgoing' ? 'outgoing' : 'incoming')) return false;
      if (category === 'pinned' && !pins?.has(message.id)) return false;
      if ((category === 'files' && !file) || (category === 'messages' && file)) return false;
      if (category === 'replies' && !message.replyTo) return false;
      if (category === 'edited' && !message.editedAt) return false;
      if (category === 'links' && !/\bhttps?:\/\/\S+/i.test(message.text || '')) return false;
      if (!matchesAttachmentType(message, fileType)) return false;
      return !term || [message.text, message.name].some(value =>
        typeof value === 'string' && value.normalize('NFC').toLowerCase().includes(term));
    });
  }, [category, day, fileType, hasFilters, messages, pins, sender, term]);
  const selectedIndex = matches.findIndex(message => message.id === selected);
  const index = selectedIndex === -1 ? matches.length - 1 : selectedIndex;
  const active = open ? matches[index] : undefined;
  const activeId = active?.id;
  const copyValue = active?.text || active?.name || '';

  const show = useCallback(() => {
    setStored(previous => previous && previous.scope === scope && previous.open ? previous : { scope, open: true });
    inputRef.current?.select();
  }, [scope]);
  const close = () => {
    setStored(null);
    buttonRef.current?.focus();
  };
  const update = fields => setStored({ scope, open: true, query, category, sender, day, fileType, showResults, ...fields });
  const change = query => update({ query });
  const changeCategory = category => update({ category, fileType: 'any' });
  const changeSender = sender => update({ sender });
  const changeDay = day => update({ day });
  const changeFileType = fileType => update({ fileType });
  const scrollToMatch = useCallback(() => {
    listRef.current?.querySelector('.conversation-find-match')?.scrollIntoView({ block: 'center' });
  }, []);
  const selectMatch = position => {
    const match = matches[position];
    if (!match) return;
    if (match.id === activeId) scrollToMatch();
    else update({ selected: match.id });
  };
  const toggleResults = () => update({ selected, showResults: !showResults });
  const clear = () => {
    setStored({ scope, open: true, showResults });
    inputRef.current?.focus();
  };
  const showPins = () => setStored({ scope, open: true, category: 'pinned' });
  const showAttachments = () => {
    setStored({ scope, open: true, category: 'files', showResults: true });
    inputRef.current?.focus();
  };
  const move = offset => {
    if (!matches.length) return;
    selectMatch((index + offset + matches.length) % matches.length);
  };
  useEffect(() => {
    setStored(previous => previous && previous.scope !== scope ? null : previous);
    const shortcut = event => {
      if (event.defaultPrevented || event.isComposing || (!event.ctrlKey && !event.metaKey) ||
          event.altKey || event.shiftKey || event.key.toLowerCase() !== 'f' ||
          document.querySelector('[role="dialog"]') || !listRef.current?.getClientRects().length) return;
      event.preventDefault();
      show();
    };
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, [show]);
  useEffect(() => {
    if (open) inputRef.current?.focus();
  }, [open, scope]);
  useEffect(() => {
    if (activeId) scrollToMatch();
  }, [activeId, scrollToMatch]);

  return { open, query, category, sender, day, fileType, hasFilters, hasAttachments, pins, togglePin, index, matches, activeId, copyValue, listRef, inputRef, buttonRef, show, showPins, showAttachments, close, clear, change, changeCategory, changeSender, changeDay, changeFileType, move, selectMatch, toggleResults, showResults };
}

export function ConversationPin({ search, id }) {
  const pinned = Boolean(search.pins?.has(id));
  return <button type="button" aria-label="Pin for this view" title={pinned ? 'Remove private pin' : 'Pin privately while this conversation is open'} aria-pressed={pinned} onClick={() => search.togglePin(id)}>{pinned ? 'Pinned' : 'Pin'}</button>;
}

export function ConversationFindButton({ search }) {
  return <button type="button" ref={search.buttonRef} onClick={search.open ? search.close : search.show}
    aria-expanded={search.open} title="Find in conversation (Ctrl+F)">Find messages</button>;
}

export function ConversationPinsButton({ search }) {
  if (!search.pins?.size) return null;
  return <button type="button" onClick={search.showPins}>Private pins ({search.pins.size})</button>;
}

export function ConversationAttachmentsButton({ search }) {
  if (!search.hasAttachments) return null;
  return <button type="button" onClick={search.showAttachments}>Attachments</button>;
}

function ConversationResults({ search }) {
  const resultListRef = useRef(null);
  const page = Math.floor(search.index / PAGE_SIZE);
  useEffect(() => {
    if (resultListRef.current) resultListRef.current.scrollTop = 0;
  }, [page]);
  if (!search.showResults || !search.matches.length) return null;
  const start = page * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, search.matches.length);
  return <div className="conversation-results" aria-label="Message search results" role="region">
    <ol ref={resultListRef}>
      {search.matches.slice(start, end).map((message, offset) => {
        const text = message.text || message.name || (isAttachment(message) ? 'Attachment' : 'Message');
        const summary = message.text?.includes('||') ? 'Message with spoiler' : text.slice(0, 150);
        return <li key={message.id}>
          <button type="button" aria-current={search.activeId === message.id ? 'true' : undefined}
            onClick={() => search.selectMatch(start + offset)}>
            <span className="conversation-result-meta">
              {message.direction === 'outgoing' ? 'From me' : 'From others'} <MessageTime value={message.sentAt} />
            </span>
            <span className="conversation-result-preview" dir="auto">{summary}</span>
          </button>
        </li>;
      })}
    </ol>
    {search.matches.length > PAGE_SIZE && <div className="conversation-result-pages">
      <button type="button" disabled={!start} onClick={() => search.selectMatch(start - PAGE_SIZE)}>Previous page</button>
      <span>{start + 1}–{end} of {search.matches.length}</span>
      <button type="button" disabled={end === search.matches.length} onClick={() => search.selectMatch(end)}>Next page</button>
    </div>}
  </div>;
}

export function ConversationFindBar({ search, live = false }) {
  const [copyStatus, setCopyStatus] = useState('');
  useEffect(() => setCopyStatus(''), [search.activeId, search.open]);
  const copyResult = async () => {
    try {
      await window.gpq.copyText(search.copyValue);
      setCopyStatus('Copied result');
    } catch {
      setCopyStatus('Clipboard unavailable');
    }
  };
  if (!search.open) return null;
  return <div className="conversation-find" role="search" aria-label="Find in conversation"
    onKeyDown={event => {
      if (event.key !== 'Escape' || event.nativeEvent.isComposing) return;
      event.preventDefault();
      event.stopPropagation();
      search.close();
    }}>
    <input type="text" aria-label="Search messages and file names" placeholder="Search messages" maxLength={180}
      ref={search.inputRef} value={search.query} onChange={event => search.change(event.target.value)}
      onKeyDown={event => {
        if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
        event.preventDefault();
        search.move(event.shiftKey ? -1 : 1);
      }} />
    <select aria-label="Search category" value={search.category} onChange={event => search.changeCategory(event.target.value)}>
      <option value="all">All</option>
      <option value="messages">Messages</option>
      <option value="files">Files</option>
      <option value="links">Links</option>
      <option value="pinned">Private pins</option>
      {live && <option value="replies">Replies</option>}
      {live && <option value="edited">Edited messages</option>}
    </select>
    {search.category === 'files' && <select aria-label="Attachment type" value={search.fileType} onChange={event => search.changeFileType(event.target.value)}>
      <option value="any">All attachments</option>
      <option value="media">Media</option>
      <option value="documents">Documents</option>
    </select>}
    <select aria-label="Filter by sender" value={search.sender} onChange={event => search.changeSender(event.target.value)}>
      <option value="any">Everyone</option><option value="outgoing">From me</option><option value="incoming">From others</option>
    </select>
    <input type="date" aria-label="Filter by date" title="Filter by local date" value={search.day} onChange={event => search.changeDay(event.target.value)} />
    {(search.query || search.hasFilters) &&
      <button type="button" onClick={search.clear}>Clear filters</button>}
    <span role="status">{search.hasFilters ? search.matches.length ? `${search.index + 1} of ${search.matches.length}` : 'No matches' : ''}</span>
    <button type="button" disabled={!search.matches.length} aria-label="Previous result" onClick={() => search.move(-1)}>↑</button>
    <button type="button" disabled={!search.matches.length} aria-label="Next result" onClick={() => search.move(1)}>↓</button>
    <button type="button" disabled={!search.copyValue} onClick={() => void copyResult()}>Copy result</button>
    {copyStatus && <span role="status">{copyStatus}</span>}
    {search.hasFilters && <button type="button" aria-pressed={search.showResults} onClick={search.toggleResults}>Result list</button>}
    <button type="button" aria-label="Close message search" onClick={search.close}>×</button>
    <ConversationResults search={search} />
  </div>;
}
