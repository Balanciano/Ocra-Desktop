import React, { useMemo, useRef, useState } from 'react'
import NavIcon from '../../../visuals/NavIcon.jsx';
import EmojiGlyph from '../../../visuals/EmojiGlyph.jsx';
import { useAutoSizingTextarea } from '../../../autoSizingTextarea.js';
import { ConversationAttachmentsButton, ConversationFindBar, ConversationFindButton, ConversationPin, ConversationPinsButton, useConversationFind } from './ConversationFind.jsx';
import { JumpToLatest, useConversationScroll } from './ConversationScroll.jsx';
import { DayDivider, MessageTime } from './MessageTime.jsx';
import { ComposerFormatting, useComposerFormatting } from './ComposerFormatting.jsx';
import CopyMessage from './CopyMessage.jsx';

export default function ChatView({ scope }) {
  const {
    EmojiPane,
    Empty,
    FileMessage,
    MAX_CHAT_CODE_UNITS,
    MarkdownLite,
    acceptFile,
    beginEdit,
    chatMessages,
    chooseEmoji,
    chooseFile,
    defender,
    deleteFileEverywhere,
    deleteMessageEverywhere,
    draft,
    editingId,
    emojiOpen,
    messages,
    onDraftChange,
    pauseTransfer,
    peerLabel,
    peerTyping,
    prefs,
    react,
    recording,
    searchScope,
    ready,
    rejectFile,
    replyingTo,
    scanTransfer,
    sendMessage,
    setDestructiveConfirm,
    setDraft,
    setEditingId,
    setEmojiOpen,
    setReactionTarget,
    setReplyingTo,
    setTab,
    settings,
    startVoiceRecording,
    transferMap,
    visibleEmojiForReaction,
  } = scope
  const messagesById = useMemo(() => new Map(messages.map(message => [message.id, message])), [messages]);
  const sendPending = useRef(false);
  const [sending, setSending] = useState(false);
  const inputRef = useRef(null);
  const formatting = useComposerFormatting(inputRef, draft, onDraftChange, MAX_CHAT_CODE_UNITS, searchScope);
  const search = useConversationFind(chatMessages, searchScope);
  const scroll = useConversationScroll(chatMessages, searchScope, search);
  useAutoSizingTextarea(inputRef, draft);
  const submitMessage = async () => {
    if (sendPending.current || !ready || !draft.trim()) return;
    sendPending.current = true; setSending(true);
    try { await sendMessage(); } finally { sendPending.current = false; setSending(false); }
  };
  return <section className="chat-shell">
      <div className="chat-management">
        <span>Encrypted volatile history</span>
        <div>
          <ConversationFindButton search={search} />
          <ConversationAttachmentsButton search={search} />
          <ConversationPinsButton search={search} />
          <button onClick={() => setDestructiveConfirm('messages')}>
            Delete all messages
          </button>
          <button onClick={() => setDestructiveConfirm('files')}>
            Delete all files
          </button>
          <button
            className="danger"
            onClick={() => setDestructiveConfirm('all')}
          >
            Delete both
          </button>
        </div>
      </div>
      <ConversationFindBar search={search} live />
      <div ref={search.listRef} onScroll={scroll.updatePosition} className="message-list" role="log" aria-label="Conversation messages" aria-live="polite" aria-relevant="additions text" tabIndex={0}>
        {chatMessages.length ? (
          chatMessages.map((message, index) => {
            const outgoing = message.direction === 'outgoing';
            const replied = message.replyTo
              ? messagesById.get(message.replyTo)
              : null;
            return (
              <React.Fragment key={message.id}>
              <DayDivider value={message.sentAt} previous={chatMessages[index - 1]?.sentAt} />
              <article id={`message-${message.id}`} tabIndex={-1}
                className={`message ${outgoing ? 'outgoing' : ''}${search.activeId === message.id ? ' conversation-find-match' : ''}`}
              >
                <div className="avatar">
                  {outgoing
                    ? (settings.displayName || 'Y')[0].toUpperCase()
                    : peerLabel[0].toUpperCase()}
                </div>
                <div className="message-body">
                  <header>
                    <strong>
                      {outgoing ? settings.displayName || 'You' : peerLabel}
                    </strong>
                    <MessageTime value={message.sentAt} />
                    {message.editedAt && <em>edited</em>}
                    <span className="receipt">
                      {outgoing
                        ? message.receipt === 'read'
                          ? 'Read'
                          : message.receipt === 'delivered'
                            ? 'Delivered'
                            : 'Sent'
                        : ''}
                    </span>
                  </header>
                  {replied && (
                    <button
                      className="reply-preview"
                      onClick={() => {
                        const target = document.getElementById(`message-${replied.id}`);
                        target?.scrollIntoView({ block: 'center' });
                        target?.focus({ preventScroll: true });
                      }}
                    >
                      <b>
                        <NavIcon name="reply" />{' '}
                        {replied.direction === 'outgoing' ? 'You' : peerLabel}
                      </b>
                      <span>{replied.text?.slice(0, 120) || replied.name}</span>
                    </button>
                  )}
                  {message.replyTo && !replied && <small className="reply-unavailable">Original message unavailable</small>}
                  <div id={`msg-${message.id}`}>
                    {message.kind === 'fileOffer' ? (
                      <FileMessage
                        message={message}
                        transfer={transferMap.get(message.transferId)}
                        onAccept={acceptFile}
                        onReject={rejectFile}
                        onPause={pauseTransfer}
                        onOpen={(item) => window.gpq.showItem(item.path)}
                        onViewFiles={() => setTab('files')}
                        onScan={scanTransfer}
                        defenderAvailable={defender.available}
                      />
                    ) : (
                      <MarkdownLite text={message.text} />
                    )}
                  </div>
                  {message.reactions && (
                    <div className="reactions">
                      {Object.entries(message.reactions).map(
                        ([emoji, counts]) => (
                          <button
                            key={emoji}
                            onClick={() =>
                              void react(
                                message.id,
                                emoji,
                                !(counts.outgoing > 0),
                              )
                            }
                          >
                            <EmojiGlyph emoji={emoji} />{' '}
                            {Number(counts.incoming || 0) +
                              Number(counts.outgoing || 0)}
                          </button>
                        ),
                      )}
                    </div>
                  )}
                </div>
                <div className="message-actions" role="toolbar" aria-label="Message actions">
                  <ConversationPin search={search} id={message.id} />
                  <CopyMessage text={message.text || message.name} />
                  <button
                    type="button"
                    title="Reply"
                    aria-label="Reply"
                    onClick={() => {
                      setReplyingTo(message);
                      inputRef.current?.focus();
                    }}
                    disabled={Boolean(editingId) || !ready || sending}
                  >
                    <NavIcon name="reply" />
                  </button>
                  <button
                    type="button"
                    title="React"
                    aria-label="React"
                    onClick={() => setReactionTarget(message.id)}
                  >
                    <NavIcon name="smile" />
                  </button>
                  {outgoing &&
                    message.kind !== 'fileOffer' &&
                    !message.historyOnly && (
                      <button
                        type="button"
                        title="Edit"
                        aria-label="Edit"
                        onClick={() => beginEdit(message)}
                      >
                        <NavIcon name="edit" />
                      </button>
                    )}
                  <button
                    type="button"
                    className="danger-text"
                    title={message.kind === 'fileOffer' ? 'Delete file everywhere' : 'Delete everywhere'}
                    aria-label={message.kind === 'fileOffer' ? 'Delete file everywhere' : 'Delete everywhere'}
                    onClick={() =>
                      message.kind === 'fileOffer'
                        ? void deleteFileEverywhere(message)
                        : void deleteMessageEverywhere(message.id)
                    }
                  >
                    ⌫
                  </button>
                </div>
              </article>
              </React.Fragment>
            );
          })
        ) : (
          <Empty
            icon="chat"
            title="Start the conversation"
            detail="Messages exist only in this live workspace unless a participant saves or records them."
          />
        )}
        {peerTyping && (
          <div className="typing-indicator">
            <span />
            <span />
            <span />
            {peerLabel} is typing
          </div>
        )}
      </div>
      <JumpToLatest scroll={scroll} search={search} />
      <div className="composer-dock">
        {replyingTo && (
          <div className="composer-banner">
            <span>
              Replying to{' '}
              <b>
                {replyingTo.direction === 'outgoing' ? 'yourself' : peerLabel}
              </b>
            </span>
            <button aria-label="Cancel reply" onClick={() => { setReplyingTo(null); inputRef.current?.focus(); }}>×</button>
          </div>
        )}
        {editingId && (
          <div className="composer-banner">
            <span>Editing message</span>
            <button
              onClick={() => {
                setEditingId('');
                setDraft('');
              }}
            >
              ×
            </button>
          </div>
        )}
        {recording.active && (
          <div className="recording-banner">
            <i />
            Recording voice clip · {Math.floor(recording.elapsedMs / 1000)}s
          </div>
        )}
        {!ready && (
          <div className="composer-banner">
            <span>Encrypted session disconnected. Reconnect to send new messages.</span>
          </div>
        )}
        <div className="composer">
          <button onClick={chooseFile} title="Attach file" disabled={!ready}>
            <NavIcon name="attachment" />
          </button>
          <textarea
            ref={inputRef}
            rows={1}
            aria-label={`Message ${peerLabel}`}
            value={draft}
            maxLength={MAX_CHAT_CODE_UNITS}
            onChange={(event) => onDraftChange(event.target.value)}
            disabled={!ready || sending}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing || event.keyCode === 229) return;
              formatting.shortcut(event);
              if (event.defaultPrevented) return;
              if (event.key === 'ArrowUp' && !draft && !editingId && !replyingTo && !event.repeat && !event.shiftKey && !event.altKey && !event.ctrlKey && !event.metaKey) {
                const last = chatMessages.findLast(message => message.direction === 'outgoing' && message.kind !== 'fileOffer' && !message.historyOnly && message.text);
                if (last) {
                  event.preventDefault();
                  beginEdit(last);
                }
              } else if (event.key === 'Escape' && (editingId || replyingTo)) {
                event.preventDefault();
                if (editingId) {
                  setEditingId('');
                  setDraft('');
                }
                setReplyingTo(null);
              } else if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                void submitMessage();
              }
            }}
            placeholder={`Message ${peerLabel}`}
          />
          <button onClick={() => setEmojiOpen((value) => !value)} title="Emoji" disabled={!ready}>
            <NavIcon name="smile" />
          </button>
          <button
            className={recording.active ? 'recording' : ''}
            onClick={() => void startVoiceRecording()}
            title="Voice clip"
            disabled={!ready}
          >
            <NavIcon name="microphone" />
          </button>
          <button
            className="send"
            aria-label={sending ? 'Sending message' : 'Send message'}
            onClick={() => void submitMessage()}
            disabled={!ready || !draft.trim() || sending}
          >
            <NavIcon name="send" />
          </button>
        </div>
        <ComposerFormatting formatting={formatting} draft={draft} disabled={!ready || sending} />
        {emojiOpen && (
          <EmojiPane
            prefs={prefs}
            onPick={chooseEmoji}
            onClose={() => setEmojiOpen(false)}
          />
        )}
      </div>
      {visibleEmojiForReaction}
    </section>
}
