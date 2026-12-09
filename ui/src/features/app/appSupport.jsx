import { transferActivity } from '../../transferActivity.js';
import NavIcon from '../../visuals/NavIcon.jsx';
import EmojiGlyph from '../../visuals/EmojiGlyph.jsx';
import React, {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useId,
  useState,
} from 'react';
import { setEncryptedVideoCodecPreferences } from '../../encryptedVideoCodecs.js';
import { isMessageExpiredAt, isMessageVisibleAt } from '../../messageExpiry.js';
import {
  MAX_CHAT_CODE_UNITS,
  boundVisibleMessages,
  prepareChatText,
  sanitizeChatText,
} from '../../messageSafety.js';
import { MarkdownLite } from '../../markdownLite.jsx';
import { emojiAliasMap, emojiGroups, searchEmoji } from '../../emojiData.js';
import { isGroupCallMailboxEvent } from '../../groupMeshMedia.js';
import { AdaptiveGroupMediaController } from '../../adaptiveGroupMedia.js';
import { CURRENT_SECURITY_PROTOCOL_VERSION, groupEffectiveConversationPolicy, sanitizeConversationPolicy, strictestConversationPolicy } from '../../conversationPolicy.js';

export const navItems = [
  ['chat', 'Messages'],
  ['contacts', 'Connections'],
  ['groups', 'Groups'],
  ['files', 'Files'],
  ['links', 'Local Links'],
  ['diagnostics', 'Diagnostics'],
  ['privacy', 'Network privacy'],
  ['settings', 'Settings'],
  ['security', 'Security'],
];

export const rotationOptions = [1, 3, 6, 9, 12, 15, 18, 21, 24];
export const defaultPrefs = {
  audioinput: '',
  videoinput: '',
  audiooutput: '',
  outputVolume: 100,
  microphoneVolume: 100,
  pushToTalk: false,
  pushToTalkKey: 'Space',
  voiceActivation: false,
  voiceActivationThreshold: 24,
  voiceActivationHangoverMs: 650,
  callQuality: 'auto',
  groupMediaTransport: 'auto',
  mediaRelayUrls: [],
  screenQuality: 'auto',
  screenFrameRate: 30,
  screenCursor: 'motion',
  shareSystemAudio: false,
  preferHardwareMedia: true,
  videoCodec: 'auto',
  screenContentMode: 'detail',
  uploadLimitKbps: 0,
  downloadLimitKbps: 0,
  concurrentTransfers: 1,
  defenderMode: 'ask',
  theme: 'light',
  density: 'cozy',
  fontScale: 100,
  reducedMotion: false,
  highContrast: false,
  colorBlindMode: false,
  underlineLinks: true,
  readReceipts: true,
  typingIndicators: true,
  emojiSkinTone: 'default',
  recentEmoji: [],
  serviceProfiles: [],
  onboardingComplete: false,
  username: '',
  screenCaptureProtection: true,
  onionAddress: '',
  nostrRelays: [],
  magnetDht: '',
  trafficCamouflage: 'maximum',
  highPrivacyRecordBytes: 262144,
  highPrivacyIntervalMs: 100,
  highPrivacyGroupCalls: false,
  highPrivacyGroupEpochMs: 2000,
  highPrivacyGroupStopPaddingEpochs: 2,
  highPrivacyGroupRelayMode: 'one-relay',
  highPrivacyGroupBatchSlots: 8,
  highPrivacyGroupIdentifierEpochs: 4,
  highPrivacyMaxDeliveryDelayMs: 350,
  highPrivacyFilePaddingRecords: 8,
  highPrivacyStartPaddingRecords: 12,
  highPrivacyStopPaddingRecords: 12,
  networkMode: 'paused',
  torOnly: false,
  directNetworkConsent: false,
  torSocksHost: '127.1.0.1',
  torSocksPort: 9050,
  torControlHost: '127.1.0.1',
  torControlPort: 9051,
  torControlCookiePath: '',
  torBinaryPath: '',
  torRuntimeManaged: false,
  torRuntimeAutoStart: true,
  onionVirtualPort: 443,
  onionLocalPort: 17654,
  onionAutoStart: true,
  networkPrivacyContinuousTest: true,
  networkPrivacyTestIntervalSeconds: 300,
};

export function uuid() {
  return crypto.randomUUID();
}

export function normalizeUsername(value) {
  return String(value || '')
    .replace(/[^A-Za-z0-9._]/g, '')
    .slice(0, 20);
}

export function networkModeOf(value) {
  if (['tor', 'paused', 'direct'].includes(value?.networkMode))
    return value.networkMode;
  if (value?.torOnly) return 'tor';
  if (value?.directNetworkConsent) return 'direct';
  return 'paused';
}

export function isLoopbackTarget(value) {
  return ['127.0.0.1', '127.1.0.1', '::1', 'localhost'].includes(
    String(value || '')
      .trim()
      .toLowerCase(),
  );
}

export function contactDisplay(contact) {
  return contact?.nickname || contact?.username || 'Saved connection';
}

export function safeContactLinkPayload(contact) {
  const payload = { v: 2, endpoints: contact?.endpoints || {} };
  return `gpqcontact:${btoa(
    unescape(encodeURIComponent(JSON.stringify(payload))),
  )
    .replace(/=+$/, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')}`;
}

export function parseContactLink(value) {
  const text = String(value || '').trim();
  if (!text.startsWith('gpqcontact:'))
    throw new Error('This is not a Ocra contact card');
  const encoded = text
    .slice('gpqcontact:'.length)
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const padded = encoded + '='.repeat((4 - (encoded.length % 4)) % 4);
  const parsed = JSON.parse(decodeURIComponent(escape(atob(padded))));
  return {
    username: normalizeUsername(parsed?.username),
    endpoints: parsed?.endpoints || {},
  };
}

export function mergeHistoryItems(...groups) {
  const merged = new Map();
  for (const group of groups) {
    for (const item of Array.isArray(group) ? group : []) {
      if (!item?.id || !['message', 'fileOffer'].includes(item.kind)) continue;
      const existing = merged.get(item.id);
      if (
        !existing ||
        String(existing.editedAt || existing.sentAt || '').localeCompare(
          String(item.editedAt || item.sentAt || ''),
        ) <= 0
      )
        merged.set(item.id, item);
    }
  }
  return boundVisibleMessages(
    [...merged.values()].sort((left, right) =>
      String(left.sentAt || '').localeCompare(String(right.sentAt || '')),
    ),
  );
}

export function governanceApprovalThreshold(group, action, payload = {}) {
  const members = (group?.members || []).filter((member) => member.approved && member.fingerprint);
  if (!members.length) return 1;
  if (action === 'remove_member') {
    const eligible = members.filter((member) => member.fingerprint !== payload.fingerprint).length;
    return Math.max(1, Math.ceil((eligible * 2) / 3));
  }
  if (action === 'delete_group') return Math.max(1, Math.ceil(members.length * 0.75));
  return Math.max(1, Math.ceil((members.length * 2) / 3));
}

export function governanceActionLabel(action) {
  return ({
    add_member: 'Add member',
    remove_member: 'Remove member',
    rotate_keys: 'Rotate group keys',
    update_route: 'Update member route',
    rename_group: 'Rename group',
    update_media_relays: 'Update scalable media relays',
    update_security_policy: 'Update group security policy',
    update_member_security_policy: 'Update participant security policy',
    delete_group: 'Delete group',
  })[action] || 'Group change';
}

export function applyMailboxEvents(current, incoming, localFingerprint = '') {
  const values = new Map(
    (Array.isArray(current) ? current : [])
      .filter((item) => item?.id)
      .map((item) => [item.id, item]),
  );
  for (const raw of Array.isArray(incoming) ? incoming : []) {
    if (!raw?.id) continue;
    if (
      ['group_key', 'group_key_ack', 'group_removed', 'group_bootstrap_announce', 'group_governance_proposal', 'group_governance_vote', 'group_governance_commit'].includes(raw.kind) ||
      isGroupCallMailboxEvent(raw)
    )
      continue;
    if (raw.kind === 'delete') {
      values.delete(raw.targetId);
      values.set(raw.id, {
        ...raw,
        direction:
          raw.senderFingerprint === localFingerprint ? 'outgoing' : 'incoming',
      });
      continue;
    }
    if (raw.kind === 'receipt') {
      const target = values.get(raw.targetId);
      if (target) values.set(raw.targetId, { ...target, receipt: raw.status });
      continue;
    }
    values.set(raw.id, {
      ...raw,
      direction:
        raw.direction ||
        (raw.senderFingerprint === localFingerprint ? 'outgoing' : 'incoming'),
    });
  }
  return [...values.values()]
    .filter((item) => isMessageVisibleAt(item.expiresAt))
    .sort((left, right) => Number(left.sentAt || 0) - Number(right.sentAt || 0))
    .slice(-500);
}

export async function eraseMailboxFilesRemovedByEvents(current, incoming) {
  const now = Date.now();
  const targets = new Set(
    (Array.isArray(incoming) ? incoming : [])
      .filter((item) => item?.kind === 'delete' && item.targetId)
      .map((item) => item.targetId),
  );
  const paths = [
    ...new Set(
      (Array.isArray(current) ? current : [])
        .filter(
          (item) =>
            item?.kind === 'file' &&
            item.path &&
            (targets.has(item.id) || isMessageExpiredAt(item.expiresAt, now)),
        )
        .map((item) => item.path),
    ),
  ];
  if (paths.length) await window.gpq.deleteManagedFiles(paths);
}

export function historySnapshotPayload(values) {
  return values
    .slice(-500)
    .filter((item) => ['message', 'fileOffer'].includes(item.kind))
    .map((item) =>
      item.kind === 'fileOffer'
        ? {
            kind: 'fileOffer',
            id: item.id,
            transferId: item.transferId,
            name: item.name,
            size: String(item.size || 0),
            sentAt: item.sentAt,
            authoredBySender: item.direction === 'outgoing',
          }
        : {
            kind: 'message',
            id: item.id,
            text: item.text,
            sentAt: item.sentAt,
            replyTo: item.replyTo || '',
            editedAt: item.editedAt || '',
            authoredBySender: item.direction === 'outgoing',
          },
    );
}

export function bytesBig(value) {
  try {
    return /^\d+$/.test(String(value || '')) ? BigInt(String(value)) : 0n;
  } catch {
    return 0n;
  }
}

export function formatBytes(value) {
  const bytes = bytesBig(value);
  if (bytes <= 0n) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  let unit = 0;
  let divisor = 1n;
  while (unit < units.length - 1 && bytes >= divisor * 1024n) {
    divisor *= 1024n;
    unit += 1;
  }
  const whole = bytes / divisor;
  const decimal =
    unit && whole < 100n ? ((bytes % divisor) * 10n) / divisor : 0n;
  return `${whole}${unit && whole < 100n ? `.${decimal}` : ''} ${units[unit]}`;
}

export function exactBytes(value) {
  return `${bytesBig(value).toLocaleString()} bytes`;
}

export function formatBits(value) {
  const bits = Number(value || 0);
  if (!Number.isFinite(bits) || bits <= 0) return '0 bit/s';
  if (bits < 1000) return `${bits.toFixed(0)} bit/s`;
  if (bits < 1e6) return `${(bits / 1e3).toFixed(1)} Kbit/s`;
  if (bits < 1e9) return `${(bits / 1e6).toFixed(1)} Mbit/s`;
  return `${(bits / 1e9).toFixed(2)} Gbit/s`;
}

export function formatTime(value) {
  const date = new Date(value || Date.now());
  return Number.isNaN(date.getTime())
    ? ''
    : date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

export function percent(completed, total) {
  const a = Number(completed || 0);
  const b = Number(total || 0);
  return b > 0 ? Math.min(100, Math.max(0, (a / b) * 100)) : 0;
}

export function timeRemaining(ms) {
  const amount = Math.max(0, Number(ms || 0));
  const minutes = Math.ceil(amount / 60000);
  if (!minutes) return 'now';
  if (minutes < 60) return `${minutes}m`;
  return `${Math.ceil(minutes / 60)}h`;
}

export function Modal({ title, children, onClose, wide = false, className = '' }) {
  const dialogRef = useRef(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const titleId = useId();
  useEffect(() => {
    const dialog = dialogRef.current;
    const previous = document.activeElement;
    const focusable = () => [...dialog.querySelectorAll('button,input,select,textarea,a[href],[tabindex="0"]')].filter(element => !element.disabled && element.getClientRects().length);
    (focusable()[0] || dialog).focus();
    const keydown = event => {
      if ([...document.querySelectorAll('[aria-modal="true"]')].at(-1) !== dialog) return;
      if (event.key === 'Escape' && closeRef.current) { event.preventDefault(); event.stopPropagation(); closeRef.current(); }
      if (event.key === 'Tab') {
        const elements = focusable();
        const first = elements[0] || dialog, last = elements.at(-1) || dialog;
        if (event.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) { event.preventDefault(); first.focus(); }
      }
    };
    document.addEventListener('keydown', keydown, true);
    return () => { document.removeEventListener('keydown', keydown, true); if (previous?.isConnected) previous.focus(); };
  }, []);
  return (
    <div className="modal-layer">
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} className={`modal ${wide ? 'wide' : ''} ${className}`}>
        <header>
          <h2 id={titleId}>{title}</h2>
          {onClose && (
            <button
              className="icon-button"
              onClick={onClose}
              aria-label="Close"
            >
              ×
            </button>
          )}
        </header>
        {children}
      </div>
    </div>
  );
}

export function Toasts({ values }) {
  return (
    <div className="toast-stack" role="status" aria-live="polite" aria-atomic="true">
      {values.map((item) => (
        <div key={item.id} className={`toast ${item.tone}`}>
          {item.message}
        </div>
      ))}
    </div>
  );
}

export function Field({ label, hint, children }) {
  const hintId = useId();
  const controls = React.Children.map(children, child => React.isValidElement(child) && ['input', 'textarea', 'select'].includes(child.type) ? React.cloneElement(child, { 'aria-describedby': [child.props['aria-describedby'], hint && hintId].filter(Boolean).join(' ') || undefined }) : child);
  return (
    <label className="field">
      <span>{label}</span>
      {controls}
      {hint && <small id={hintId}>{hint}</small>}
    </label>
  );
}

export function Toggle({ checked, onChange, label, hint, disabled = false }) {
  const hintId = useId();
  return (
    <label className={`toggle-row${disabled ? ' disabled' : ''}`}>
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        aria-label={label}
        aria-describedby={hint ? hintId : undefined}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span className="toggle-ui" aria-hidden="true" />
      <span>
        <strong>{label}</strong>
        {hint && <small id={hintId}>{hint}</small>}
      </span>
    </label>
  );
}

export function SecurityPolicyEditor({ value, onChange, title = 'Conversation security policy', effective = null }) {
  const policy = sanitizeConversationPolicy(value || {});
  const update = (patch) => onChange(sanitizeConversationPolicy({ ...policy, ...patch }));
  return (
    <section className="conversation-policy-editor">
      <div className="conversation-policy-heading">
        <div>
          <span>ENFORCED POLICY</span>
          <h3>{title}</h3>
        </div>
        {effective && <strong>Strictest participant policy active</strong>}
      </div>
      <Field label="Transport requirement">
        <select value={policy.transportPolicy} onChange={(event) => update({ transportPolicy: event.target.value })}>
          <option value="tor-only">Tor only</option>
          <option value="onion-mailbox">Onion preferred, encrypted mailbox fallback</option>
          <option value="direct-allowed">Direct connections allowed</option>
        </select>
      </Field>
      <Toggle checked={policy.filesAllowed} onChange={(checked) => update({ filesAllowed: checked })} label="Files allowed" hint="When disabled, offers and accepts are blocked before transfer setup." />
      <Field label="Maximum accepted file size" hint="Zero means unlimited. The smallest nonzero participant limit controls groups.">
        <input type="number" min="0" max="1099511627776" step="1048576" value={policy.maximumFileBytes} onChange={(event) => update({ maximumFileBytes: Number(event.target.value) })} />
      </Field>
      <Toggle checked={policy.callsAllowed} onChange={(checked) => update({ callsAllowed: checked })} label="Calls allowed" hint="Applies to voice, video, and screen sharing." />
      <Field label="Screenshot and capture policy">
        <select value={policy.capturePolicy} onChange={(event) => update({ capturePolicy: event.target.value })}>
          <option value="none">No conversation-specific requirement</option>
          <option value="discouraged">Screenshots discouraged</option>
          <option value="required">Capture exclusion required</option>
        </select>
      </Field>
      <Toggle checked={policy.autoDeleteAfterSession} onChange={(checked) => update({ autoDeleteAfterSession: checked })} label="Delete volatile session data when the session ends" hint="Clears messages, file cards, temporary received media, and in-memory mailbox views for this conversation." />
      <Toggle checked={policy.requireVerifiedIdentity} onChange={(checked) => update({ requireVerifiedIdentity: checked })} label="Require a safety-verified identity" />
      <Field label="Minimum protocol version" hint={`This client advertises ${CURRENT_SECURITY_PROTOCOL_VERSION}.`}>
        <input type="number" min="0" max="999999" value={policy.minimumProtocolVersion} onChange={(event) => update({ minimumProtocolVersion: Number(event.target.value) })} />
      </Field>
      {effective && (
        <div className="policy-effective-summary">
          <span>{effective.transportPolicy}</span>
          <span>{effective.filesAllowed ? 'files allowed' : 'files blocked'}</span>
          <span>{effective.callsAllowed ? 'calls allowed' : 'calls blocked'}</span>
          <span>capture {effective.capturePolicy}</span>
          <span>protocol ≥ {effective.minimumProtocolVersion || 'any'}</span>
        </div>
      )}
    </section>
  );
}

export function Empty({ icon, title, detail }) {
  return (
    <div className="empty-state">
      <span className="empty-state-icon"><NavIcon name={icon} /></span>
      <strong>{title}</strong>
      <p>{detail}</p>
    </div>
  );
}

export function EmojiPane({ prefs, onPick, onClose }) {
  const [query, setQuery] = useState('');
  const [group, setGroup] = useState('recent');
  const entries = useMemo(() => {
    if (query)
      return searchEmoji(query, prefs.recentEmoji, prefs.emojiSkinTone);
    if (group === 'recent')
      return prefs.recentEmoji.map((emoji) => ({
        emoji,
        base: emoji,
        aliases: [],
      }));
    const selected = emojiGroups.find((item) => item.id === group);
    return (selected?.entries || []).map(([emoji, aliases]) => ({
      emoji,
      base: emoji,
      aliases,
    }));
  }, [group, prefs.emojiSkinTone, prefs.recentEmoji, query]);
  return (
    <div className="emoji-pane">
      <div className="emoji-search">
        <input
          autoFocus
          value={query}
          onChange={(event) => setQuery(event.target.value.slice(0, 64))}
          placeholder="Search emoji"
        />
        <button onClick={onClose}>×</button>
      </div>
      <div className="emoji-categories">
        {emojiGroups.map((item) => (
          <button
            key={item.id}
            className={group === item.id ? 'active' : ''}
            title={item.label}
            aria-label={item.label}
            onClick={() => {
              setGroup(item.id);
              setQuery('');
            }}
          >
            <NavIcon name={item.icon} />
          </button>
        ))}
      </div>
      <div className="emoji-grid">
        {entries.length ? (
          entries.map((item, index) => (
            <button
              title={item.aliases[0] ? `:${item.aliases[0]}:` : item.base}
              aria-label={item.aliases[0]?.replaceAll('_', ' ') || item.base}
              key={`${item.base}-${index}`}
              onClick={() => onPick(item.emoji)}
            >
              <EmojiGlyph emoji={item.emoji} />
            </button>
          ))
        ) : (
          <span className="emoji-none">No matching emoji</span>
        )}
      </div>
    </div>
  );
}

export function FileSafety({ item }) {
  return (
    <div className={`file-safety risk-${item.risk || 'unknown'}`}>
      <span>{item.detectedType || 'Unidentified file'}</span>
      {item.extension && <span>.{item.extension}</span>}
      {item.extensionMismatch && <b>Extension mismatch</b>}
      {item.risk === 'high' && <b>Active content</b>}
    </div>
  );
}

export function TransferCard({
  item,
  now = Date.now(),
  onPause,
  onRetry,
  onShow,
  onScan,
  defenderAvailable,
}) {
  const progress = percent(item.completed, item.total || item.size);
  const activity = transferActivity(item, now);
  return (
    <article className="transfer-card">
      <div
        className={`file-icon ${item.status === 'complete' ? 'complete' : item.status === 'failed' ? 'failed' : ''}`}
      >
        <NavIcon name={fileIcon(item.kind, item.mime)} />
      </div>
      <div className="transfer-main">
        <header>
          <strong title={item.fileName || item.name}>
            {item.fileName || item.name}
          </strong>
          <span>{item.sending ? 'Uploading' : 'Downloading'}</span>
        </header>
        <div className="transfer-meta">
          <span>{formatBytes(item.total || item.size)}</span>
          <span>{item.status || item.state}</span>
          <span role={activity ? 'status' : undefined}>{activity || formatBits(item.bitsPerSecond)}</span>
        </div>
        <div className="progress">
          <span style={{ width: `${progress}%` }} />
        </div>
        <small>{item.detail || item.error || `${progress.toFixed(1)}%`}</small>
        {item.sha256 && (
          <code className="hash" title={item.sha256}>
            SHA-256 {item.sha256.slice(0, 16)}…
          </code>
        )}
      </div>
      <div className="transfer-actions">
        {['active', 'transferring', 'paused', 'waiting'].includes(
          item.status || item.state,
        ) && (
          <button aria-label={item.paused ? 'Resume transfer' : 'Pause transfer'} title={item.paused ? 'Resume transfer' : 'Pause transfer'} onClick={() => onPause(item)}>
            <NavIcon name={item.paused ? 'play' : 'pause'} />
          </button>
        )}
        {(['failed', 'peer-mismatch'].includes(item.status) ||
          ['failed', 'peer-mismatch'].includes(item.state)) &&
          item.sending && <button aria-label="Retry transfer" title="Retry transfer" onClick={() => onRetry(item)}><NavIcon name="refresh" /></button>}
        {item.path && <button aria-label="Show file in folder" title="Show file in folder" onClick={() => onShow(item)}><NavIcon name="folderOpen" /></button>}
        {item.path && defenderAvailable && !item.sending && (
          <button aria-label="Scan file with Windows Defender" title="Scan file with Windows Defender" onClick={() => onScan(item)}><NavIcon name="security" /></button>
        )}
      </div>
    </article>
  );
}

function fileIcon(kind, mime) {
  if (kind === 'voice') return 'microphone';
  if (mime?.startsWith('video/')) return 'video';
  if (mime?.startsWith('image/')) return 'image';
  if (mime?.startsWith('audio/')) return 'headphones';
  return 'file';
}

export function FileMessage({
  message,
  transfer,
  onAccept,
  onReject,
  onPause,
  onOpen,
  onViewFiles,
  onScan,
  defenderAvailable,
}) {
  const status =
    transfer?.status || transfer?.state || message.status || 'offered';
  const progress = percent(
    transfer?.completed || 0,
    transfer?.total || message.size,
  );
  return (
    <div className="chat-file-card">
      <div className="chat-file-icon">
        <NavIcon name={fileIcon(message.transferKind, message.mime)} />
      </div>
      <div className="chat-file-copy">
        <strong>{message.name}</strong>
        <span>
          {formatBytes(message.size)} · {exactBytes(message.size)}
        </span>
        <FileSafety item={message} />
        {message.sha256 && (
          <code title={message.sha256}>
            SHA-256 {message.sha256.slice(0, 24)}…
          </code>
        )}
        {status !== 'offered' && (
          <>
            <div className="progress">
              <span style={{ width: `${progress}%` }} />
            </div>
            <small>{transfer?.detail || status}</small>
          </>
        )}
      </div>
      <div className="chat-file-actions">
        {message.direction === 'incoming' && status === 'offered' && (
          <>
            <button
              className="accept"
              onClick={() => onAccept(message)}
              title="Accept file"
            >
              Accept file
            </button>
            <button
              className="decline"
              onClick={() => onReject(message)}
              title="Decline file"
            >
              Decline
            </button>
          </>
        )}
        {['active', 'transferring', 'paused', 'waiting'].includes(status) && (
          <button aria-label={transfer?.paused ? 'Resume transfer' : 'Pause transfer'} onClick={() => onPause(transfer || message)}>
            <NavIcon name={transfer?.paused ? 'play' : 'pause'} />
          </button>
        )}
        {transfer?.path && <button aria-label="Show file in folder" onClick={() => onOpen(transfer)}><NavIcon name="folderOpen" /></button>}
        {transfer?.path && defenderAvailable && !transfer.sending && (
          <button aria-label="Scan file with Windows Defender" onClick={() => onScan(transfer)}><NavIcon name="security" /></button>
        )}
        <button onClick={onViewFiles} title="View on Files page">
          Files
        </button>
        {message.direction === 'outgoing' && status === 'offered' && (
          <span className="waiting-badge">Awaiting approval</span>
        )}
      </div>
    </div>
  );
}

export const defaultNetworkPrivacy = {
  version: 1,
  updatedAt: 0,
  networkMode: 'paused',
  activeTransport: 'paused',
  trafficThroughTor: false,
  udpEnabled: false,
  coverTrafficProfile: 'maximum',
  directExposureWarning: false,
  onionService: {
    configured: false,
    active: false,
    onionAddress: '',
    lastCheckedAt: 0,
    detail: 'Not checked',
  },
  relayReachability: [],
  dht: {
    enabled: false,
    available: false,
    latencyMs: 0,
    lastCheckedAt: 0,
    detail: 'Not checked',
  },
  chatRoute: {
    channel: 'chat',
    transport: 'paused',
    throughTor: false,
    peer: '',
    relay: '',
    latencyMs: 0,
    verifiedAt: 0,
    lastSuccessfulAt: 0,
    success: false,
    failoverReason: '',
  },
  mediaRoute: {
    channel: 'media',
    transport: 'paused',
    throughTor: false,
    peer: '',
    relay: '',
    latencyMs: 0,
    verifiedAt: 0,
    lastSuccessfulAt: 0,
    success: false,
    failoverReason: '',
  },
  leakTest: {
    running: false,
    status: 'never',
    policyCompliant: false,
    lastRunAt: 0,
    nextRunAt: 0,
    tcp: null,
    dns: null,
    udp: null,
    summary: 'Not run',
  },
  continuousLeakTest: true,
  intervalMs: 300000,
  routeHistory: [],
};

export function transportLabel(value) {
  const labels = {
    paused: 'Paused',
    onion: 'Tor onion',
    nostr: 'Nostr relay',
    dht: 'Magnet DHT',
    webrtc: 'Direct WebRTC',
    lan: 'LAN',
    'media-relay': 'Encrypted media relay',
    unknown: 'No verified route',
  };
  return labels[String(value || '').toLowerCase()] || 'No verified route';
}

export function privacyTime(value) {
  const timestamp = Number(value || 0);
  if (!timestamp) return 'Never';
  const elapsed = Math.max(0, Date.now() - timestamp);
  if (elapsed < 60000) return `${Math.max(1, Math.round(elapsed / 1000))}s ago`;
  if (elapsed < 3600000) return `${Math.round(elapsed / 60000)}m ago`;
  if (elapsed < 86400000) return `${Math.round(elapsed / 3600000)}h ago`;
  return new Date(timestamp).toLocaleString();
}

export function probeLabel(value) {
  if (!value) return 'Not run';
  if (value.status === 'reachable')
    return `${value.route === 'tor' ? 'Tor-routed' : 'Direct'} · ${value.latencyMs || 0} ms`;
  if (value.status === 'blocked') return 'Blocked before socket creation';
  return `${value.status || 'Failed'} · ${value.latencyMs || 0} ms`;
}

export function DiagnosticsView({
  diagnostics,
  webRtcStats,
  shellDiagnostics,
  mediaCrypto,
  hardwareMedia,
  onTest,
  onExport,
  onRestart,
}) {
  const entries = [
    ['Secure session', diagnostics.secure ? 'Active' : 'Inactive'],
    ['Data channel', diagnostics.dataChannelOpen ? 'Open' : 'Closed'],
    [
      'Round-trip time',
      diagnostics.rttMs
        ? `${diagnostics.rttMs} ms`
        : webRtcStats.rttMs
          ? `${webRtcStats.rttMs} ms`
          : 'Not measured',
    ],
    [
      'Packet loss',
      webRtcStats.packetLoss != null
        ? `${webRtcStats.packetLoss.toFixed(2)}%`
        : 'Not measured',
    ],
    [
      'Jitter',
      webRtcStats.jitterMs != null
        ? `${webRtcStats.jitterMs.toFixed(1)} ms`
        : 'Not measured',
    ],
    [
      'Call bitrate',
      webRtcStats.bitrate ? formatBits(webRtcStats.bitrate) : 'No active call',
    ],
    ['Route', webRtcStats.route || diagnostics.route || 'Direct/unknown'],
    ['Audio codec', webRtcStats.audioCodec || 'Not active'],
    ['Video codec', webRtcStats.videoCodec || 'Not active'],
    [
      'Media payload protection',
      mediaCrypto.active
        ? `${mediaCrypto.suite} · epoch ${mediaCrypto.epoch}`
        : mediaCrypto.supported || diagnostics.onionMedia === 'available'
          ? 'Ready; GPQ-Media/2 direct or GPQ-AEAD/3 onion'
          : 'Direct transforms unavailable; onion media requires an onion session',
    ],
    [
      'Onion media streams',
      diagnostics.onionMedia === 'available'
        ? `${diagnostics.onionMediaStreams || 0} active`
        : 'Unavailable on this transport',
    ],
    ['Media crypto errors', String(mediaCrypto.errors || 0)],
    [
      'Application cipher',
      diagnostics.crypto?.applicationCipher || 'GPQ-AEAD/3 pending',
    ],
    [
      'Native crypto fast path',
      diagnostics.crypto?.contextReuse
        ? `${diagnostics.crypto.provider || 'OpenSSL EVP'} · reusable contexts`
        : 'Not established',
    ],
    ['GPU compositing', hardwareMedia.gpuCompositing || 'Detecting'],
    [
      'Hardware video encode',
      hardwareMedia.hardwareVideoEncodeAvailable
        ? 'Available/preferred'
        : hardwareMedia.videoEncode || 'Unavailable or unknown',
    ],
    [
      'Hardware video decode',
      hardwareMedia.hardwareVideoDecodeAvailable
        ? 'Available/preferred'
        : hardwareMedia.videoDecode || 'Unavailable or unknown',
    ],
    [
      'Selected video codec',
      hardwareMedia.selectedCodec
        ? `${hardwareMedia.selectedCodec}${hardwareMedia.powerEfficient ? ' · power-efficient' : ''}`
        : 'Not negotiated',
    ],
    [
      'Encoder implementation',
      webRtcStats.encoderImplementation || 'Not active',
    ],
    [
      'Decoder implementation',
      webRtcStats.decoderImplementation || 'Not active',
    ],
    [
      'Key rotation',
      diagnostics.keyRotation?.hours
        ? `${diagnostics.keyRotation.hours} hours`
        : '1 hour',
    ],
    ['Backend restarts', String(shellDiagnostics.restartAttempts || 0)],
  ];
  return (
    <section className="page diagnostics-page">
      <div className="page-heading">
        <div>
          <span>CONNECTION HEALTH</span>
          <h1>Diagnostics</h1>
          <p>
            No chat text, keys, connection codes, peer addresses, or transferred
            data is included.
          </p>
        </div>
        <div className="heading-actions">
          <button onClick={onTest}>Run connection test</button>
          <button onClick={onExport}>Export diagnostics</button>
        </div>
      </div>
      <div className="diagnostic-grid">
        {entries.map(([label, value]) => (
          <article key={label}>
            <span>{label}</span>
            <strong>{value}</strong>
          </article>
        ))}
      </div>
      <div className="diagnostic-actions">
        <button onClick={onRestart}>Restart native backend</button>
        <p>
          Restarting the backend keeps the React window open. A fresh peer
          handshake is required afterward.
        </p>
      </div>
      <div className="event-log">
        <h3>Sanitized local events</h3>
        {(shellDiagnostics.events || [])
          .slice(-100)
          .reverse()
          .map((event, index) => (
            <div
              key={`${event.timestamp || event.at || event.time || ''}-${index}`}
            >
              <time>
                {formatTime(event.timestamp || event.at || event.time)}
              </time>
              <span>{event.kind || event.type || event.event || 'event'}</span>
            </div>
          ))}
      </div>
    </section>
  );
}

export function NetworkPrivacyView({
  value,
  onRefresh,
  onRunLeakTest,
  onConfigure,
}) {
  const privacy = { ...defaultNetworkPrivacy, ...(value || {}) };
  const leak = { ...defaultNetworkPrivacy.leakTest, ...(privacy.leakTest || {}) };
  const chat = { ...defaultNetworkPrivacy.chatRoute, ...(privacy.chatRoute || {}) };
  const media = { ...defaultNetworkPrivacy.mediaRoute, ...(privacy.mediaRoute || {}) };
  const onion = { ...defaultNetworkPrivacy.onionService, ...(privacy.onionService || {}) };
  const dht = { ...defaultNetworkPrivacy.dht, ...(privacy.dht || {}) };
  const relayRows = Array.isArray(privacy.relayReachability)
    ? privacy.relayReachability
    : [];
  const intervalSeconds = Math.max(
    60,
    Math.round(Number(privacy.intervalMs || 300000) / 1000),
  );
  const overview = [
    ['Active transport', transportLabel(privacy.activeTransport)],
    ['Network mode', String(privacy.networkMode || 'paused').toUpperCase()],
    ['Traffic leaves through Tor', privacy.trafficThroughTor ? 'Yes' : 'No'],
    ['UDP', privacy.udpEnabled ? 'Enabled' : 'Blocked'],
    ['Cover traffic', String(privacy.coverTrafficProfile || 'maximum')],
    [
      'Onion service',
      onion.active ? 'Active' : onion.configured ? 'Configured / offline' : 'Not configured',
    ],
    [
      'DHT',
      dht.enabled ? (dht.available ? 'Available' : 'Unavailable') : 'Disabled',
    ],
    [
      'Leak test',
      leak.running
        ? 'Running'
        : leak.status === 'passed'
          ? 'Passed'
          : leak.status === 'warning'
            ? 'Policy passed / network warning'
            : leak.status === 'failed'
              ? 'Failed'
              : 'Not run',
    ],
  ];
  const routeCards = [
    ['Chat route', chat],
    ['Media route', media],
  ];
  return (
    <section className="page network-privacy-page">
      <div className="page-heading">
        <div>
          <span>LIVE NETWORK POLICY</span>
          <h1>Network privacy dashboard</h1>
          <p>
            Live application routing, Tor status, relay health, DHT reachability,
            cover traffic, and policy-aware TCP, DNS, and UDP probes.
          </p>
        </div>
        <div className="heading-actions">
          <button onClick={onRefresh}>Refresh routes</button>
          <button
            className="primary"
            onClick={onRunLeakTest}
            disabled={Boolean(leak.running)}
          >
            {leak.running ? 'Testing…' : 'Run leak test'}
          </button>
        </div>
      </div>
      {privacy.directExposureWarning && (
        <div className="privacy-direct-warning" role="alert">
          <strong>Direct networking is exposing peer-facing connection metadata.</strong>
          <span>
            WebRTC, LAN, Mainline DHT, DNS, and UDP may reveal this device’s
            network address to peers, relays, resolvers, or the local network.
            Ocra cannot verify that an external VPN is active.
          </span>
        </div>
      )}
      <div className="diagnostic-grid privacy-overview-grid">
        {overview.map(([label, display]) => (
          <article key={label}>
            <span>{label}</span>
            <strong>{display}</strong>
          </article>
        ))}
      </div>
      <div className="privacy-route-grid">
        {routeCards.map(([label, route]) => (
          <article key={label} className={route.success ? 'healthy' : 'stale'}>
            <header>
              <div>
                <span>{label}</span>
                <strong>{transportLabel(route.transport)}</strong>
              </div>
              <b>{route.success ? 'VERIFIED' : 'NO ACTIVE ROUTE'}</b>
            </header>
            <dl>
              <div>
                <dt>Tor</dt>
                <dd>{route.throughTor ? 'Yes' : 'No'}</dd>
              </div>
              <div>
                <dt>Latency</dt>
                <dd>{route.latencyMs ? `${route.latencyMs} ms` : 'Not measured'}</dd>
              </div>
              <div>
                <dt>Last successful verification</dt>
                <dd>{privacyTime(route.lastSuccessfulAt || route.verifiedAt)}</dd>
              </div>
              <div>
                <dt>Peer</dt>
                <dd>{route.peer || 'Current secure peer'}</dd>
              </div>
              <div className="wide">
                <dt>Relay</dt>
                <dd>{route.relay || 'Not applicable'}</dd>
              </div>
              <div className="wide">
                <dt>Failover reason</dt>
                <dd>{route.failoverReason || 'No failover recorded'}</dd>
              </div>
            </dl>
          </article>
        ))}
      </div>
      <div className="privacy-two-column">
        <article className="privacy-panel">
          <header>
            <div>
              <span>ONION SERVICE</span>
              <h3>{onion.active ? 'Published' : 'Not active'}</h3>
            </div>
            <b className={onion.active ? 'ok' : 'muted'}>
              {onion.active ? 'ONLINE' : 'OFFLINE'}
            </b>
          </header>
          <p>{onion.detail}</p>
          <dl>
            <div>
              <dt>Address</dt>
              <dd>{onion.onionAddress || 'Not created'}</dd>
            </div>
            <div>
              <dt>Last checked</dt>
              <dd>{privacyTime(onion.lastCheckedAt)}</dd>
            </div>
          </dl>
        </article>
        <article className="privacy-panel">
          <header>
            <div>
              <span>MAINLINE DHT</span>
              <h3>{dht.available ? 'Reachable' : dht.enabled ? 'Unavailable' : 'Disabled'}</h3>
            </div>
            <b className={dht.available ? 'ok' : 'muted'}>
              {dht.available ? `${dht.latencyMs || 0} MS` : 'NO UDP ROUTE'}
            </b>
          </header>
          <p>{dht.detail}</p>
          <dl>
            <div>
              <dt>Last checked</dt>
              <dd>{privacyTime(dht.lastCheckedAt)}</dd>
            </div>
            <div>
              <dt>UDP policy</dt>
              <dd>{privacy.udpEnabled ? 'Allowed' : 'Blocked'}</dd>
            </div>
          </dl>
        </article>
      </div>
      <article className="privacy-panel relay-health-panel">
        <header>
          <div>
            <span>RELAY REACHABILITY</span>
            <h3>Nostr and encrypted media relays</h3>
          </div>
          <b>{relayRows.filter((item) => item.reachable).length}/{relayRows.length} READY</b>
        </header>
        {relayRows.length ? (
          <div className="privacy-relay-table">
            {relayRows.map((relay) => (
              <div key={`${relay.kind}-${relay.relay}`}>
                <i className={relay.reachable ? 'online' : 'offline'} />
                <span>{relay.kind === 'media' ? 'MEDIA' : 'NOSTR'}</span>
                <strong>{relay.relay}</strong>
                <small>{relay.reachable ? `${relay.latencyMs || 0} ms` : 'Unreachable'}</small>
                <small>{relay.throughTor ? 'Tor' : 'Direct'}</small>
                <small>{privacyTime(relay.lastCheckedAt)}</small>
              </div>
            ))}
          </div>
        ) : (
          <p>No Nostr or media relays are configured.</p>
        )}
      </article>
      <article className={`privacy-panel leak-test-panel ${leak.status || 'never'}`}>
        <header>
          <div>
            <span>CONTINUOUS LEAK TEST</span>
            <h3>{leak.summary}</h3>
          </div>
          <b>{String(leak.status || 'never').toUpperCase()}</b>
        </header>
        <div className="privacy-probe-grid">
          {[
            ['TCP', leak.tcp],
            ['DNS', leak.dns],
            ['UDP', leak.udp],
          ].map(([label, probe]) => (
            <div key={label}>
              <span>{label}</span>
              <strong>{probeLabel(probe)}</strong>
              <small>{probe?.detail || 'Not run'}</small>
            </div>
          ))}
        </div>
        <div className="privacy-monitor-controls">
          <Toggle
            checked={privacy.continuousLeakTest !== false}
            onChange={(enabled) =>
              onConfigure({ enabled, intervalSeconds })
            }
            label="Continuous policy probes"
            hint="Runs low-volume controlled probes at the selected interval. Tor mode never creates a direct UDP socket."
          />
          <Field label="Test interval">
            <select
              value={String(intervalSeconds)}
              onChange={(event) =>
                onConfigure({
                  enabled: privacy.continuousLeakTest !== false,
                  intervalSeconds: Number(event.target.value),
                })
              }
            >
              <option value="60">Every minute</option>
              <option value="300">Every 5 minutes</option>
              <option value="900">Every 15 minutes</option>
              <option value="3600">Every hour</option>
            </select>
          </Field>
          <div className="privacy-monitor-time">
            <span>Last run</span>
            <strong>{privacyTime(leak.lastRunAt)}</strong>
            <span>Next run</span>
            <strong>{leak.nextRunAt ? privacyTime(leak.nextRunAt) : 'Disabled'}</strong>
          </div>
        </div>
      </article>
      <article className="privacy-panel route-history-panel">
        <header>
          <div>
            <span>ROUTE HISTORY</span>
            <h3>Recent verified routes and failovers</h3>
          </div>
          <b>{(privacy.routeHistory || []).length} EVENTS</b>
        </header>
        <div className="privacy-history-list">
          {(privacy.routeHistory || [])
            .slice(-40)
            .reverse()
            .map((route, index) => (
              <div key={`${route.verifiedAt || 0}-${route.channel}-${index}`}>
                <time>{privacyTime(route.verifiedAt)}</time>
                <span>{String(route.channel || 'chat').toUpperCase()}</span>
                <strong>{transportLabel(route.transport)}</strong>
                <small>{route.latencyMs ? `${route.latencyMs} ms` : 'No latency'}</small>
                <small>{route.throughTor ? 'Tor' : 'Direct / local'}</small>
                <small>{route.failoverReason || (route.success ? 'Verified' : 'Unavailable')}</small>
              </div>
            ))}
          {!privacy.routeHistory?.length && <p>No route events recorded yet.</p>}
        </div>
      </article>
    </section>
  );
}

export function bytesToBase64(value) {
  const bytes =
    value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000)
    binary += String.fromCharCode(
      ...bytes.subarray(offset, Math.min(bytes.length, offset + 0x8000)),
    );
  return btoa(binary);
}

export function base64ToBytes(value) {
  const binary = atob(String(value || ''));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1)
    bytes[index] = binary.charCodeAt(index);
  return bytes;
}

export const ONION_AUDIO_MIME_CANDIDATES = [
  'audio/webm;codecs=opus',
  'audio/webm',
  'audio/ogg;codecs=opus',
];
export const ONION_VIDEO_AUDIO_MIME_CANDIDATES = [
  'video/webm;codecs=vp8,opus',
  'video/webm;codecs=vp9,opus',
  'video/webm;codecs=vp8',
  'video/webm',
];
export const ONION_VIDEO_MIME_CANDIDATES = [
  'video/webm;codecs=vp8',
  'video/webm;codecs=vp9',
  'video/webm',
];

export function supportedOnionMediaTypes() {
  if (typeof MediaRecorder !== 'function' || typeof MediaSource !== 'function')
    return [];
  return [
    ...new Set([
      ...ONION_AUDIO_MIME_CANDIDATES,
      ...ONION_VIDEO_AUDIO_MIME_CANDIDATES,
      ...ONION_VIDEO_MIME_CANDIDATES,
    ]),
  ].filter(
    (value) =>
      (!MediaRecorder.isTypeSupported ||
        MediaRecorder.isTypeSupported(value)) &&
      MediaSource.isTypeSupported(value),
  );
}

export function onionRecorderMime(kind, hasAudio = true, peerTypes = []) {
  if (typeof MediaRecorder !== 'function')
    throw new Error(
      'This Electron runtime does not provide MediaRecorder for Tor onion calls',
    );
  if (typeof MediaSource !== 'function')
    throw new Error(
      'This Electron runtime does not provide MediaSource playback for Tor onion calls',
    );
  const candidates =
    kind === 'audio'
      ? ONION_AUDIO_MIME_CANDIDATES
      : hasAudio
        ? ONION_VIDEO_AUDIO_MIME_CANDIDATES
        : ONION_VIDEO_MIME_CANDIDATES;
  const peerSet = new Set(Array.isArray(peerTypes) ? peerTypes : []);
  const selected = candidates.find(
    (value) =>
      (!MediaRecorder.isTypeSupported ||
        MediaRecorder.isTypeSupported(value)) &&
      MediaSource.isTypeSupported(value) &&
      peerSet.has(value),
  );
  if (!selected)
    throw new Error(
      `No mutually supported ${kind} MediaRecorder/MediaSource format is available for this Tor onion call`,
    );
  return selected;
}

export function createOnionMediaSink(mime, onUrl, onFailure) {
  if (typeof MediaSource !== 'function' || !MediaSource.isTypeSupported(mime))
    throw new Error(`Streaming playback does not support ${mime}`);
  const mediaSource = new MediaSource();
  const url = URL.createObjectURL(mediaSource);
  let sourceBuffer = null;
  let destroyed = false;
  let finalRequested = false;
  let pendingBytes = 0;
  const queue = [];
  onUrl(url);
  const fail = (error) => {
    if (destroyed) return;
    onFailure(error instanceof Error ? error : new Error(String(error)));
  };
  const pump = () => {
    if (destroyed || !sourceBuffer || sourceBuffer.updating) return;
    try {
      if (sourceBuffer.buffered.length) {
        const start = sourceBuffer.buffered.start(0);
        const end = sourceBuffer.buffered.end(sourceBuffer.buffered.length - 1);
        if (end - start > 180) {
          sourceBuffer.remove(start, end - 120);
          return;
        }
      }
      const next = queue.shift();
      if (next) {
        pendingBytes -= next.byteLength;
        sourceBuffer.appendBuffer(next);
        return;
      }
      if (finalRequested && mediaSource.readyState === 'open')
        mediaSource.endOfStream();
    } catch (error) {
      fail(error);
    }
  };
  mediaSource.addEventListener(
    'sourceopen',
    () => {
      if (destroyed) return;
      try {
        sourceBuffer = mediaSource.addSourceBuffer(mime);
        sourceBuffer.mode = 'sequence';
        sourceBuffer.addEventListener('updateend', pump);
        sourceBuffer.addEventListener('error', () =>
          fail(new Error('The onion media SourceBuffer rejected a fragment')),
        );
        pump();
      } catch (error) {
        fail(error);
      }
    },
    { once: true },
  );
  return {
    url,
    append(bytes) {
      if (destroyed || finalRequested) return;
      const source =
        bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
      if (!source.byteLength) return;
      if (pendingBytes + source.byteLength > 16 * 1024 * 1024)
        throw new Error('Onion media playback queue exceeded 16 MiB');
      const copy = source.buffer.slice(
        source.byteOffset,
        source.byteOffset + source.byteLength,
      );
      queue.push(copy);
      pendingBytes += copy.byteLength;
      pump();
    },
    finish() {
      finalRequested = true;
      pump();
    },
    destroy() {
      destroyed = true;
      queue.length = 0;
      pendingBytes = 0;
      try {
        if (mediaSource.readyState === 'open') mediaSource.endOfStream();
      } catch {}
      URL.revokeObjectURL(url);
    },
  };
}

export function supportsPqMediaTransforms() {
  return (
    typeof Worker === 'function' &&
    typeof RTCRtpScriptTransform === 'function' &&
    typeof RTCRtpSender !== 'undefined' &&
    typeof RTCRtpReceiver !== 'undefined' &&
    'transform' in RTCRtpSender.prototype &&
    'transform' in RTCRtpReceiver.prototype
  );
}

export function mediaKeyFor(keys, operation, kind) {
  if (operation === 'encrypt')
    return kind === 'audio' ? keys.sendAudioKey : keys.sendVideoKey;
  return kind === 'audio' ? keys.receiveAudioKey : keys.receiveVideoKey;
}

export function mediaNonceFor(keys, operation, kind) {
  if (operation === 'encrypt')
    return kind === 'audio'
      ? keys.sendAudioNoncePrefix
      : keys.sendVideoNoncePrefix;
  return kind === 'audio'
    ? keys.receiveAudioNoncePrefix
    : keys.receiveVideoNoncePrefix;
}

export const codecProbeConfig = {
  h264: 'video/H264;profile-level-id=42e01f',
  vp9: 'video/VP9;profile-id=0',
  av1: 'video/AV1',
  vp8: 'video/VP8',
};

export async function probeCodecEfficiency(name) {
  if (!navigator.mediaCapabilities?.encodingInfo || !codecProbeConfig[name])
    return { supported: true, smooth: false, powerEfficient: false };
  try {
    return await navigator.mediaCapabilities.encodingInfo({
      type: 'webrtc',
      video: {
        contentType: codecProbeConfig[name],
        width: 1280,
        height: 720,
        bitrate: 2500000,
        framerate: 30,
      },
    });
  } catch {
    return { supported: true, smooth: false, powerEfficient: false };
  }
}

export function codecName(codec) {
  const mime = String(codec?.mimeType || '').toLowerCase();
  if (mime.includes('h264')) return 'h264';
  if (mime.includes('vp9')) return 'vp9';
  if (mime.includes('av1')) return 'av1';
  if (mime.includes('vp8')) return 'vp8';
  return '';
}

export async function configureCodecPreferences(
  audioTransceiver,
  videoTransceiver,
  prefs,
) {
  const audioCaps = RTCRtpSender.getCapabilities?.('audio')?.codecs || [];
  if (audioTransceiver?.setCodecPreferences && audioCaps.length) {
    const opus = audioCaps.filter(
      (codec) => String(codec.mimeType || '').toLowerCase() === 'audio/opus',
    );
    try {
      audioTransceiver.setCodecPreferences([
        ...opus,
        ...audioCaps.filter((codec) => !opus.includes(codec)),
      ]);
    } catch {}
  }
  setEncryptedVideoCodecPreferences(videoTransceiver);
  const efficiency = prefs.preferHardwareMedia
    ? await probeCodecEfficiency('vp9')
    : { powerEfficient: false, smooth: false };
  return {
    selectedCodec: 'VP9',
    powerEfficient: Boolean(efficiency.powerEfficient),
    smooth: Boolean(efficiency.smooth),
  };
}

export function StreamTile({
  stream,
  url = '',
  mime = '',
  audioUrl = '',
  label,
  muted = false,
  detail = '',
}) {
  const ref = useRef(null);
  useEffect(() => {
    if (ref.current && 'srcObject' in ref.current)
      ref.current.srcObject = stream || null;
    return () => {
      if (ref.current && 'srcObject' in ref.current)
        ref.current.srcObject = null;
    };
  }, [stream]);
  const hasVideo = url
    ? mime.startsWith('video/')
    : Boolean(
        stream?.getVideoTracks().some((track) => track.readyState === 'live'),
      );
  return (
    <div className="video-tile group-video-tile">
      {hasVideo ? (
        <>
          <video
            ref={ref}
            src={url || undefined}
            autoPlay
            playsInline
            muted={muted}
          />
          {audioUrl && <audio src={audioUrl} autoPlay muted={muted} className="relay-audio-track" />}
        </>
      ) : (
        <>
          <audio ref={ref} src={url || undefined} autoPlay muted={muted} />
          <span className="call-avatar">
            {String(label || '?')[0]?.toUpperCase()}
          </span>
        </>
      )}
      <b>{label}</b>
      {detail && <small>{detail}</small>}
    </div>
  );
}

export async function tuneSender(sender, kind, contentHint) {
  if (!sender) return;
  if (sender.track && contentHint) sender.track.contentHint = contentHint;
  const parameters = sender.getParameters?.();
  if (!parameters) return;
  parameters.degradationPreference =
    kind === 'screen' ? 'maintain-resolution' : 'balanced';
  if (Array.isArray(parameters.encodings)) {
    for (const encoding of parameters.encodings) {
      encoding.priority = kind === 'audio' ? 'high' : 'medium';
      encoding.networkPriority = kind === 'audio' ? 'high' : 'medium';
    }
  }
  await sender.setParameters?.(parameters).catch(() => {});
}

