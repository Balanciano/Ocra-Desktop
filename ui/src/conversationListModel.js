const normal = value => String(value || '').normalize('NFKC').toLocaleLowerCase().trim();

export function matchesConversation(contact, query) {
  const terms = normal(query).split(/\s+/).map(term => term.replace(/^@/, '')).filter(Boolean);
  const text = normal(`${contact.nickname || ''} ${contact.username || ''}`);
  return terms.every(term => text.includes(term));
}

export function conversationPreview(contact, draft, messages, isLive) {
  if (draft) return `Draft: ${draft.replace(/\s+/g, ' ').trim()}`;
  if (isLive) return 'Verified connection';
  let last;
  for (let index = (messages?.length || 0) - 1; index >= 0; index--) {
    if (messages[index].kind === 'message' || messages[index].kind === 'file') { last = messages[index]; break; }
  }
  if (!last) return contact.nickname && contact.username && contact.nickname !== contact.username ? `@${contact.username}` : 'Saved connection';
  const content = last.kind === 'file' ? `File: ${last.name || 'Shared file'}` : last.text || '';
  return `${last.direction === 'outgoing' ? 'You: ' : ''}${content.replace(/\s+/g, ' ').trim()}`;
}

export function showLiveConversation(ready, peerDevice, contacts, query, peerLabel) {
  if (!ready) return false;
  if (contacts.some(contact => sameDeviceFingerprint(contact.fingerprint, peerDevice?.fingerprint))) return false;
  return matchesConversation({ nickname: peerLabel }, query);
}
import { sameDeviceFingerprint } from '../../electron/deviceFingerprint.mjs';

