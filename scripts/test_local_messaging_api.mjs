import assert from 'node:assert/strict';
import { createLocalMessagingApi } from '../electron/localMessagingApi.mjs';
import { OcraClient } from '../sdk/ocra.mjs';

const messages = [];
const api = await createLocalMessagingApi({ status: () => ({ networkMode: 'direct', sessions: [{ id: 'primary', verified: true }] }), sendMessage: async input => { messages.push(input); return { id: 'message-1' }; } });
try {
  const headers = { Authorization: `Bearer ${api.token}`, 'Content-Type': 'application/json' };
  assert.equal((await fetch(`${api.url}/v1/status`)).status, 401);
  assert.equal((await fetch(`${api.url}/v1/status`, { headers: { ...headers, Origin: 'https://example.com' } })).status, 401);
  const client = new OcraClient(api);
  assert.equal((await client.status()).sessions[0].verified, true);
  assert.deepEqual(await client.send('hello'), { id: 'message-1' });
  assert.deepEqual(messages, [{ text: 'hello', sessionId: 'primary' }]);
  for (const input of [{ text: '' }, { text: 'a'.repeat(16001) }, { text: 'x', command: 'panicWipe' }, { text: 'x', sessionId: 1 }, { text: 'x', sessionId: ['01234567-0123-0123-0123-0123456789ab'] }, { text: 'x', sessionId: '-'.repeat(36) }, { text: 'x', sessionId: null }]) {
    assert.equal((await fetch(`${api.url}/v1/messages`, { method: 'POST', headers, body: JSON.stringify(input) })).status, 400);
  }
  assert.equal((await fetch(`${api.url}/v1/messages`, { method: 'POST', headers, body: '{' })).status, 400);
  assert.equal((await fetch(`${api.url}/v1/messages`, { method: 'POST', headers, body: JSON.stringify({ text: 'x'.repeat(70000) }) })).status, 413);
  assert.equal((await fetch(`${api.url}/v1/commands`, { headers })).status, 404);
  const controller = new AbortController();
  const iterator = client.events({ signal: controller.signal });
  const received = iterator.next();
  // Wait for the HTTP stream to be established without racing publication.
  const timer = setInterval(() => api.publish('chatEvent', { direction: 'incoming', text: 'peer hello' }), 20);
  const deadline = setTimeout(() => controller.abort(), 3000);
  try { assert.deepEqual((await received).value, { event: 'chatEvent', data: { direction: 'incoming', text: 'peer hello' } }); }
  finally { clearInterval(timer); clearTimeout(deadline); await iterator.return(); controller.abort(); }
} finally { await api.close(); }
console.log('Local messaging API passed: real HTTP authentication, bounds, SDK send, SSE receive, and clean shutdown.');

const pending = [];
const limited = await createLocalMessagingApi({ status: () => ({}), authorizeEvents: () => false, sendMessage: () => new Promise(resolve => pending.push(resolve)) });
const headers = { Authorization: `Bearer ${limited.token}`, 'Content-Type': 'application/json' };
try {
  assert.equal((await fetch(`${limited.url}/v1/events`, { headers })).status, 503);
  const requests = Array.from({ length: 8 }, () => fetch(`${limited.url}/v1/messages`, { method: 'POST', headers, body: JSON.stringify({ text: 'bounded request' }) }));
  const deadline = Date.now() + 3000;
  while (pending.length !== 8 && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(pending.length, 8);
  assert.equal((await fetch(`${limited.url}/v1/messages`, { method: 'POST', headers, body: JSON.stringify({ text: 'overflow' }) })).status, 429);
  for (const release of pending) release({ id: 'accepted' });
  for (const result of await Promise.all(requests)) assert.equal(result.status, 200);
} finally { for (const release of pending) release({}); await limited.close(); }
console.log('Local API rejects coercible session IDs, unauthorized event access, and excess concurrent sends.');
