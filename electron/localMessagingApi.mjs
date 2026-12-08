import http from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';

// Deliberately narrow: session setup, trust, filesystem access and tunnel approval
// stay in the desktop app. Applications receive only messaging events.
export async function createLocalMessagingApi({ port = 0, token = randomBytes(32).toString('hex'), status, sendMessage, authorizeEvents = () => true }) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid local API port');
  if (!/^[a-f0-9]{64}$/.test(token)) throw new Error('Local API token must be 32 random bytes encoded as hex');
  const streams = new Set();
  const sockets = new Set();
  const secret = Buffer.from(`Bearer ${token}`);
  const json = (res, code, data) => {
    res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    res.end(JSON.stringify(data));
  };
  let inflight = 0;
  const server = http.createServer(async (req, res) => {
    try {
      const auth = Buffer.from(req.headers.authorization || '');
      if (req.headers.origin || req.headers['sec-fetch-site'] || auth.length !== secret.length || !timingSafeEqual(auth, secret)) {
        json(res, 401, { error: 'A native local client and a valid Bearer token are required' }); return;
      }
      if (req.headers.host !== `127.0.0.1:${server.address().port}`) { json(res, 403, { error: 'Invalid host' }); return; }
      if (req.method === 'GET' && req.url === '/v1/status') { json(res, 200, await status()); return; }
      if (req.method === 'GET' && req.url === '/v1/events') {
        if (streams.size >= 16) { json(res, 429, { error: 'Too many event subscribers' }); return; }
        if (!await authorizeEvents()) { json(res, 503, { error: 'Event access is unavailable' }); return; }
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Content-Type-Options': 'nosniff' });
        res.write(': connected\n\n'); streams.add(res);
        const heartbeat = setInterval(() => { if (!res.write(': heartbeat\n\n')) res.destroy(); }, 15000);
        res.on('close', () => { clearInterval(heartbeat); streams.delete(res); }); return;
      }
      if (req.method !== 'POST' || req.url !== '/v1/messages') { json(res, 404, { error: 'Unknown endpoint' }); return; }
      if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) { json(res, 415, { error: 'Use application/json' }); return; }
      if (inflight >= 8) { json(res, 429, { error: 'Too many pending messages' }); return; }
      inflight++;
      try {
        let size = 0; const chunks = [];
        for await (const chunk of req) {
          size += chunk.length;
          if (size > 65536) { json(res, 413, { error: 'Request exceeds 64 KiB' }); return; }
          chunks.push(chunk);
        }
        let input;
        try { input = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
        catch { json(res, 400, { error: 'Invalid JSON' }); return; }
        if (!input || Array.isArray(input) || typeof input !== 'object' || Object.keys(input).some(key => !['text', 'sessionId'].includes(key)) || typeof input.text !== 'string' || !input.text.trim() || input.text.length > 16000 || (input.sessionId !== undefined && (typeof input.sessionId !== 'string' || (input.sessionId !== 'primary' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(input.sessionId))))) {
          json(res, 400, { error: 'Expected text (1–16000 characters) and optional sessionId' }); return;
        }
        json(res, 200, await sendMessage({ text: input.text, sessionId: input.sessionId || 'primary' }));
      } finally { inflight--; }
    } catch (error) {
      if (!res.headersSent) json(res, error.statusCode || 503, { error: error.message || 'Messaging is unavailable' });
      else res.destroy();
    }
  });
  server.requestTimeout = 15000; server.headersTimeout = 10000; server.maxConnections = 32; server.maxHeadersCount = 32;
  server.on('connection', socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  return {
    url: `http://127.0.0.1:${server.address().port}`, token,
    disconnectSubscribers() { for (const stream of streams) stream.destroy(); },
    publish(event, payload) {
      if (!['chatEvent', 'disconnected', 'nativeSessionClosed'].includes(event)) return;
      const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
      for (const stream of streams) if (!stream.write(frame)) stream.destroy();
    },
    async close() {
      for (const stream of streams) stream.end();
      for (const socket of sockets) socket.destroy();
      await new Promise(resolve => server.close(resolve));
    }
  };
}
