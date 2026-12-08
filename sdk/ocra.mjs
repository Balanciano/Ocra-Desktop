import { readFile } from 'node:fs/promises';

export class OcraClient {
  constructor({ url, token }) {
    const endpoint = new URL(url);
    if (endpoint.protocol !== 'http:' || endpoint.hostname !== '127.0.0.1' || !endpoint.port) throw new Error('Expected an Ocra loopback endpoint');
    this.url = endpoint.origin;
    this.headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  }
  static async fromFile(file) { return new OcraClient(JSON.parse(await readFile(file, 'utf8'))); }
  async request(path, options) {
    const response = await fetch(`${this.url}/v1/${path}`, { ...options, headers: this.headers });
    if (!response.ok) throw new Error((await response.json()).error || `Ocra returned ${response.status}`);
    return response;
  }
  async status() { return (await this.request('status')).json(); }
  async send(text, sessionId = 'primary') { return (await this.request('messages', { method: 'POST', body: JSON.stringify({ text, sessionId }) })).json(); }
  async *events({ signal } = {}) {
    const response = await this.request('events', { signal });
    let pending = '';
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) return;
        pending += value;
        let boundary;
        while ((boundary = pending.indexOf('\n\n')) >= 0) {
          const frame = pending.slice(0, boundary); pending = pending.slice(boundary + 2);
          const data = frame.split('\n').find(line => line.startsWith('data: '));
          if (data) yield { event: frame.split('\n').find(line => line.startsWith('event: '))?.slice(7), data: JSON.parse(data.slice(6)) };
        }
      }
    } finally { await reader.cancel().catch(() => {}); reader.releaseLock(); }
  }
}
