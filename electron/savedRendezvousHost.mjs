import { reconnectRelays } from './reconnectDefaults.mjs';
import { sameDeviceFingerprint } from './deviceFingerprint.mjs';

// Listeners are isolated native sessions: publishing a reconnect invitation must
// never replace the user's live conversation. Reserve pool capacity for calls
// and foreground connections; retain only bounded background listeners.
export class SavedRendezvousHost {
  constructor(services, { maximumListeners = 4, intervalMs = 15000, now = Date.now } = {}) {
    this.services = services; this.maximumListeners = maximumListeners;
    this.intervalMs = intervalMs; this.now = now; this.entries = new Map();
    this.retryAfter = new Map();
    this.running = false; this.generation = 0; this.timer = null;
  }
  start() {
    if (this.timer) return;
    this.timer = setInterval(() => void this.refresh(), this.intervalMs);
    this.timer.unref?.();
    void this.refresh();
  }
  async remove(fingerprint) {
    const entry = this.entries.get(fingerprint); this.entries.delete(fingerprint);
    if (entry) await this.services.close(entry.sessionId).catch(() => {});
  }
  async observe(event, payload) {
    const entry = [...this.entries.values()].find(item => item.sessionId === payload.nativeSessionId);
    if (!entry || event !== 'peerDeviceIdentity') return;
    if (!payload.signatureValid || payload.changed || !sameDeviceFingerprint(payload.fingerprint, entry.fingerprint)) {
      await this.remove(entry.fingerprint); return;
    }
    // The UI verifies the pinned peer when this listener becomes the selected
    // conversation. Do not enable unattended messaging into an unselected chat.
  }
  async refresh() {
    if (this.running) return;
    this.running = true;
    const generation = this.generation;
    try {
      const status = await this.services.status();
      if (!status.online) {
        this.retryAfter.clear();
        await Promise.all([...this.entries.keys()].map(key => this.remove(key))); return;
      }
      const contacts = (await this.services.contacts()).filter(item => item.permanent && item.mutualConsent && /^[a-f0-9]{64}$/i.test(item.fingerprint)).slice(0, this.maximumListeners);
      const profileKey = JSON.stringify([status.fingerprint, status.mode, status.preferences.torSocksHost, status.preferences.torSocksPort, status.preferences.trafficCamouflage, status.preferences.highPrivacyRecordBytes, status.preferences.highPrivacyIntervalMs, status.preferences.onionAddress]);
      const eligible = new Set(contacts.map(item => item.fingerprint));
      for (const key of this.entries.keys()) if (!eligible.has(key)) await this.remove(key);
      for (const contact of contacts) {
        if (generation !== this.generation || !(await this.services.status()).online) return;
        if ((this.retryAfter.get(contact.fingerprint) || 0) > this.now()) continue;
        try {
          let entry = this.entries.get(contact.fingerprint);
          if (entry) {
            let state;
            try { state = await this.services.request(entry.sessionId, 'getState', {}); } catch {}
            if (state?.secure || state?.diagnostics?.dataChannelOpen) continue;
            if (!state || state.diagnostics?.role !== 'host' || entry.profileKey !== profileKey || this.now() - entry.createdAt > 50 * 60000) {
              await this.remove(contact.fingerprint); entry = null;
            }
          }
          if (!entry) {
            const session = await this.services.create(contact);
            entry = { fingerprint: contact.fingerprint, sessionId: session.nativeSessionId, createdAt: this.now(), refreshAt: 0, profileKey };
            this.entries.set(contact.fingerprint, entry);
            if (generation !== this.generation || !(await this.services.status()).online) { await this.remove(contact.fingerprint); return; }
            await this.services.configure(entry.sessionId, status.preferences);
            if (generation !== this.generation || !(await this.services.status()).online) { await this.remove(contact.fingerprint); return; }
            const offer = await this.services.offer(entry.sessionId);
            entry.inviteCode = offer.inviteCode;
          }
          if (generation !== this.generation || !(await this.services.status()).online) { await this.remove(contact.fingerprint); return; }
          if (entry.refreshAt > this.now()) continue;
          const payload = { inviteCode: entry.inviteCode, expiresSeconds: 900, authorFingerprint: status.fingerprint, targetFingerprint: contact.fingerprint };
          const publications = [this.services.nostr({ ...payload, relays: reconnectRelays(status.preferences.nostrRelays) })];
          if (status.mode === 'direct') publications.push(this.services.dht(payload));
          const results = await Promise.allSettled(publications);
          const success = results.some(result => result.status === 'fulfilled');
          entry.refreshAt = this.now() + (success ? 600000 : 60000);
          if (!success) {
            const detail = results.filter(result => result.status === 'rejected').map(result => String(result.reason?.message || result.reason || '')).join('; ').slice(0, 1024);
            this.services.onError(new Error(`Reconnect invitation publication failed on all permitted routes: ${detail}`));
          }
        } catch (error) {
          await this.remove(contact.fingerprint);
          this.retryAfter.set(contact.fingerprint, this.now() + 60000);
          this.services.onError(error);
        }
      }
    } catch (error) { this.services.onError(error); }
    finally { this.running = false; }
  }
  async stop() {
    ++this.generation; clearInterval(this.timer); this.timer = null;
    await Promise.all([...this.entries.keys()].map(key => this.remove(key)));
  }
}
