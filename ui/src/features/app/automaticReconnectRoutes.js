import { sameDeviceFingerprint } from '../../../../electron/deviceFingerprint.mjs';
import { useEffect, useRef } from 'react';
import { reconnectRelays } from '../../../../electron/reconnectDefaults.mjs';

// Pairwise capabilities travel only inside an authenticated, mutually verified
// session. DHT publication remains prohibited by the Tor network policy.
export function useAutomaticReconnectRoutes({ ready, fingerprint, safetyCode, onion, relays, direct, contacts, getIdentity, send, onError, uuid }) {
  const sent = useRef('');
  const relayKey = JSON.stringify(relays || []);
  const key = ready && fingerprint ? JSON.stringify([fingerprint, safetyCode, onion, relayKey, direct]) : '';
  useEffect(() => {
    if (!key) { sent.current = ''; return; }
    if (sent.current === key) return;
    let active = true;
    let timer;
    let attempt = 0;
    const contactId = contacts.find(contact => sameDeviceFingerprint(contact.fingerprint, fingerprint))?.id || uuid();
    const exchange = async () => {
      try {
        const identity = await getIdentity({ targetFingerprint: fingerprint });
        if (!active) return;
        await send({ kind: 'contact_consent', action: 'accept', contactId, endpoints: {
          onion: onion || '', nostrRelays: reconnectRelays(relays), nostrPubkey: identity.nostrPubkey,
          rendezvousSecret: identity.rendezvousSecret, nostrTopic: identity.nostrTopic,
          magnetDht: identity.magnetDht || '', googleStun: Boolean(direct),
        } });
        if (active) sent.current = key;
      } catch (error) {
        if (!active) return;
        if (++attempt < 3) timer = setTimeout(exchange, attempt * 5000);
        else onError(error);
      }
    };
    void exchange();
    return () => { active = false; clearTimeout(timer); };
    // Snapshot callbacks/contact IDs for this verified peer and route generation.
  }, [key]);
}
