import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { torControlRequest } from '../ui/src/torControlRequest.js';
import { createTorController } from '../electron/ipc/controllers/torController.mjs';
import { ipcEndpointByChannel } from '../electron/ipc/registry.mjs';
import { validateSchema } from '../electron/ipc/schemas.mjs';
import { SavedRendezvousHost } from '../electron/savedRendezvousHost.mjs';
import { createPersistenceOperations } from '../electron/app/services/PersistenceService.mjs';
import { createRequire } from 'node:module';
import codec from '../electron/ipc/codec.cjs';
import { sameDeviceFingerprint } from '../electron/deviceFingerprint.mjs';
import { RendezvousLookupSchema, RendezvousPublishSchema } from '../electron/ipc/contracts.mjs';
import { createRendezvousOperations } from '../electron/app/services/RendezvousService.mjs';

let rootGenerations=0, derivations=0;
const metadata={};
const rendezvous=createRendezvousOperations({
  secureVaultHandlePattern:/^gpqvault:v1:[a-f0-9]{64}$/,
  ensureTransactionalStateMigrated:async()=>{},
  getTransactionalStateStore:()=>({readCollection:async()=>metadata,transaction:async apply=>{const state={recoveryMetadata:metadata};apply(state);Object.assign(metadata,state.recoveryMetadata);}}),
  normalizeRecoveryRendezvousIdentity:value=>value,
  normalizeDeviceFingerprint:value=>String(value||'').toUpperCase(),
  deriveRendezvousCapability:()=>Buffer.alloc(32,1).toString('base64url'),
  base64UrlBuffer:value=>Buffer.from(value,'base64url'),createHash,
  randomBytes:()=>Buffer.alloc(32,2),
  nativeVaultCrypto:{
    generate:async()=>{rootGenerations++;await new Promise(resolve=>setTimeout(resolve,5));return `gpqvault:v1:${'a'.repeat(64)}`;},
    derive:async()=>{derivations++;await new Promise(resolve=>setTimeout(resolve,5));return `gpqvault:v1:${'b'.repeat(64)}`;},
    nostrPublicKey:async()=> 'c'.repeat(64),dhtPublicKey:async()=>({publicKey:Buffer.alloc(32,3)}),
  },
  createDhtIdentityFromPublicKey:()=>({magnet:'magnet:fixture',publicKey:Buffer.alloc(32),baseSalt:Buffer.alloc(16),target:Buffer.alloc(20)}),
});
const roots=await Promise.all(Array.from({length:20},()=>rendezvous.loadOrCreateNostrRendezvousIdentity()));
assert.equal(rootGenerations,1,'Concurrent first use must not create incompatible reconnect roots');
await Promise.all(Array.from({length:20},()=>rendezvous.rendezvousPublicIdentity(roots[0],'d'.repeat(64))));
assert.equal(derivations,2,'Reuse protected per-contact handles instead of exhausting the vault quota');
await rendezvous.rendezvousPublicIdentity(roots[0],'D'.repeat(64));assert.equal(derivations,2);
await rendezvous.rendezvousPublicIdentity(roots[0],'e'.repeat(64));assert.equal(derivations,4,'Different contacts retain separate identities');
await rendezvous.rendezvousPublicIdentity({...roots[0],rendezvousSecret:'changed'},'d'.repeat(64));assert.equal(derivations,6,'Recovery secret changes invalidate cached identities');

assert.equal(sameDeviceFingerprint('A'.repeat(64), 'a'.repeat(64)),true);
assert.equal(sameDeviceFingerprint('', ''),false);
assert.equal(sameDeviceFingerprint('a'.repeat(64), 'b'.repeat(64)),false);
for (const channel of ['rendezvous:publishNostr','rendezvous:publishDht'])
  validateSchema({inviteCode:'GPQO2:fixture',authorFingerprint:'a'.repeat(64),targetFingerprint:'B'.repeat(64),expiresSeconds:900},ipcEndpointByChannel.get(channel).request);
for (const channel of ['rendezvous:lookupNostr','rendezvous:lookupDht']) {
  validateSchema({expectedFingerprint:'a'.repeat(64),localFingerprint:'B'.repeat(64)},ipcEndpointByChannel.get(channel).request);
  assert.throws(()=>validateSchema({expectedFingerprint:'invalid'},ipcEndpointByChannel.get(channel).request),/expectedFingerprint/);
}
validateSchema({ok:true,eventId:'a'.repeat(64),accepted:[{relay:'wss://fixture.invalid',accepted:true,detail:'saved'}],failed:0},RendezvousPublishSchema);
validateSchema({ok:true,target:'a'.repeat(64),sequence:1,chunks:2,nodes:3,minimumReplicas:1,acknowledgements:[1,2],magnet:'magnet:fixture',expiresAt:new Date().toISOString()},RendezvousPublishSchema);
validateSchema({version:2,transport:'tor-onion-tcp',inviteCode:'GPQO2:fixture',createdAt:Date.now(),expiresAt:Date.now()+900000,authorFingerprint:'a'.repeat(64),targetFingerprint:'B'.repeat(64),eventId:'c'.repeat(64),relay:'wss://fixture.invalid',createdAtUnix:Math.floor(Date.now()/1000)},RendezvousLookupSchema);

const { createPreloadBindings } = createRequire(import.meta.url)('../electron/ipc/generated/preloadBindings.cjs');
let activeWrites=0, maximumWrites=0;
const received=[];
const bridge=createPreloadBindings({trustedEventTarget:{crypto:null},webUtils:{},ipcRenderer:{
  invoke:async(transport,channel,payload)=>{
    if(transport!=='gpq:invoke:v1') throw new Error('No fixture presence session');
    if(channel!=='contacts:save') return codec.encodePayload({});
    activeWrites++; maximumWrites=Math.max(maximumWrites,activeWrites);
    const value=codec.decodePayload(payload); received.push(value);
    await new Promise(resolve=>setTimeout(resolve,5)); activeWrites--;
    if(value.username==='reject') throw new Error('Fixture write failed');
    return codec.encodePayload(value);
  },
}});
const snapshot={id:'snapshot',username:'before'};
const writes=[bridge.saveContact({id:'failure',username:'reject'}),bridge.saveContact(snapshot),...Array.from({length:6},(_,index)=>bridge.saveContact({id:String(index)}))];
snapshot.username='after';
const settled=await Promise.allSettled(writes);
assert.equal(settled[0].status,'rejected');
assert.ok(settled.slice(1).every(result=>result.status==='fulfilled'),'A rejected write must not poison later updates');
assert.equal(maximumWrites,1,'Concurrent identity, consent and username updates must serialize before authorization');
assert.equal(received[1].username,'before','Queued updates snapshot arguments at invocation');

const storedCookie = 'C:\\isolated-fixture\\control_auth_cookie';
const controller = createTorController({
  activeNetworkMode: () => 'tor',
  loadUiPreferences: async () => ({ torControlHost: '127.0.0.1', torControlPort: 9051, torControlCookiePath: storedCookie }),
  torControlOptions: value => value,
  testTorControl: async value => value,
  managedOnionStatus: async value => value,
  createManagedOnion: async value => value,
  stopManagedOnion: async value => value,
  fileCapabilities: { expose: value => value, resolve: value => { assert.match(value, /^gpqfile:v1:/); return storedCookie; }, context: value => value },
});
for (const channel of ['tor:controlTest','tor:onionStatus','tor:createOnion','tor:stopOnion','tor:destroyOnion']) {
  const raw = { host: '127.0.0.1', port: 9051, cookiePath: storedCookie };
  assert.throws(() => validateSchema(raw, ipcEndpointByChannel.get(channel).request), /cookiePath:/);
  const request = torControlRequest(raw);
  validateSchema(request, ipcEndpointByChannel.get(channel).request);
  assert.equal((await controller.handlers[channel](request, {})).cookiePath, storedCookie, `${channel} must resolve its own stored credential`);
  const selected = torControlRequest({ ...raw, cookiePath: `gpqfile:v1:${'a'.repeat(32)}` });
  validateSchema(selected, ipcEndpointByChannel.get(channel).request);
  assert.equal((await controller.handlers[channel](selected, {})).cookiePath, storedCookie);
}

let now = 1000, online = true, mode = 'tor', camouflage = 'maximum';
let contacts = [{ fingerprint:'A'.repeat(64), permanent:true, mutualConsent:true }, { fingerprint:'b'.repeat(64), permanent:false, mutualConsent:false }];
const sessions = new Map(), publications = [], closed = [], verified = [], errors = [];
const services = {
  status: async () => ({online, mode, fingerprint:'f'.repeat(64), preferences:{nostrRelays:[],trafficCamouflage:camouflage}}),
  contacts: async () => contacts,
  create: async contact => { const nativeSessionId=randomUUID(); sessions.set(nativeSessionId,{diagnostics:{role:'host'},secure:false}); return {nativeSessionId}; },
  close: async id => { closed.push(id); sessions.delete(id); },
  configure: async () => {},
  request: async (id,command) => { if (command==='verifySafety') { verified.push(id); return {}; } return sessions.get(id); },
  offer: async id => ({inviteCode:`GPQO2:${id}`}),
  nostr: async value => { publications.push({route:'nostr',...value}); return {accepted:['fixture']}; },
  dht: async value => { publications.push({route:'dht',...value}); return {chunks:1}; },
  onError: error => errors.push(error),
};
const host = new SavedRendezvousHost(services,{now:()=>now});
await host.refresh();
assert.equal(sessions.size,1); assert.equal(publications.length,1);
assert.equal(publications[0].targetFingerprint,contacts[0].fingerprint);
assert.ok(publications[0].relays.length);
const entry = host.entries.get(contacts[0].fingerprint);
await host.refresh(); assert.equal(publications.length,1,'Do not republish on every tick');
await host.observe('peerDeviceIdentity',{nativeSessionId:entry.sessionId,fingerprint:entry.fingerprint.toLowerCase(),signatureValid:true,changed:false});
assert.equal(sessions.size,1,'Native lowercase identities must match uppercase saved fingerprints');
assert.deepEqual(verified,[], 'An unselected background listener must not enable unattended messages');
sessions.get(entry.sessionId).secure=true;
now+=700000; await host.refresh(); assert.equal(publications.length,1,'Never reset an active saved conversation');
sessions.get(entry.sessionId).secure=false;
await host.refresh(); assert.equal(publications.length,2);
mode='direct'; now+=700000; await host.refresh(); assert.equal(publications.at(-1).route,'dht');
const previousSession=host.entries.get(contacts[0].fingerprint).sessionId;
camouflage='high-privacy'; await host.refresh();
assert.ok(closed.includes(previousSession),'Changing privacy settings recreates an idle listener');
const replacement=host.entries.get(contacts[0].fingerprint).sessionId;
sessions.get(replacement).secure=true; camouflage='balanced'; await host.refresh();
assert.equal(host.entries.get(contacts[0].fingerprint).sessionId,replacement,'Settings changes must not interrupt an established session');
await host.observe('peerDeviceIdentity',{nativeSessionId:replacement,fingerprint:'0'.repeat(64),signatureValid:true,changed:false});
assert.equal(sessions.size,0,'Reject an unexpected signed peer on a pinned listener');
online=false; await host.refresh(); assert.equal(sessions.size,0);
assert.equal(errors.length,0);
await host.stop();

// Exercise the real persistence operation with serialized transactions. A
// username update from an older renderer snapshot must not erase route consent.
const state={contacts:[]}; let tail=Promise.resolve();
const persistence=createPersistenceOperations({
  sanitizeContactRecord: value => ({ id:value.id || randomUUID(), username:'', fingerprint:'', endpoints:{onion:'',nostrRelays:[],magnetDht:''}, ...value }),
  ensureTransactionalStateMigrated: async()=>{},
  getTransactionalStateStore:()=>({ transaction: apply => { const work=tail.then(()=>apply(state)); tail=work.catch(()=>{}); return work; } }),
});
const fingerprint='c'.repeat(64);
await Promise.all([
  persistence.saveContact({id:randomUUID(),fingerprint,permanent:true,mutualConsent:true,endpoints:{nostrRelays:['wss://fixture.invalid'],magnetDht:'fixture'}}),
  persistence.saveContact({id:randomUUID(),fingerprint,localUsernameSharedAt:'fixture'}),
  persistence.saveContact({id:randomUUID(),fingerprint,username:'Peer'}),
]);
assert.equal(state.contacts.length,1);
assert.equal(state.contacts[0].permanent,true); assert.equal(state.contacts[0].mutualConsent,true);
assert.equal(state.contacts[0].username,'Peer'); assert.equal(state.contacts[0].localUsernameSharedAt,'fixture');
assert.equal(state.contacts[0].endpoints.magnetDht,'fixture');
console.log('Reported regressions passed: Tor cookie capabilities, bounded saved listeners, pinned identity checks, network policy, and atomic contact updates.');
