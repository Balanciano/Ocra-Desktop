import assert from 'node:assert/strict';
import { matchesConversation, conversationPreview, showLiveConversation } from '../ui/src/conversationListModel.js';
import { createSessionActions } from '../ui/src/features/app/controllers/sessionController.js';
import { GENERATED_CONTROLLER_SCOPES } from '../ui/src/features/app/controllers/generated/controllerScopes.js';
import { sameSettingsValues, reconcileSettingsDraft } from '../ui/src/settingsValues.js';
import { groupInviteCode, groupInviteFromArguments, groupInviteLink } from '../electron/groupInviteLink.mjs';

const contact = { nickname: 'Alexandra Montgomery', username: 'EngineeringOperations' };
assert.ok(matchesConversation(contact, '@engineering'));
assert.ok(matchesConversation(contact, 'ＡＬＥＸＡＮＤＲＡ operations'));
assert.ok(!matchesConversation(contact, 'engineering missing'));
assert.equal(conversationPreview(contact, 'first\nsecond', [], false), 'Draft: first second');
assert.equal(conversationPreview(contact, '', [{ kind: 'message', text: 'Hello', direction: 'outgoing' }, { kind: 'receipt' }], false), 'You: Hello');
assert.equal(conversationPreview(contact, '', [{ kind: 'file', name: 'photo.png' }], false), 'File: photo.png');
assert.equal(conversationPreview(contact, '', [], true), 'Verified connection');
const activePeer = 'ab'.repeat(32);
const formattedPeer = Array(32).fill('AB').join(':');
assert.ok(showLiveConversation(true, { fingerprint: activePeer }, [{ fingerprint: 'cd'.repeat(32) }], '', 'Peer'));
assert.ok(!showLiveConversation(true, { fingerprint: activePeer }, [{ fingerprint: formattedPeer }], '', 'Peer'));
assert.equal(groupInviteCode(groupInviteLink('GPQG4:ab_CD-12')), 'GPQG4:ab_CD-12');
assert.equal(groupInviteCode(' GPQG4:ab_CD-12 '), 'GPQG4:ab_CD-12');
assert.equal(groupInviteFromArguments(['Ocra.exe', '--', groupInviteLink('GPQG4:ab_CD-12')]), 'GPQG4:ab_CD-12');
assert.equal(groupInviteFromArguments(['ocra://group/join?invite=%zz']), '');
assert.throws(() => groupInviteCode('https://example.test/join?invite=GPQG4%3Aab'), /invite link/);
assert.throws(() => groupInviteCode('ocra://group/join?invite=GPQG4%3Aab&extra=cd'), /invite link/);
assert.ok(!showLiveConversation(false, {}, [], '', 'Peer'));
assert.ok(!showLiveConversation(true, {}, [], 'missing', 'Peer'));
assert.ok(sameSettingsValues({ a: 1, b: [true, { c: 'value' }] }, { b: [true, { c: 'value' }], a: 1 }));
assert.ok(!sameSettingsValues({ a: [1, 2] }, { a: [2, 1] }));

function fixture({ failUi = false, failBackend = false, deferred = false } = {}) {
  const prefs = { theme: 'light', fontScale: 100, torOnly: false };
  const settings = { displayName: 'Initial name' };
  const latestSettingsRef = { current: settings };
  const state = { prefs, prefsDraft: prefs, settings, settingsDraft: settings, toasts: [], requests: [] };
  let release;
  const blocked = deferred ? new Promise(resolve => { release = resolve; }) : Promise.resolve();
  const update = key => value => { state[key] = typeof value === 'function' ? value(state[key]) : value; };
  globalThis.window = { gpq: { saveUiPreferences: async value => {
    if (failUi) throw new Error('Vault write rejected');
    state.persistedUi = { ...value, normalized: true };
    return state.persistedUi;
  } } };
  const values = {
    latestSettingsRef,
    prefsDraft: prefs,
    settingsDraft: settings,
    setPrefs: update('prefs'), setPrefsDraft: update('prefsDraft'),
    setSettings: update('settings'), setSettingsDraft: update('settingsDraft'),
    toast: (message, kind) => state.toasts.push({ message, kind }),
    request: async (command, payload) => {
      state.requests.push({ command, payload });
      await blocked;
      if (failBackend) throw new Error('Backend unavailable');
      return { settings: { ...payload, normalized: true } };
    },
  };
  const scope = Object.fromEntries(GENERATED_CONTROLLER_SCOPES.createSessionActions.map(name => [name, name in values ? values[name] : () => {}]));
  return { state, save: createSessionActions(scope).saveAllSettings, release, latestSettingsRef };
}

const normal = fixture();
assert.deepEqual(await normal.save(), { ok: true });
assert.deepEqual(normal.state.prefsDraft, normal.state.prefs);
assert.deepEqual(normal.state.settingsDraft, normal.state.settings);
assert.equal(normal.state.requests.length, 1);

const pending = fixture({ deferred: true });
const operation = pending.save();
await Promise.resolve();
pending.state.prefsDraft = { ...pending.state.prefsDraft, fontScale: 125 };
pending.state.settingsDraft = { displayName: 'An edit made while saving' };
pending.release();
assert.deepEqual(await operation, { ok: true });
assert.equal(pending.state.prefs.fontScale, 100);
assert.equal(pending.state.prefsDraft.fontScale, 125);
assert.equal(pending.state.settingsDraft.displayName, 'An edit made while saving');
const rebuilt = fixture({ deferred: true });
const rebuiltSave = rebuilt.save();
await Promise.resolve();
rebuilt.state.prefsDraft = { ...rebuilt.state.prefsDraft };
rebuilt.state.settingsDraft = { ...rebuilt.state.settingsDraft };
rebuilt.release();
await rebuiltSave;
assert.deepEqual(rebuilt.state.prefsDraft, rebuilt.state.prefs);
assert.deepEqual(rebuilt.state.settingsDraft, rebuilt.state.settings);

const initialFolder = `gpqdir:v1:${'1'.repeat(32)}`;
const responseFolder = `gpqdir:v1:${'2'.repeat(32)}`;
const eventFolder = `gpqdir:v1:${'3'.repeat(32)}`;
const userFolder = `gpqdir:v1:${'4'.repeat(32)}`;
const submitted = { displayName: 'Before', receiveDirectory: initialFolder };
const observed = { displayName: 'Before', receiveDirectory: eventFolder };
const saved = { displayName: 'Before', receiveDirectory: responseFolder };
assert.deepEqual(reconcileSettingsDraft(observed, submitted, saved, observed), saved);
const edited = { displayName: 'New edit', receiveDirectory: userFolder };
const duringEvent = reconcileSettingsDraft(edited, submitted, observed);
assert.deepEqual(reconcileSettingsDraft(duringEvent, submitted, saved, observed), edited);
assert.deepEqual(reconcileSettingsDraft(edited, saved, observed), edited);

const nativeEvent = fixture({ deferred: true });
const nativeSave = nativeEvent.save();
await Promise.resolve();
const nativeSnapshot = { ...nativeEvent.state.settings, receiveDirectory: eventFolder };
nativeEvent.state.settingsDraft = reconcileSettingsDraft(nativeEvent.state.settingsDraft, nativeEvent.latestSettingsRef.current, nativeSnapshot);
nativeEvent.latestSettingsRef.current = nativeSnapshot;
nativeEvent.release();
await nativeSave;
assert.deepEqual(nativeEvent.state.settingsDraft, nativeEvent.state.settings);

for (const failure of [{ failUi: true }, { failBackend: true }]) {
  const failed = fixture(failure);
  const originalDraft = failed.state.prefsDraft;
  const result = await failed.save();
  assert.equal(result.ok, false);
  assert.ok(result.error);
  assert.equal(failed.state.prefsDraft, originalDraft);
  assert.ok(!failed.state.toasts.some(toast => toast.kind === 'success'));
  assert.ok(failed.state.toasts.some(toast => toast.kind === 'danger'));
}
console.log('Messenger quality passed: searchable names/usernames, live-conversation access, previews, explicit save failures, and edits preserved during an in-flight save.');
