import assert from 'node:assert/strict'
import { createSessionActions } from '../ui/src/features/app/controllers/sessionController.js'
import { GENERATED_CONTROLLER_SCOPES } from '../ui/src/features/app/controllers/generated/controllerScopes.js'

for (const selectedMode of ['paused', 'tor', 'direct']) {
  const events = []
  let current = { networkMode: 'paused', username: '', onboardingComplete: false }
  globalThis.window = { gpq: {
    saveUiPreferences: async value => { current = value; return value },
    setNetworkMode: async mode => { events.push(['network', mode]); return { ...current, networkMode: mode, torOnly: mode === 'tor', directNetworkConsent: mode === 'direct' } },
    setContentProtection: async value => events.push(['protection', value])
  } }
  const values = {
    onboardingDraft: { username: 'test_user', networkMode: selectedMode },
    normalizeUsername: value => value,
    networkModeOf: value => value.networkMode,
    prefs: current,
    settingsDraft: {},
    request: async (name, value) => { events.push(['request', name]); return { settings: value } },
    setView: value => events.push(['view', value]),
    toast: (message, kind) => { assert.notEqual(kind, 'danger', message) }
  }
  const scope = Object.fromEntries(GENERATED_CONTROLLER_SCOPES.createSessionActions.map(name => [name, name in values ? values[name] : () => {}]))
  await createSessionActions(scope).completeOnboarding()
  assert.equal(current.onboardingComplete, true)
  assert.equal(current.networkMode, selectedMode)
  assert.equal(current.username, 'test_user')
  assert.ok(events.some(event => event[0] === 'view' && event[1] === 'home'))
  if (selectedMode === 'paused') assert.equal(events.some(event => event[0] === 'network'), false)
  else assert.deepEqual(events.find(event => event[0] === 'network'), ['network', selectedMode])
}
delete globalThis.window
{
  let current = { networkMode: 'paused', username: '', onboardingComplete: false };
  const events = [];
  globalThis.window = { gpq: {
    saveUiPreferences: async value => { current = value; return value; },
    setContentProtection: async () => {},
  } };
  const values = {
    onboardingDraft: { username: 'failure_test', networkMode: 'paused' },
    normalizeUsername: value => value,
    networkModeOf: value => value.networkMode,
    prefs: current,
    settingsDraft: {},
    request: async () => { throw new Error('Backend settings unavailable'); },
    setView: value => events.push(['view', value]),
    toast: (message, kind) => events.push(['toast', kind]),
  };
  const scope = Object.fromEntries(GENERATED_CONTROLLER_SCOPES.createSessionActions.map(name => [name, name in values ? values[name] : () => {}]));
  await createSessionActions(scope).completeOnboarding();
  assert.equal(current.onboardingComplete, false, 'Failed setup must not mark the profile complete');
  assert.equal(events.some(event => event[0] === 'view' && event[1] === 'home'), false);
  assert.ok(events.some(event => event[0] === 'toast' && event[1] === 'danger'));
  delete globalThis.window;
}
console.log('Ocra onboarding passed for offline, Tor, and direct selections.')
