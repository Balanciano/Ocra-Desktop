import React, { useEffect, useState } from 'react';
import BrandMark from '../../../visuals/BrandMark.jsx';

const networkModes = [
  ['tor', 'Tor', 'Route supported connections through Tor. Requires Tor to be installed and running.', 'PRIVATE ROUTING'],
  ['direct', 'Direct or my VPN', 'Connect using your internet connection. Ocra does not manage or verify your VPN.', 'DIRECT ROUTING'],
  ['paused', 'Set up offline', 'Open your workspace now. Choose a network mode later in Settings.', 'NO NETWORK ACCESS'],
];

export default function OnboardingView({ scope }) {
  const {
    sandboxLabel, sandboxExercise, completeOnboarding, installTorRuntime,
    normalizeUsername, onboardingDraft, runTorTest, setOnboardingDraft,
    torRuntime, torRuntimeBusy, torTest,
  } = scope;
  const [step, setStep] = useState(0);
  const [setupBusy, setSetupBusy] = useState(false);
  const sandboxUsername = /^[AB]$/.test(String(sandboxLabel || '').toUpperCase()) ? `Sandbox${String(sandboxLabel).toUpperCase()}` : '';
  useEffect(() => {
    if (!sandboxExercise || !sandboxUsername) return;
    setOnboardingDraft(previous => previous.username === sandboxUsername && previous.networkMode === 'direct' ? previous : { ...previous, username: sandboxUsername, networkMode: 'direct' });
  }, [sandboxExercise, sandboxUsername, setOnboardingDraft]);
  const usernameValid = Boolean(normalizeUsername(onboardingDraft.username));
  const finish = async event => {
    event.preventDefault();
    if (!usernameValid || setupBusy) return;
    if (step === 0) { setStep(1); return; }
    setSetupBusy(true);
    try { await completeOnboarding(); } finally { setSetupBusy(false); }
  };
  return <main className="first-run-shell setup-page">
    <section className="first-run-card setup-card">
      <div className="ocra-welcome"><BrandMark /><strong>Ocra</strong>{step === 1 ? <button type="button" className="flow-back setup-top-back" disabled={setupBusy} onClick={() => setStep(0)}>← Back</button> : <span>LOCAL SETUP</span>}</div>
      <ol className="setup-progress" aria-label="Setup progress"><li className={step === 0 ? 'current' : 'complete'} aria-current={step === 0 ? 'step' : undefined}><span>{step === 0 ? '1' : '✓'}</span>Your identity</li><li className={step === 1 ? 'current' : ''} aria-current={step === 1 ? 'step' : undefined}><span>2</span>Network</li></ol>
      <form onSubmit={finish} className="setup-form">
        {step === 0 ? <>
          <div className="setup-heading"><h1>What should we call you?</h1><p>This name identifies you to the people you connect with. No account or email required.</p></div>
          <label className="field" htmlFor="setup-username"><span>Username</span><input id="setup-username" autoFocus autoComplete="off" maxLength={20} value={onboardingDraft.username}
            onChange={event => setOnboardingDraft(previous => ({ ...previous, username: normalizeUsername(event.target.value) }))}
            placeholder="your_name" data-gpq-sandbox-username={sandboxExercise ? sandboxUsername || undefined : undefined} />
            <small>Up to 20 letters, numbers, periods, or underscores.</small></label>
        </> : <>
          <div className="setup-heading"><h1>How would you like to connect?</h1><p>Choose a network mode for <strong>@{onboardingDraft.username}</strong>. You can change this in Settings.</p></div>
          <fieldset className="setup-network-options"><legend>Network mode</legend>
            {networkModes.map(([id, title, detail, badge]) => <label key={id} className={onboardingDraft.networkMode === id ? 'selected' : ''}>
              <input type="radio" name="network-mode" value={id} checked={onboardingDraft.networkMode === id} disabled={setupBusy} onChange={() => setOnboardingDraft(previous => ({ ...previous, networkMode: id }))} />
              <span><strong>{title}</strong><small>{detail}</small></span><span className="mode-badge">{badge}</span>
            </label>)}
          </fieldset>
          {onboardingDraft.networkMode === 'tor' && <div className="setup-tor-info">
            <strong>{torRuntime.running ? 'Tor is running' : torRuntime.installed ? 'Tor is installed' : 'Tor will be set up when you finish'}</strong>
            <p>The first download connects directly to the Tor Project. Ocra verifies its signature before running it.</p>
            <details><summary>Tor tools</summary><div className="flow-actions"><button type="button" disabled={torRuntimeBusy || setupBusy} onClick={() => void installTorRuntime(false)}>Install or repair Tor</button><button type="button" disabled={torRuntimeBusy || setupBusy} onClick={runTorTest}>Test Tor</button></div>
              {torRuntime.detail && <p role="status">{torRuntime.detail}</p>}{torRuntimeBusy && <progress max="1" value={Number(torRuntime.progress || 0)} />}
            </details>{torTest.detail && <p role="status">{torTest.detail}</p>}
          </div>}
          <p className="setup-capture-note">Screen capture protection starts enabled. You can change it in Settings.</p>
        </>}
        <footer className="setup-actions">
          {step === 1 ? <button type="button" className="flow-back" disabled={setupBusy} onClick={() => setStep(0)}>← Back</button> : <span>Step 1 of 2</span>}
          <button type="submit" className="primary setup-button" disabled={!usernameValid || setupBusy || (step === 1 && onboardingDraft.networkMode === 'tor' && torRuntimeBusy)}>
            {setupBusy ? 'Setting up…' : step === 0 ? 'Continue →' : onboardingDraft.networkMode === 'tor' ? 'Finish setup and enable Tor' : 'Finish setup'}
          </button>
        </footer>
      </form>
    </section>
  </main>;
}
