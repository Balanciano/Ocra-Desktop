import NavIcon from '../../../visuals/NavIcon.jsx';
import React, { useEffect, useState } from 'react';

const statuses = {
  preparing: 'Opening call devices',
  calling: 'Waiting for an answer',
  connecting: 'Establishing encrypted media',
  connected: 'Connected',
  recovering: 'Reconnecting media',
  ending: 'Ending call',
};

function formatDuration(seconds) {
  const time = [Math.floor(seconds / 60), seconds % 60].map(value => String(value).padStart(2, '0'));
  return time.join(':');
}

export function CallDetails({ call, stats, volume, hasVolumeOverride, setVolume, resync, saveData, setSaveData, selfViewHidden, setSelfViewHidden, hasSelfView, compact, onToggleCompact, focusRemote, onFocusRemote, fitRemote, onFitRemote, hasRemoteVideo, pushToTalkKey, talkControl, muted, toast }) {
  const [now, setNow] = useState(() => performance.now());
  const active = ['connected', 'recovering'].includes(call.state);
  const direct = call.transport === 'direct-webrtc';
  const route = direct ? 'Direct WebRTC' : 'Tor onion';
  const crypto = direct ? 'GPQ-Media/2' : 'GPQ-AEAD/3';
  const status = statuses[call.state];
  const duration = call.connectedAt != null ? Math.max(0, Math.floor((now - call.connectedAt) / 1000)) : 0;
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(performance.now()), 1000);
    return () => clearInterval(timer);
  }, [active]);

  const metrics = direct && stats.sampled ? [
    ['Round-trip time', stats.rttMs > 0 ? `${Math.round(stats.rttMs)} ms` : '—'],
    ['Jitter', `${stats.jitterMs.toFixed(1)} ms`],
    ['Receive loss', `${stats.packetLoss.toFixed(1)}%`],
    ['Send loss', `${stats.sendLoss.toFixed(1)}%`],
    ['Upload', `${Math.round(stats.bitrate / 1000)} kbps`],
  ] : [];
  const cameraQuality = { normal: 'Normal', reduced: 'Reduced', 'voice-first': 'Voice priority' }[stats.cameraQuality];
  if (direct && cameraQuality) metrics.push(['Camera quality', cameraQuality]);

  const copy = async () => {
    const lines = [
      'Ocra call diagnostics',
      `Transport: ${route}`,
      `Media protection: ${crypto}`,
      `Status: ${status}`,
      `Duration: ${formatDuration(duration)}`,
      ...metrics.map(([label, value]) => `${label}: ${value}`),
    ];
    try {
      await window.gpq.copyText(lines.join('\n'));
      toast('Call diagnostics copied.');
    } catch {
      toast('Clipboard access is unavailable.', 'danger');
    }
  };

  return (
    <>
      <div className="call-status">
        <span role="status">{status}</span>
        {active && <time aria-label="Call duration">{formatDuration(duration)}</time>}
        {pushToTalkKey && <button type="button" disabled={muted} className={talkControl.talking ? 'talking' : undefined}
          aria-label="Hold to talk" title={`Keyboard shortcut: ${pushToTalkKey}`}
          onPointerDown={event => {
            if (event.button !== 0 || !event.isPrimary) return;
            event.currentTarget.setPointerCapture(event.pointerId);
            talkControl.press();
          }}
          onPointerUp={talkControl.release}
          onLostPointerCapture={talkControl.release}
          onPointerCancel={talkControl.release}
          onBlur={talkControl.release}
          onKeyDown={event => {
            if (![' ', 'Enter'].includes(event.key)) return;
            event.preventDefault();
            if (!event.repeat) talkControl.press();
          }}
          onKeyUp={event => { if ([' ', 'Enter'].includes(event.key)) talkControl.release(); }}>
          {talkControl.talking ? 'Microphone live' : 'Hold to talk'}
        </button>}
        <button type="button" aria-pressed={compact} onClick={onToggleCompact}>
          {compact ? 'Expand call' : 'Compact call'}
        </button>
      </div>
      <details className="call-details">
        <summary className="quality-badge" aria-label="Call details"><NavIcon name="lock" /> {crypto} · {route}</summary>
        <div className="call-details-panel">
          {metrics.length > 0 && <dl>
            {metrics.map(([label, value]) => <React.Fragment key={label}><dt>{label}</dt><dd>{value}</dd></React.Fragment>)}
          </dl>}
          <label className="call-volume-control">
            <span>Call volume <b>{volume}%</b></span>
            <input type="range" aria-label="Call volume" min="0" max="100" value={volume}
              onChange={event => setVolume(Number(event.target.value))} />
          </label>
          <div className="call-volume-presets" role="group" aria-label="Call volume presets">
            {[25, 50, 100].map(level => <button type="button" key={level} aria-pressed={volume === level}
              onClick={() => setVolume(level)}>{level}%</button>)}
          </div>
          {hasVolumeOverride && <button type="button" onClick={() => setVolume(null)}>Use saved volume</button>}
          {resync && <button type="button" onClick={resync}>Catch up to live</button>}
          {direct && <label>
            <input type="checkbox" checked={saveData} onChange={event => setSaveData(event.target.checked)} />
            Use less camera data
          </label>}
          {hasSelfView && <button type="button" onClick={() => setSelfViewHidden(!selfViewHidden)}>
            {selfViewHidden ? 'Show self-view' : 'Hide self-view'}
          </button>}
          {!compact && (hasRemoteVideo || focusRemote) &&
            <button type="button" onClick={() => onFocusRemote(!focusRemote)}>
              {focusRemote ? 'Show both participants' : 'Focus remote video'}
            </button>}
          {!compact && hasRemoteVideo &&
            <label><input type="checkbox" checked={fitRemote} onChange={event => onFitRemote(event.target.checked)} /> Fit remote video</label>}
          <button type="button" onClick={() => void copy()}>Copy call diagnostics</button>
        </div>
      </details>
    </>
  );
}
