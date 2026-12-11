import React from 'react';
import BrandMark from '../../../visuals/BrandMark.jsx';
import NavIcon from '../../../visuals/NavIcon.jsx';
import { StartupUpdateNotice } from './StartupUpdateNotice.jsx';

export function AppShell({ maximized, peerConnected, status, sandboxLabel, torNetworkEnabled, networkPaused, compromiseLocked, view, startupUpdatesEnabled, onMinimize, onMaximize, onClose, onOpenSettings, children }) {
  return (
    <div className={`app ${maximized ? 'maximized' : ''}`}>
      <header className="titlebar">
        <div className="title-drag">
          <BrandMark className="brand-mark" />
          <strong>Ocra</strong>
          {sandboxLabel && <span className="sandbox-pill">SANDBOX {sandboxLabel}</span>}
        </div>
        <div className="title-status">
          <i className={peerConnected ? 'online' : ''} />
          {status}
        </div>
        <div className="window-controls">
          <button aria-label="Minimize window" onClick={onMinimize}><NavIcon name="windowMinimize" /></button>
          <button aria-label={maximized ? 'Restore window' : 'Maximize window'} onClick={onMaximize}><NavIcon name={maximized ? 'windowRestore' : 'windowMaximize'} /></button>
          <button aria-label="Close window" className="close" onClick={onClose}><NavIcon name="close" /></button>
        </div>
      </header>
      {torNetworkEnabled && (
        <div className="tor-only-banner" role="status">
          <NavIcon name="security" />
          <strong>Tor enabled</strong>
          <span>Supported connections use Tor. Direct-only features are unavailable.</span>
          <button onClick={onOpenSettings}>Open Settings</button>
        </div>
      )}
      {!compromiseLocked && networkPaused && view !== 'onboarding' && (
        <div className="network-paused-banner" role="status">
          <NavIcon name="offline" />
          <strong>You’re offline</strong>
          <span>Enable networking in Settings when you’re ready to connect.</span>
          <button onClick={onOpenSettings}>Open Settings</button>
        </div>
      )}
      <StartupUpdateNotice enabled={startupUpdatesEnabled} />
      {children}
    </div>
  );
}
