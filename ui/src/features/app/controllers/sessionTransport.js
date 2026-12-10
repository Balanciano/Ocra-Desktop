function explicitNetworkMode(prefs = {}) {
  if (['tor', 'paused', 'direct'].includes(prefs?.networkMode)) return prefs.networkMode;
  if (prefs?.torOnly) return 'tor';
  if (prefs?.directNetworkConsent) return 'direct';
  return '';
}

export function secureSessionTransport(diagnostics = {}, prefs = {}) {
  const mode = explicitNetworkMode(prefs);
  const nativeTransport = String(diagnostics?.transport || '');

  // Network policy is authoritative when it is explicit. A stale renderer
  // diagnostic must never make a Tor-only session emit direct WebRTC traffic.
  if (mode === 'paused') return '';
  if (mode === 'tor') return 'tor-onion-tcp';

  // Direct mode may still carry an explicitly selected onion session, so use
  // the native transport when it is known before falling back to direct.
  if (nativeTransport === 'tor-onion-tcp') return 'tor-onion-tcp';
  if (nativeTransport === 'direct-webrtc') return 'direct-webrtc';
  if (mode === 'direct') return 'direct-webrtc';

  // Legacy/early-startup callers without a persisted mode may rely on the
  // native session diagnostic once it becomes available.
  return '';
}

export function mediaTransportForSession(diagnostics = {}, prefs = {}) {
  const mode = explicitNetworkMode(prefs);
  if (mode === 'paused') return '';
  if (diagnostics?.transport === 'tor-onion-tcp') return 'onion-media-v1';
  if (diagnostics?.transport === 'direct-webrtc' && mode !== 'tor') return 'direct-webrtc';
  return '';
}
