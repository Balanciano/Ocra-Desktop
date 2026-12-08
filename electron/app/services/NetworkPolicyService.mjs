import { ServiceBoundary } from './ServiceBoundary.mjs';

export const networkPolicyOperations = Object.freeze([
  'setApplicationNetworkMode', 'networkMode', 'reportNetworkPrivacyRoute', 'configureChromiumNetworkPolicy', 'applyContentProtection', 'evaluateStoredConversationPolicy', 'sanitizeConversationPolicy', 'groupEffectiveConversationPolicy', 'testTorSocks', 'testTorControl', 'torControlOptions', 'managedOnionStatus', 'createManagedOnion', 'stopManagedOnion', 'torRuntimeLaunchOptions', 'saveTorRuntimePreferences', 'ensureManagedTorRuntime', 'activeNetworkMode', 'managedTorRuntime', 'networkPrivacyMonitor'
]);

export class NetworkPolicyService extends ServiceBoundary {
  constructor(operations) {
    super('NetworkPolicy', operations, networkPolicyOperations);
  }
}

export function createNetworkPolicyOperations(context) {
  async function setApplicationNetworkMode(modeValue) {
      const mode = ['tor', 'paused', 'direct'].includes(modeValue) ? modeValue : 'paused';
      const current = await context.loadUiPreferences();
      const currentMode = networkMode(current);
      if (mode === currentMode && context.activeNetworkMode === mode) {
          let stable = current;
          if (mode === 'tor') {
              stable = await ensureManagedTorRuntime(current, { installIfMissing: true });
              await testTorSocks(stable.torSocksHost, stable.torSocksPort);
              await context.testTorControl(torControlOptions(stable));
              stable = await context.saveUiPreferences({ ...stable, networkMode: 'tor', torOnly: true, directNetworkConsent: false });
          }
          else if (mode === 'direct') {
              const status = await context.managedTorRuntime?.status().catch(() => null);
              stable = status?.running ? await saveTorRuntimePreferences(status, current) : { ...current, torControlCookiePath: '' };
              stable = await context.saveUiPreferences({ ...stable, networkMode: 'direct', torOnly: false, directNetworkConsent: true });
          }
          context.activeNetworkMode = mode;
          await context.appendDiagnostic('network_mode_reaffirmed', { networkMode: mode });
          return stable;
      }
      context.activeNetworkMode = 'paused';
      await context.quiesceRendererNetworking();
      await context.disconnectAllNativeSessions();
      if (context.mainWindow && !context.mainWindow.isDestroyed())
          await configureChromiumNetworkPolicy(context.mainWindow.webContents.session, { ...current, networkMode: 'paused', torOnly: false, directNetworkConsent: false });
      try {
          await stopManagedOnion({ host: current.torControlHost, port: current.torControlPort, cookiePath: current.torControlCookiePath }, false);
      }
      catch { }
      await context.onionGateway.close().catch(() => { });
      let routed = await context.saveUiPreferences({ ...current, networkMode: 'paused', torOnly: false, directNetworkConsent: false });
      try {
          if (mode === 'tor') {
              routed = await ensureManagedTorRuntime(routed, { installIfMissing: true });
              await testTorSocks(routed.torSocksHost, routed.torSocksPort);
              await context.testTorControl(torControlOptions(routed));
          }
          else if (mode === 'paused') {
              await context.managedTorRuntime?.stop({ shutdown: true }).catch(() => { });
              routed = { ...routed, torControlCookiePath: '' };
          }
          else {
              const status = await context.managedTorRuntime?.status().catch(() => null);
              routed = status?.running ? await saveTorRuntimePreferences(status, routed) : { ...routed, torControlCookiePath: '' };
          }
          const saved = await context.saveUiPreferences({ ...routed, networkMode: mode, torOnly: mode === 'tor', directNetworkConsent: mode === 'direct' });
          if (context.mainWindow && !context.mainWindow.isDestroyed())
              await configureChromiumNetworkPolicy(context.mainWindow.webContents.session, saved);
          context.activeNetworkMode = mode;
          context.sendRendererEvent('networkModeChanged', { networkMode: mode, torOnly: mode === 'tor', directNetworkConsent: mode === 'direct' });
          if (mode !== 'paused' && saved.onionAutoStart && await context.loadManagedOnionCredential()) {
              try {
                  const onionPreferences = mode === 'direct' ? await ensureManagedTorRuntime(saved, { installIfMissing: true }) : saved;
                  const status = await createManagedOnion({ host: onionPreferences.torControlHost, port: onionPreferences.torControlPort, cookiePath: onionPreferences.torControlCookiePath, virtualPort: onionPreferences.onionVirtualPort, localPort: onionPreferences.onionLocalPort });
                  context.sendRendererEvent('managedOnionStatus', status);
              }
              catch (error) {
                  context.sendRendererEvent('managedOnionStatus', { configured: true, active: false, error: context.sanitizeDiagnosticText(error.message) });
              }
          }
          await context.appendDiagnostic('network_mode_changed', { networkMode: mode });
          await context.networkPrivacyMonitor?.refresh({ runLeakTest: true }).catch(error => context.appendDiagnostic('network_privacy_refresh_failed', { message: context.sanitizeDiagnosticText(error.message) }));
          return saved;
      }
      catch (error) {
          const paused = await context.saveUiPreferences({ ...routed, networkMode: 'paused', torOnly: false, directNetworkConsent: false });
          if (context.mainWindow && !context.mainWindow.isDestroyed())
              await configureChromiumNetworkPolicy(context.mainWindow.webContents.session, paused);
          context.activeNetworkMode = 'paused';
          context.sendRendererEvent('networkModeChanged', { networkMode: 'paused', torOnly: false, directNetworkConsent: false });
          await context.appendDiagnostic('network_mode_change_failed', { requestedMode: mode, message: context.sanitizeDiagnosticText(error.message) });
          await context.networkPrivacyMonitor?.refresh({ runLeakTest: true }).catch(() => { });
          throw error;
      }
  }

  function networkMode(value = {}) {
      if (['tor', 'paused', 'direct'].includes(value.networkMode))
          return value.networkMode;
      if (value.torOnly)
          return 'tor';
      if (value.directNetworkConsent)
          return 'direct';
      return 'paused';
  }

  function reportNetworkPrivacyRoute(value = {}) {
      if (!context.networkPrivacyMonitor)
          return null;
      return context.networkPrivacyMonitor.noteRoute({ ...value, throughTor: value.throughTor ?? context.activeNetworkMode === 'tor' });
  }

  async function configureChromiumNetworkPolicy(webSession, preferences) {
      const mode = networkMode(preferences);
      context.activeNetworkMode = mode;
      await webSession.setProxy(context.chromiumProxyConfiguration({ mode: mode === 'tor' ? 'tor' : 'direct', host: preferences.torSocksHost, port: preferences.torSocksPort }));
      await webSession.closeAllConnections();
  }

  function applyContentProtection(reason = 'runtime') {
      if (!context.mainWindow || context.mainWindow.isDestroyed())
          return false;
      try {
          context.mainWindow.setContentProtection(context.contentProtectionEnabled);
          context.contentProtectionLastAppliedAt = Date.now();
          context.contentProtectionLastReason = String(reason || 'runtime').slice(0, 80);
          context.contentProtectionLastError = '';
          return true;
      }
      catch (error) {
          context.contentProtectionLastError = String(error?.message || error || 'Unknown content-protection error').slice(0, 240);
          void context.appendDiagnostic('content_protection_apply_failed', { reason: String(reason || ''), error: context.contentProtectionLastError });
          return false;
      }
  }

  async function evaluateStoredConversationPolicy(value = {}) {
      context.assertCompromiseModeUnlocked();
      const stored = await context.resolveStoredConversationPolicy(value);
      const effective = context.strictestConversationPolicy(stored, value.participantPolicies || [], value.securityPolicy || null);
      const result = context.evaluateConversationPolicy(effective, {
          action: value.action,
          transport: value.transport,
          networkMode: context.activeNetworkMode,
          identityVerified: Boolean(value.identityVerified),
          captureProtectionEnabled: context.contentProtectionEnabled,
          protocolVersion: value.protocolVersion == null ? context.CURRENT_SECURITY_PROTOCOL_VERSION : Number(value.protocolVersion),
          fileSize: Number(value.fileSize || 0)
      });
      return { ...result, currentProtocolVersion: context.CURRENT_SECURITY_PROTOCOL_VERSION };
  }

  async function testTorSocks(hostValue, portValue, timeoutMs = 15000) {
      const host = context.validateLoopbackHost(hostValue);
      const port = Math.max(1, Math.min(65535, Number(portValue || 9050)));
      const deadlineMs = Math.max(3000, Math.min(30000, Number(timeoutMs) || 15000));
      const startedAt = Date.now();
      return await new Promise((resolve, reject) => {
          const socket = context.net.createConnection({ host, port });
          let settled = false;
          let resolveTimer = null;
          const finish = (error, value) => {
              if (settled) return;
              settled = true;
              clearTimeout(timeout);
              if (resolveTimer) clearTimeout(resolveTimer);
              socket.destroy();
              if (error) reject(error);
              else resolve(value);
          };
          const timeout = setTimeout(() => finish(new Error(`Timed out while contacting the Tor SOCKS proxy on ${host}:${port} after ${deadlineMs} ms`)), deadlineMs);
          let stage = 0;
          let buffer = Buffer.alloc(0);
          const fail = message => finish(new Error(message));
          socket.on('error', error => fail(`Tor SOCKS connection failed on ${host}:${port}: ${error.message}`));
          socket.on('connect', () => socket.write(Buffer.from([0x05, 0x01, 0x00])));
          socket.on('data', chunk => {
              buffer = Buffer.concat([buffer, chunk]);
              if (stage === 0 && buffer.length >= 2) {
                  if (buffer[0] !== 0x05 || buffer[1] !== 0x00)
                      return fail('The configured service did not accept unauthenticated SOCKS5');

                  // A successful SOCKS5 negotiation proves that the configured local
                  // proxy endpoint is alive. Managed-Tor readiness is established by
                  // the authenticated ControlPort bootstrap check in waitForTorRoute().
                  // Do not make startup depend on resolving one public hostname: a
                  // transient DNS failure at the chosen exit can occur even when Tor
                  // itself is fully bootstrapped and usable.
                  buffer = buffer.subarray(2);
                  const hostname = Buffer.from('check.torproject.org', 'ascii');
                  socket.write(Buffer.concat([Buffer.from([0x05, 0xF0, 0x00, 0x03, hostname.length]), hostname, Buffer.from([0x00, 0x00])]));
                  stage = 1;
                  resolveTimer = setTimeout(() => finish(null, {
                      ok: true,
                      host,
                      port,
                      latencyMs: Date.now() - startedAt,
                      resolveOk: null,
                      resolveReplyCode: null,
                      detail: 'Tor SOCKS5 is responsive. The optional Tor RESOLVE diagnostic did not answer promptly; managed Tor readiness is determined from the authenticated ControlPort bootstrap state.'
                  }), Math.min(2500, Math.max(750, Math.floor(deadlineMs / 4))));
                  return;
              }
              if (stage === 1 && buffer.length >= 4) {
                  const resolveOk = buffer[0] === 0x05 && buffer[1] === 0x00;
                  const replyCode = Number(buffer[1] ?? 0xff);
                  finish(null, {
                      ok: true,
                      host,
                      port,
                      latencyMs: Date.now() - startedAt,
                      resolveOk,
                      resolveReplyCode: replyCode,
                      detail: resolveOk
                          ? 'Tor SOCKS5 is responsive and Tor RESOLVE succeeded. This confirms the local Tor proxy path, not end-to-end anonymity.'
                          : `Tor SOCKS5 is responsive. The optional Tor RESOLVE diagnostic returned reply code ${replyCode}; managed Tor readiness is determined from the authenticated ControlPort bootstrap state.`
                  });
              }
          });
      });
  }

  function torControlOptions(value = {}) {
      return {
          host: context.validateLoopbackHost(value.host || value.torControlHost || '127.0.0.1'),
          port: Math.max(1, Math.min(65535, Number(value.port || value.torControlPort || 9051))),
          cookiePath: String(value.cookiePath || value.torControlCookiePath || '').trim().slice(0, 4096),
          password: String(value.password || '').slice(0, 1024),
          timeoutMs: 10000
      };
  }

  async function managedOnionStatus(value = {}) {
      const credential = await context.loadManagedOnionCredential();
      if (!credential)
          return { configured: false, active: false };
      let active = false;
      try {
          const detached = await context.listDetachedOnions(torControlOptions(value));
          active = detached.includes(credential.serviceId);
      }
      catch { }
      return { configured: true, active, onionAddress: credential.onionAddress, virtualPort: credential.virtualPort, localPort: credential.localPort, createdAt: credential.createdAt };
  }

  async function createManagedOnion(value = {}) {
      const control = torControlOptions(value);
      const virtualPort = Math.max(1, Math.min(65535, Number(value.virtualPort || 443)));
      const localPort = Math.max(1, Math.min(65535, Number(value.localPort || 17654)));
      const rotate = Boolean(value.rotate);
      const gateway = await context.onionGateway.listen(localPort);
      let stored = await context.loadManagedOnionCredential();
      if (rotate && stored) {
          try {
              await context.deleteOnionService(control, stored.serviceId);
          }
          catch { }
          await context.saveManagedOnionCredential(null);
          stored = null;
      }
      if (stored) {
          try {
              const detached = await context.listDetachedOnions(control);
              if (detached.includes(stored.serviceId) && stored.virtualPort === virtualPort && stored.localPort === localPort) {
                  return { configured: true, active: true, onionAddress: stored.onionAddress, virtualPort, localPort, restored: true };
              }
              if (detached.includes(stored.serviceId))
                  await context.deleteOnionService(control, stored.serviceId);
          }
          catch { }
      }
      const created = await context.nativeVaultCrypto.createOnionService(control, { handle: stored?.handle || '', virtualPort, localPort, localHost: gateway.host });
      const credential = { version: 2, serviceId: created.serviceId, handle: created.handle, virtualPort, localPort, createdAt: stored?.createdAt || new Date().toISOString() };
      await context.saveManagedOnionCredential(credential);
      return { configured: true, active: true, onionAddress: created.onionAddress, virtualPort, localPort, restored: Boolean(stored) };
  }

  async function stopManagedOnion(value = {}, destroyKey = false) {
      const stored = await context.loadManagedOnionCredential();
      if (!stored) {
          await context.disconnectAllNativeSessions();
          await context.onionGateway.close().catch(() => { });
          return { configured: false, active: false };
      }
      try {
          await context.deleteOnionService(torControlOptions(value), stored.serviceId);
      }
      catch (error) {
          if (!destroyKey)
              throw error;
      }
      await context.disconnectAllNativeSessions();
      await context.onionGateway.close().catch(() => { });
      if (destroyKey) {
          await context.nativeVaultCrypto.destroy(stored.handle).catch(() => { });
          await context.saveManagedOnionCredential(null);
      }
      return { configured: !destroyKey, active: false, onionAddress: destroyKey ? '' : stored.onionAddress, virtualPort: stored.virtualPort, localPort: stored.localPort };
  }

  async function waitForTorRoute(status, timeoutMs = 180000) {
      const deadline = Date.now() + Math.max(15000, Number(timeoutMs) || 180000);
      const controlOptions = {
          host: context.validateLoopbackHost(status.controlHost || '127.0.0.1'),
          port: Math.max(1, Math.min(65535, Number(status.controlPort || 9051))),
          cookiePath: String(status.cookiePath || '').trim().slice(0, 4096),
          timeoutMs: 10000
      };
      let lastError = null;
      let lastProgress = null;
      while (Date.now() < deadline) {
          try {
              const control = await context.testTorControl(controlOptions);
              if (Number.isFinite(control?.bootstrapProgress)) lastProgress = Number(control.bootstrapProgress);
              if (lastProgress != null && lastProgress < 100) {
                  await new Promise(resolve => setTimeout(resolve, 1500));
                  continue;
              }
              await testTorSocks(status.socksHost || '127.0.0.1', status.socksPort || 9050, 15000);
              return { ...status, bootstrapProgress: lastProgress ?? 100 };
          }
          catch (error) {
              lastError = error;
              await new Promise(resolve => setTimeout(resolve, 1500));
          }
      }
      const progress = lastProgress == null ? 'unknown' : `${lastProgress}%`;
      throw new Error(`Tor did not establish a usable SOCKS route before the readiness deadline (bootstrap ${progress}): ${lastError?.message || 'unknown route failure'}`);
  }

  function torRuntimeLaunchOptions(preferences = {}) {
      return {
          socksPort: Math.max(1, Math.min(65535, Number(preferences.torSocksPort || 9050))),
          controlPort: Math.max(1, Math.min(65535, Number(preferences.torControlPort || 9051)))
      };
  }

  async function saveTorRuntimePreferences(status, sourcePreferences = null) {
      const latest = await context.loadUiPreferences();
      const current = { ...(sourcePreferences || {}), ...latest };
      const saved = await context.saveUiPreferences({
          ...current,
          torSocksHost: status.socksHost || '127.0.0.1',
          torSocksPort: status.socksPort || current.torSocksPort || 9050,
          torControlHost: status.controlHost || '127.0.0.1',
          torControlPort: status.controlPort || current.torControlPort || 9051,
          torControlCookiePath: status.cookiePath || current.torControlCookiePath || '',
          torBinaryPath: status.binaryPath || current.torBinaryPath || '',
          torRuntimeManaged: status.managed !== false,
          torRuntimeAutoStart: true
      });
      return saved;
  }

  async function verifyManagedTorStatus(status) {
      return await waitForTorRoute(status, 180000);
  }

  async function ensureManagedTorRuntime(preferences, options = {}) {
      if (!context.managedTorRuntime)
          throw new Error('The managed Tor runtime is not initialized');
      const launch = torRuntimeLaunchOptions(preferences);
      let status;
      try {
          status = await context.managedTorRuntime.start(launch);
      }
      catch (error) {
          if (!options.installIfMissing)
              throw error;
          status = await context.managedTorRuntime.installOrRepair({ ...launch, forceDownload: Boolean(options.forceDownload) });
      }
      try {
          await verifyManagedTorStatus(status);
      }
      catch (firstError) {
          await context.managedTorRuntime.stop({ shutdown: true, suppressStatus: true }).catch(() => {});
          status = await context.managedTorRuntime.start({ ...launch, forceRestart: true });
          try {
              await verifyManagedTorStatus(status);
          }
          catch (secondError) {
              throw new Error(`Managed Tor became unavailable after restart: ${secondError.message || firstError.message}`);
          }
      }
      const saved = await saveTorRuntimePreferences(status, preferences);
      if (context.mainWindow && !context.mainWindow.isDestroyed())
          await configureChromiumNetworkPolicy(context.mainWindow.webContents.session, saved);
      return saved;
  }

  return Object.freeze({
    setApplicationNetworkMode,
    networkMode,
    reportNetworkPrivacyRoute,
    configureChromiumNetworkPolicy,
    applyContentProtection,
    evaluateStoredConversationPolicy,
    sanitizeConversationPolicy: context.sanitizeConversationPolicy,
    groupEffectiveConversationPolicy: context.groupEffectiveConversationPolicy,
    testTorSocks,
    testTorControl: context.testTorControl,
    torControlOptions,
    managedOnionStatus,
    createManagedOnion,
    stopManagedOnion,
    torRuntimeLaunchOptions,
    saveTorRuntimePreferences,
    ensureManagedTorRuntime,
    activeNetworkMode: () => context.activeNetworkMode,
    managedTorRuntime: () => context.managedTorRuntime,
    networkPrivacyMonitor: () => context.networkPrivacyMonitor,
  });
}
