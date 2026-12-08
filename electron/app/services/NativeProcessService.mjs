import { ServiceBoundary } from './ServiceBoundary.mjs';

export const nativeProcessOperations = Object.freeze([
  'dispatchNativeRequest', 'backendRequest', 'restartBackend', 'flushRendererEvents', 'setRendererReady', 'backendReady', 'backendRestartAttempts', 'nativeSessionPool', 'mainWindow', 'ensureNativeOnionRuntime'
]);

export class NativeProcessService extends ServiceBoundary {
  constructor(operations) {
    super('NativeProcess', operations, nativeProcessOperations);
  }
}

export function createNativeProcessOperations(context) {
  async function ensureNativeOnionRuntime(requester) {
      let preferences = await context.loadUiPreferences();
      const mode = ['tor', 'paused', 'direct'].includes(preferences.networkMode) ? preferences.networkMode : preferences.torOnly ? 'tor' : preferences.directNetworkConsent ? 'direct' : 'paused';
      if (mode === 'paused')
          preferences = await context.setApplicationNetworkMode('tor');
      else
          preferences = await context.ensureManagedTorRuntime(preferences, { installIfMissing: true });
      await context.testTorSocks(preferences.torSocksHost, preferences.torSocksPort);
      await context.testTorControl({
          host: context.validateLoopbackHost(preferences.torControlHost || '127.0.0.1'),
          port: Math.max(1, Math.min(65535, Number(preferences.torControlPort || 9051))),
          cookiePath: String(preferences.torControlCookiePath || '').trim().slice(0, 4096),
          timeoutMs: 10000
      });
      const state = await requester('getState', {});
      const settings = state?.settings && typeof state.settings === 'object' ? state.settings : {};
      await requester('saveSettings', { ...settings, torOnly: true, torSocksHost: preferences.torSocksHost, torSocksPort: preferences.torSocksPort });
      return preferences;
  }
  async function dispatchNativeRequest(requester, command, payload = {}, nativeSessionId = 'primary') {
      const sourcePayload = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
      const securityContext = sourcePayload.securityContext && typeof sourcePayload.securityContext === 'object' ? sourcePayload.securityContext : null;
      const nativePayload = { ...sourcePayload };
      delete nativePayload.securityContext;
      if (command === 'shareLocalPort')
          nativePayload.profile = await context.authorizeLocalLinkCapability(nativePayload.profile || {}, securityContext);
      if (securityContext) {
          const decision = await context.evaluateStoredConversationPolicy(securityContext);
          if (!decision.ok)
              throw new Error(decision.violations.join('. '));
      }
      if (['createOnionOffer', 'joinOnion'].includes(command))
          await ensureNativeOnionRuntime(requester);
      context.requireBackendNetworkCommand(command, nativePayload);
      const startedAt = Date.now();
      let result;
      if (command === 'createOnionOffer')
          result = await context.createMultiplexedOnionOffer(requester, nativePayload, nativeSessionId);
      else
          result = await requester(command, nativePayload);
      if (['createOnionOffer', 'joinOnion'].includes(command))
          context.reportNetworkPrivacyRoute({ channel: 'chat', transport: 'onion', latencyMs: Date.now() - startedAt, success: true });
      else if (['createOffer', 'createAnswer', 'applyAnswer'].includes(command))
          context.reportNetworkPrivacyRoute({ channel: 'chat', transport: 'webrtc', latencyMs: Date.now() - startedAt, success: true, failoverReason: context.activeNetworkMode === 'direct' ? 'Direct WebRTC was explicitly selected.' : '' });
      else if (command === 'shareLocalPort')
          context.reportNetworkPrivacyRoute({ channel: 'chat', transport: 'lan', latencyMs: Date.now() - startedAt, success: true });
      if (command === 'disconnect' || command === 'panicWipe' || command === 'shutdown') {
          const route = context.gatewayRoutesByNativeSession.get(nativeSessionId);
          if (route)
              context.onionGateway.unregister(route);
          context.gatewayRoutesByNativeSession.delete(nativeSessionId);
          context.reportNetworkPrivacyRoute({ channel: 'chat', transport: context.activeNetworkMode === 'paused' ? 'paused' : 'unknown', success: false, failoverReason: command === 'disconnect' ? 'The peer session disconnected.' : 'The networking session was closed.' });
      }
      return result;
  }

  function backendRequest(command, payload = {}) {
      return new Promise((resolve, reject) => {
          if (!context.backend || context.backend.killed || !context.backend.stdin.writable) {
              reject(new Error('The secure C++ backend is not running'));
              return;
          }
          const id = context.randomUUID();
          const timer = setTimeout(() => {
              context.pending.delete(id);
              reject(new Error(`The backend did not respond to ${command}`));
          }, 60000);
          context.pending.set(id, { resolve, reject, timer, command: String(command || 'unknown').slice(0, 120) });
          context.backend.stdin.write(`${JSON.stringify({ id, command, payload })}\n`, error => {
              if (!error)
                  return;
              clearTimeout(timer);
              context.pending.delete(id);
              reject(error);
          });
      });
  }

  async function restartBackend() {
      context.backendRestartAttempts = 0;
      if (context.backendRestartTimer) {
          clearTimeout(context.backendRestartTimer);
          context.backendRestartTimer = null;
      }
      if (context.backend && !context.backend.killed) {
          try {
              context.backend.kill();
          }
          catch { }
          context.backend = null;
      }
      await new Promise(resolve => setTimeout(resolve, 150));
      context.startBackend();
      return true;
  }

  function flushRendererEvents() {
      if (!context.mainWindow || context.mainWindow.isDestroyed())
          return;
      const contextRendererId = Number(context.mainWindow.webContents.id || 0);
      while (context.queuedEvents.length > 0) {
          const message = context.queuedEvents.shift();
          try {
              const exposedPayload = context.fileCapabilities.expose(message.payload, { context: { channel: message.channel, rendererId: contextRendererId } });
              context.typedIpcRouter.emit(context.mainWindow.webContents, message.channel, exposedPayload);
          }
          catch (error) {
              const eventName = String(message.channel || '').replace(/^event:/, '').slice(0, 120);
              const detail = context.sanitizeDiagnosticText(error?.message || String(error || 'Unknown queued renderer event delivery failure'));
              void context.appendDiagnostic('renderer_event_queue_delivery_failed', { event: eventName, detail, nativeSessionId: String(message.payload?.nativeSessionId || '') });
              if (eventName !== 'protocolError') {
                  context.sendRendererEvent('protocolError', {
                      message: `Queued renderer event ${eventName} failed strict IPC validation: ${detail}`.slice(0, 4096),
                      ...(String(message.payload?.nativeSessionId || '').match(/^[0-9a-fA-F-]{36}$/) ? { nativeSessionId: String(message.payload.nativeSessionId) } : {})
                  });
              }
          }
      }
  }

  return Object.freeze({
    dispatchNativeRequest,
    ensureNativeOnionRuntime,
    backendRequest,
    restartBackend,
    flushRendererEvents,
    setRendererReady: value => { context.rendererReady = Boolean(value); },
    backendReady: () => context.backendReady,
    backendRestartAttempts: () => context.backendRestartAttempts,
    nativeSessionPool: () => context.nativeSessionPool,
    mainWindow: () => context.mainWindow,
  });
}
