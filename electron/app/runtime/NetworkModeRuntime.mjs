import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const networkModeRuntimeOperations = Object.freeze([
  'dispatchNativeRequest', 'ensureNativeOnionRuntime', 'backendRequest', 'restartBackend', 'backendReady', 'backendRestartAttempts', 'nativeSessionPool',
  'gatewayRoutesByNativeSession', 'onionGateway', 'networkQuiescenceRequests', 'setApplicationNetworkMode', 'networkMode',
  'clampNumber', 'reportNetworkPrivacyRoute', 'loadUiPreferences', 'saveUiPreferences', 'sanitizeUiPreferences',
  'configureChromiumNetworkPolicy', 'testTorSocks', 'testTorControl', 'torControlOptions', 'managedOnionStatus',
  'createManagedOnion', 'stopManagedOnion', 'torRuntimeLaunchOptions', 'saveTorRuntimePreferences', 'ensureManagedTorRuntime',
  'activeNetworkMode', 'managedTorRuntime', 'networkPrivacyMonitor'
]);

export function createNetworkModeRuntime(source) {
  return createSubsystemRuntime('NetworkMode', source, networkModeRuntimeOperations);
}
