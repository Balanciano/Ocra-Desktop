import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const diagnosticsRuntimeOperations = Object.freeze([
  'serviceBoundaries', 'app', 'clipboard', 'shell', 'exportDiagnostics', 'mainWindow', 'setRendererReady',
  'flushRendererEvents', 'applyContentProtection', 'setContentProtectionEnabled', 'contentProtectionEnabled',
  'contentProtectionStatus', 'diagnosticBuffer', 'appendDiagnostic', 'transferObserver', 'githubUpdater'
]);

export function createDiagnosticsRuntime(source) {
  return createSubsystemRuntime('Diagnostics', source, diagnosticsRuntimeOperations);
}
