import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const authenticationRuntimeOperations = Object.freeze([
  'compromiseModeStatus', 'configureCompromiseMode', 'activateCompromiseMode', 'unlockCompromiseMode'
]);

export function createAuthenticationRuntime(source) {
  return createSubsystemRuntime('Authentication', source, authenticationRuntimeOperations);
}
