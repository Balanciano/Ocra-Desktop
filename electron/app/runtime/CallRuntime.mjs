import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const callRuntimeOperations = Object.freeze([
  'deriveGroupMediaMaterial', 'mediaAccelerationInfo', 'mediaRelayPool', 'desktopCapturer'
]);

export function createCallRuntime(source) {
  return createSubsystemRuntime('Call', source, callRuntimeOperations);
}
