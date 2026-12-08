import { resolveValue, transitionObject } from './workflowStateTools.js';

export const callMachine = Object.freeze({
  initial: 'idle',
  states: Object.freeze(['idle', 'preparing', 'calling', 'connecting', 'connected', 'recovering', 'ending']),
  transitions: Object.freeze({
    idle: Object.freeze(['preparing', 'calling', 'connecting', 'connected']),
    preparing: Object.freeze(['calling', 'connecting', 'connected', 'ending', 'idle']),
    calling: Object.freeze(['connecting', 'connected', 'ending', 'idle']),
    connecting: Object.freeze(['connected', 'calling', 'ending', 'idle']),
    connected: Object.freeze(['connecting', 'recovering', 'ending', 'idle']),
    recovering: Object.freeze(['connected', 'ending', 'idle']),
    ending: Object.freeze(['idle']),
  }),
});

export const directCallFields = Object.freeze([
  'call', 'incomingCall', 'localStream', 'remoteStream', 'remoteOnionMainUrl', 'remoteOnionMainKind', 'remoteOnionScreenUrl',
  'muted', 'deafened', 'cameraEnabled', 'screenSharing', 'screenPaused', 'screenSources', 'screenDialog', 'screenDialogTarget',
  'deviceList', 'recording',
]);

export const groupCallFields = Object.freeze([
  'groupCall', 'incomingGroupCall', 'groupLocalStream', 'groupRemoteStreams',
]);

function updateMachineField(state, field, value) {
  const previous = state[field];
  const next = resolveValue(previous, value);
  return transitionObject(previous, next, callMachine);
}

export function callWorkflowReducer(state, action) {
  if (action.type !== 'set') return state;
  if (action.field === 'call' || action.field === 'groupCall') {
    const value = updateMachineField(state, action.field, action.value);
    if (Object.is(value, state[action.field])) return state;
    return { ...state, [action.field]: value };
  }
  const previous = state[action.field];
  const value = resolveValue(previous, action.value);
  if (Object.is(previous, value)) return state;
  return { ...state, [action.field]: value };
}
