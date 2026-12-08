import { useMemo, useReducer } from 'react';
import { callWorkflowReducer, directCallFields, groupCallFields } from './reducers/callWorkflowReducer.js';

export { callMachine, callWorkflowReducer, directCallFields, groupCallFields } from './reducers/callWorkflowReducer.js';

const directSetterMap = Object.freeze({
  call: 'setCall', incomingCall: 'setIncomingCall', localStream: 'setLocalStream', remoteStream: 'setRemoteStream',
  remoteOnionMainUrl: 'setRemoteOnionMainUrl', remoteOnionMainKind: 'setRemoteOnionMainKind', remoteOnionScreenUrl: 'setRemoteOnionScreenUrl',
  muted: 'setMuted', deafened: 'setDeafened', cameraEnabled: 'setCameraEnabled', screenSharing: 'setScreenSharing', screenPaused: 'setScreenPaused',
  screenSources: 'setScreenSources', screenDialog: 'setScreenDialog', screenDialogTarget: 'setScreenDialogTarget', deviceList: 'setDeviceList', recording: 'setRecording',
});

const groupSetterMap = Object.freeze({
  groupCall: 'setGroupCall', incomingGroupCall: 'setIncomingGroupCall', groupLocalStream: 'setGroupLocalStream', groupRemoteStreams: 'setGroupRemoteStreams',
});

export function useCallWorkflow(initialConversation, initialGroup) {
  const initial = useMemo(() => ({
    ...Object.fromEntries(directCallFields.map(field => [field, initialConversation[field]])),
    ...Object.fromEntries(groupCallFields.map(field => [field, initialGroup[field]])),
  }), [initialConversation, initialGroup]);
  const [state, dispatch] = useReducer(callWorkflowReducer, initial);
  const conversationBindings = useMemo(() => Object.fromEntries(Object.entries(directSetterMap).map(([field, setter]) => [setter, value => dispatch({ type: 'set', field, value })])), []);
  const groupBindings = useMemo(() => Object.fromEntries(Object.entries(groupSetterMap).map(([field, setter]) => [setter, value => dispatch({ type: 'set', field, value })])), []);
  const bindings = useMemo(() => ({ ...conversationBindings, ...groupBindings }), [conversationBindings, groupBindings]);
  const conversation = useMemo(() => Object.fromEntries(directCallFields.map(field => [field, state[field]])), [state]);
  const group = useMemo(() => Object.fromEntries(groupCallFields.map(field => [field, state[field]])), [state]);
  return useMemo(() => ({ conversation, group, conversationBindings, groupBindings, bindings }), [conversation, group, conversationBindings, groupBindings, bindings]);
}
