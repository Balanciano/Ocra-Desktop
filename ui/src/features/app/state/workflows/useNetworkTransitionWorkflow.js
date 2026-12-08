import { useMemo } from 'react';
import { networkTransitionWorkflowReducer } from './reducers/networkTransitionWorkflowReducer.js';
import { useWorkflowReducer } from './workflowReducerTools.js';

export { networkTransitionMachine, networkTransitionWorkflowReducer } from './reducers/networkTransitionWorkflowReducer.js';

const setterMap = Object.freeze({
  settings: 'setSettings', settingsDraft: 'setSettingsDraft', prefs: 'setPrefs', prefsDraft: 'setPrefsDraft', webRtcStats: 'setWebRtcStats',
  mediaCrypto: 'setMediaCrypto', hardwareMedia: 'setHardwareMedia', shellDiagnostics: 'setShellDiagnostics', networkPrivacy: 'setNetworkPrivacy',
  torTest: 'setTorTest', torRuntime: 'setTorRuntime', rendezvousTest: 'setRendezvousTest', managedOnion: 'setManagedOnion', localRendezvous: 'setLocalRendezvous',
  nostrRendezvous: 'setNostrRendezvous', onionVirtualPort: 'setOnionVirtualPort', onionLocalPort: 'setOnionLocalPort', networkModeConfirm: 'setNetworkModeConfirm',
});

export function useNetworkTransitionWorkflow(initialState) {
  const result = useWorkflowReducer(networkTransitionWorkflowReducer, initialState, setterMap);
  return useMemo(() => ({ ...result.state, ...result.bindings }), [result]);
}
