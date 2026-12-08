import { useMemo } from 'react';
import { recoveryWorkflowReducer } from './reducers/recoveryWorkflowReducer.js';
import { useWorkflowReducer } from './workflowReducerTools.js';

export { recoveryMachine, recoveryWorkflowReducer } from './reducers/recoveryWorkflowReducer.js';

const setterMap = Object.freeze({ recoveryState: 'setRecoveryState' });

export function useRecoveryWorkflow(initialState) {
  const normalized = useMemo(() => ({ recoveryState: { phase: 'idle', ...initialState.recoveryState } }), [initialState]);
  const result = useWorkflowReducer(recoveryWorkflowReducer, normalized, setterMap);
  return useMemo(() => ({ ...result.state, ...result.bindings }), [result]);
}
