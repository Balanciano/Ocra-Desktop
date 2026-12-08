import { useMemo } from 'react';
import { transferWorkflowReducer } from './reducers/transferWorkflowReducer.js';
import { useWorkflowReducer } from './workflowReducerTools.js';

export { transferMachine, transferWorkflowReducer } from './reducers/transferWorkflowReducer.js';

const setterMap = Object.freeze({ transfers: 'setTransfers', transferQueue: 'setTransferQueue', defender: 'setDefender' });

export function useTransferWorkflow(initialState) {
  const result = useWorkflowReducer(transferWorkflowReducer, initialState, setterMap);
  return useMemo(() => ({ ...result.state, ...result.bindings }), [result]);
}
