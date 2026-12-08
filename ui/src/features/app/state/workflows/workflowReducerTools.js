import { useMemo, useReducer } from 'react';
import { resolveValue } from './reducers/workflowStateTools.js';

export { resolveValue, transitionObject } from './reducers/workflowStateTools.js';

export function setField(state, action) {
  if (action.type !== 'set') return state;
  const previous = state[action.field];
  const value = resolveValue(previous, action.value);
  if (Object.is(previous, value)) return state;
  return { ...state, [action.field]: value };
}

export function createBindings(dispatch, setterMap) {
  return Object.fromEntries(Object.entries(setterMap).map(([field, setter]) => [setter, value => dispatch({ type: 'set', field, value })]));
}

export function useWorkflowReducer(reducer, initialState, setterMap) {
  const [state, dispatch] = useReducer(reducer, initialState);
  const bindings = useMemo(() => createBindings(dispatch, setterMap), [dispatch, setterMap]);
  return useMemo(() => ({ state, bindings }), [state, bindings]);
}
