import { resolveValue } from './workflowStateTools.js';

export const networkTransitionMachine = Object.freeze({ modes: Object.freeze(['', 'tor', 'direct', 'paused']) });

export function networkTransitionWorkflowReducer(state, action) {
  if (action.type !== 'set') return state;
  const previous = state[action.field];
  let value = resolveValue(previous, action.value);
  if (action.field === 'networkModeConfirm') {
    value = String(value || '');
    if (!networkTransitionMachine.modes.includes(value)) return state;
  }
  if (Object.is(previous, value)) return state;
  return { ...state, [action.field]: value };
}
