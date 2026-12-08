import { resolveValue } from './workflowStateTools.js';

export const recoveryMachine = Object.freeze({ states: Object.freeze(['idle', 'selecting', 'exporting', 'verifying', 'importing', 'saving-codes', 'failed']) });

function normalizeRecovery(previous, value) {
  const requested = resolveValue(previous, value);
  if (!requested || typeof requested !== 'object') return previous;
  let phase = String(requested.phase || previous.phase || 'idle');
  if (!recoveryMachine.states.includes(phase)) phase = requested.busy ? previous.phase || 'verifying' : 'idle';
  if (requested.busy === false && phase !== 'failed') phase = 'idle';
  return { ...previous, ...requested, phase };
}

export function recoveryWorkflowReducer(state, action) {
  if (action.type !== 'set' || action.field !== 'recoveryState') return state;
  const value = normalizeRecovery(state.recoveryState, action.value);
  if (Object.is(value, state.recoveryState)) return state;
  return { ...state, recoveryState: value };
}
