import { resolveValue } from './workflowStateTools.js';

export const onboardingMachine = Object.freeze({
  stages: Object.freeze(['idle', 'gathering', 'answer', 'connecting']),
  transitions: Object.freeze({
    idle: Object.freeze(['gathering', 'answer', 'connecting']),
    gathering: Object.freeze(['answer', 'connecting', 'idle']),
    answer: Object.freeze(['connecting', 'gathering', 'idle']),
    connecting: Object.freeze(['answer', 'idle']),
  }),
});

function nextStage(previous, value) {
  const next = String(resolveValue(previous, value));
  if (!onboardingMachine.stages.includes(next)) return previous;
  if (next === previous || onboardingMachine.transitions[previous]?.includes(next)) return next;
  return previous;
}

export function onboardingWorkflowReducer(state, action) {
  if (action.type !== 'set') return state;
  const previous = state[action.field];
  const value = action.field === 'hostStage' || action.field === 'joinStage' ? nextStage(previous, action.value) : resolveValue(previous, action.value);
  if (Object.is(previous, value)) return state;
  return { ...state, [action.field]: value };
}
