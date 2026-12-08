export function resolveValue(previous, value) {
  return typeof value === 'function' ? value(previous) : value;
}

export function transitionObject(previous, next, machine) {
  if (!next || typeof next !== 'object') return previous;
  const currentState = String(previous?.state || machine.initial);
  const nextState = String(next.state || currentState);
  if (!machine.states.includes(nextState)) return previous;
  const allowed = machine.transitions[currentState] || machine.states;
  if (currentState !== nextState && !allowed.includes(nextState)) return previous;
  return { ...previous, ...next, state: nextState };
}
