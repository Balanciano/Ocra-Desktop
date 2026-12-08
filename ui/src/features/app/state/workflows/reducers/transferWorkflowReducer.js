import { resolveValue } from './workflowStateTools.js';

export const transferMachine = Object.freeze({
  states: Object.freeze(['queued', 'hashing', 'offering', 'offered', 'waiting', 'active', 'transferring', 'paused', 'complete', 'failed', 'declined', 'peer-mismatch']),
  terminal: Object.freeze(['complete', 'failed', 'declined']),
});

function normalizeTransfer(previous, next) {
  if (!next || typeof next !== 'object') return previous;
  const status = String(next.status || previous?.status || 'queued');
  if (!transferMachine.states.includes(status)) return previous;
  if (transferMachine.terminal.includes(previous?.status) && previous.status !== status && status !== 'queued') return previous;
  return { ...previous, ...next, status };
}

function normalizeTransferList(previous, next) {
  if (!Array.isArray(next)) return previous;
  const byId = new Map((Array.isArray(previous) ? previous : []).map(item => [item?.id || item?.transferId, item]));
  return next.map(item => {
    const id = item?.id || item?.transferId;
    return normalizeTransfer(byId.get(id) || {}, item);
  });
}

export function transferWorkflowReducer(state, action) {
  if (action.type !== 'set') return state;
  const previous = state[action.field];
  const requested = resolveValue(previous, action.value);
  const value = action.field === 'transfers' || action.field === 'transferQueue' ? normalizeTransferList(previous, requested) : requested;
  if (Object.is(previous, value)) return state;
  return { ...state, [action.field]: value };
}
