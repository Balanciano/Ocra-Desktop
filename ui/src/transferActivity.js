export function transferActivity(item, now = Date.now()) {
  const status = item.status || item.state;
  if (['complete', 'failed', 'declined', 'peer-mismatch'].includes(status)) return null;
  if (item.paused || status === 'paused') return 'Paused';
  if (status === 'offered') return item.sending ? 'Awaiting acceptance' : 'Awaiting your approval';
  if (!['active', 'transferring', 'waiting'].includes(status)) return null;
  const completed = Number(item.completed || 0);
  const elapsed = Math.max(0, now - Number(item.lastProgressAt || item.acceptedAt || item.updatedAt || now));
  if (!completed) return elapsed >= 30000 ? 'Waiting for data · no bytes received yet' : 'Starting transfer…';
  return elapsed >= 15000 ? 'Waiting for more data…' : null;
}
