export function isNonExpiringMessage(expiresAt) {
  return expiresAt == null || expiresAt === '' || expiresAt === 0 || expiresAt === '0'
}

export function isMessageVisibleAt(expiresAt, now = Date.now()) {
  if (isNonExpiringMessage(expiresAt)) return true
  const value = Number(expiresAt)
  return Number.isFinite(value) && value > Number(now)
}

export function isMessageExpiredAt(expiresAt, now = Date.now()) {
  if (isNonExpiringMessage(expiresAt)) return false
  const value = Number(expiresAt)
  return !Number.isFinite(value) || value <= Number(now)
}
