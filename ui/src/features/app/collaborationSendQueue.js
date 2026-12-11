export function collaborationWirePayload(payload) {
  if (payload.event.kind !== 'deletion_batch') return payload
  return {
    ...payload,
    event: {
      ...payload.event,
      operations: payload.event.operations.map(({ id, kind, createdAt, targetId, transferId }) => ({
        id, kind, createdAt,
        ...(kind === 'delete_message' || kind === 'delete_file' ? { targetId } : {}),
        ...(kind === 'delete_file' ? { transferId } : {})
      }))
    }
  }
}

export function createCollaborationSendQueue(maximumPending = 64) {
  let tail = Promise.resolve()
  let pending = 0
  return (send, sessionIsCurrent) => {
    const assertCurrentSession = () => {
      if (!sessionIsCurrent()) throw new Error('The secure conversation changed before the event could be sent.')
    }
    if (pending >= maximumPending) return Promise.reject(new Error('This conversation has too many pending collaboration events. Try again shortly.'))
    pending += 1
    const operation = tail.then(() => {
      assertCurrentSession()
      return send()
    }).finally(() => { pending -= 1 })
    tail = operation.catch(() => {})
    return operation
  }
}
