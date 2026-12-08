import React, { useLayoutEffect, useRef, useState } from 'react';

export function useConversationScroll(messages, scope, search) {
  const { listRef, open } = search;
  const last = useRef(null);
  const pinned = useRef(true);
  const pending = useRef(new Set());
  const [newCount, setNewCount] = useState(0);
  const [nearEnd, setNearEnd] = useState(true);

  const clearNew = () => {
    if (!pending.current.size) return;
    pending.current.clear();
    setNewCount(0);
  };
  const jump = (focus = false) => {
    const list = listRef.current;
    if (!list) return;
    list.scrollTop = list.scrollHeight;
    pinned.current = true;
    setNearEnd(true);
    clearNew();
    if (focus) list.focus({ preventScroll: true });
  };

  useLayoutEffect(() => {
    const ids = new Set(messages.map(message => message.id));
    const previous = last.current;
    last.current = { scope, ids };
    if ((!previous || previous.scope !== scope) || (!open && pinned.current)) {
      jump();
      return;
    }
    for (const id of pending.current) if (!ids.has(id)) pending.current.delete(id);
    for (const id of ids) if (!previous.ids.has(id)) pending.current.add(id);
    setNewCount(pending.current.size);
  }, [messages, scope, open]);

  const updatePosition = () => {
    const list = listRef.current;
    if (!list) return;
    pinned.current = list.scrollHeight - list.scrollTop - list.clientHeight < 48;
    setNearEnd(pinned.current);
    if (pinned.current) clearNew();
  };
  return { nearEnd, newCount, jump, updatePosition };
}

export function JumpToLatest({ scroll, search }) {
  if (search.open || (scroll.nearEnd && !scroll.newCount)) return null;
  return <button className="conversation-jump" type="button" onClick={() => scroll.jump(true)}>
    {scroll.newCount ? `${scroll.newCount} new · Jump to latest` : 'Jump to latest'}
  </button>;
}
