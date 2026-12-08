import React, { useLayoutEffect, useRef } from 'react';
import { createPortal } from 'react-dom';

export function ConversationActions({ target, onClose, onOpen, onDetails, onRemove }) {
  const popup = useRef(null);
  useLayoutEffect(() => {
    const menu = popup.current;
    menu.style.left = Math.max(8, Math.min(target.x, innerWidth - menu.offsetWidth - 8)) + 'px';
    menu.style.top = Math.max(8, Math.min(target.y, innerHeight - menu.offsetHeight - 8)) + 'px';
    menu.firstElementChild.focus({ preventScroll: true });
    const dismissOutside = event => {
      if (event.button === 2 || menu.contains(event.target)) return;
      if (target.trigger.matches('.conversation-more') && target.trigger.contains(event.target)) return;
      onClose();
    };
    document.addEventListener('pointerdown', dismissOutside, true);
    window.addEventListener('resize', onClose);
    return () => {
      document.removeEventListener('pointerdown', dismissOutside, true);
      window.removeEventListener('resize', onClose);
    };
  }, [target, onClose]);

  const choose = action => {
    target.trigger.focus({ preventScroll: true });
    onClose();
    action(target.contact);
  };
  return createPortal(<div ref={popup} className="conversation-actions-menu" role="menu" aria-label="Saved connection actions"
    onKeyDown={event => {
      if (event.key === 'Escape' || event.key === 'Tab') {
        if (event.key === 'Escape') event.preventDefault();
        target.trigger.focus({ preventScroll: true });
        onClose();
        return;
      }
      const buttons = Array.from(event.currentTarget.children);
      const index = buttons.indexOf(document.activeElement);
      const next = { ArrowDown: (index + 1) % buttons.length, ArrowUp: (index + buttons.length - 1) % buttons.length, Home: 0, End: buttons.length - 1 }[event.key];
      if (next == null) return;
      event.preventDefault();
      buttons[next].focus();
    }}>
    <button type="button" role="menuitem" tabIndex={-1} onClick={() => choose(onOpen)}>Open conversation</button>
    <button type="button" role="menuitem" tabIndex={-1} onClick={() => choose(onDetails)}>Connection details</button>
    <button type="button" role="menuitem" tabIndex={-1} className="danger-text" onClick={() => choose(onRemove)}>Delete saved connection…</button>
  </div>, document.body);
}
