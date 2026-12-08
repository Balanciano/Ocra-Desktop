import { useLayoutEffect, useRef } from 'react';

// Grow with the draft and available width, then scroll inside the composer.
export function useAutoSizingTextarea(ref, value) {
  const resizeRef = useRef(() => {});
  useLayoutEffect(() => {
    const input = ref.current;
    if (!input) return;
    let frame = 0;
    let active = true;
    const resize = () => {
      if (!input.getClientRects().length) return;
      input.style.height = 'auto';
      const style = getComputedStyle(input);
      const border = parseFloat(style.borderTopWidth) + parseFloat(style.borderBottomWidth);
      const limit = parseFloat(style.maxHeight) || 160;
      const height = Math.min(input.scrollHeight + border, limit);
      input.style.height = `${height}px`;
      input.style.overflowY = input.scrollHeight + border > height + 1 ? 'auto' : 'hidden';
    };
    resizeRef.current = resize;
    const schedule = () => { if (!frame) frame = requestAnimationFrame(() => { frame = 0; resize(); }); };
    let width = input.getBoundingClientRect().width;
    const observer = new ResizeObserver(entries => {
      const nextWidth = entries[0].target.getBoundingClientRect().width;
      if (nextWidth !== width) { width = nextWidth; schedule(); }
    });
    observer.observe(input);
    const appearance = new MutationObserver(schedule);
    appearance.observe(document.documentElement, { attributes: true, attributeFilter: ['style', 'class'] });
    document.fonts?.ready.then(() => { if (active) schedule(); });
    return () => { active = false; cancelAnimationFrame(frame); observer.disconnect(); appearance.disconnect(); resizeRef.current = () => {}; };
  }, [ref]);
  useLayoutEffect(() => { resizeRef.current(); }, [value]);
}
