import { useEffect } from 'react';

export function useDismissibleDetails(ref) {
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const outside = event => {
      if (element.open && !element.contains(event.target)) element.open = false;
    };
    document.addEventListener('pointerdown', outside, true);
    document.addEventListener('focusin', outside);
    return () => {
      document.removeEventListener('pointerdown', outside, true);
      document.removeEventListener('focusin', outside);
    };
  }, [ref]);
}
