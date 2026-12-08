import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { MarkdownLite } from '../../../markdownLite.jsx';

const formats = [
  ['Bold', '**'], ['Italic', '*'], ['Underline', '__'],
  ['Strikethrough', '~~'], ['Inline code', '`'], ['Spoiler', '||'],
];

export function useComposerFormatting(inputRef, draft, onChange, limit, scope) {
  const selection = useRef(null);
  const [preview, setPreview] = useState(false);
  useEffect(() => setPreview(false), [scope]);
  useLayoutEffect(() => {
    const next = selection.current;
    if (!next) return;
    selection.current = null;
    if (draft === next.value) inputRef.current?.setSelectionRange(next.start, next.end);
  }, [draft, inputRef]);

  const apply = marker => {
    const input = inputRef.current;
    if (!input || input.disabled) return false;
    const { selectionStart: start, selectionEnd: end } = input;
    const selected = draft.slice(start, end);
    const formatted = selected
      ? selected.split('\n').map(line => line.trim() ? marker + line + marker : line).join('\n')
      : marker + marker;
    if (formatted === selected) return false;
    const value = draft.slice(0, start) + formatted + draft.slice(end);
    if (value.length > limit) return false;
    selection.current = {
      value,
      start: formatted.startsWith(marker) ? start + marker.length : start,
      end: start + formatted.length - (formatted.endsWith(marker) ? marker.length : 0),
    };
    input.focus({ preventScroll: true });
    onChange(value);
    return true;
  };
  const shortcut = event => {
    if (!(event.ctrlKey || event.metaKey) || event.shiftKey || event.altKey) return;
    const marker = { b: '**', i: '*', u: '__' }[event.key.toLowerCase()];
    if (marker && apply(marker)) event.preventDefault();
  };
  return { apply, shortcut, preview, setPreview, canApply: marker => draft.length + marker.length * 2 <= limit };
}

export function ComposerFormatting({ formatting, draft, disabled }) {
  return <div className="composer-formatting">
    <details>
      <summary>Format message</summary>
      <div className="composer-format-actions">
        {formats.map(([label, marker]) => <button key={label} type="button"
          disabled={disabled || !formatting.canApply(marker)}
          onClick={() => formatting.apply(marker)}>{label}</button>)}
      </div>
    </details>
    <button type="button" disabled={!draft.trim()} aria-pressed={formatting.preview && Boolean(draft.trim())}
      onClick={() => formatting.setPreview(!formatting.preview)}>Preview message</button>
    {formatting.preview && draft.trim() && <div className="composer-preview" role="region" aria-label="Message preview">
      <MarkdownLite text={draft} />
    </div>}
  </div>;
}
