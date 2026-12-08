import React, { useState } from 'react';

export default function CopyMessage({ text }) {
  const [feedback, setFeedback] = useState('');
  if (!text) return null;
  return <button type="button" title={feedback || 'Copy message text'} aria-label="Copy message text"
    onBlur={() => setFeedback('')}
    onClick={async () => {
      try {
        await window.gpq.copyText(text);
        setFeedback('Copied');
      } catch {
        setFeedback('Copy failed');
      }
    }}>
    <span role="status">{feedback || 'Copy'}</span>
  </button>;
}
