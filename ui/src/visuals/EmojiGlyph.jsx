import React from 'react';

export default function EmojiGlyph({ emoji }) {
  // Chromium may pick a system color font for an explicit emoji variation.
  // Change presentation only. Callers keep transmitting the original emoji.
  return <span className="emoji-glyph">{emoji.replaceAll('\uFE0F', '')}</span>;
}
