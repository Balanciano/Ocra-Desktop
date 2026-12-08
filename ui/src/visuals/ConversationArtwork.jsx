import React, { useId } from 'react';
export default function ConversationArtwork() {
  const id = useId().replaceAll(':', '');
  return <svg className="conversation-artwork" width="150" height="122" viewBox="0 0 150 122" fill="none" aria-hidden="true">
    <defs><linearGradient id={`bubble-${id}`} x1="48" y1="12" x2="122" y2="94" gradientUnits="userSpaceOnUse"><stop stopColor="#95c8ec"/><stop offset="1" stopColor="#67a8db"/></linearGradient></defs>
    <path d="M12 58h49a17 17 0 0 1 17 17v22a17 17 0 0 1-17 17H30l-15 11v-12A17 17 0 0 1 0 97V75a17 17 0 0 1 12-17Z" fill="currentColor" opacity=".14" transform="translate(2 -8)"/>
    <path d="M57 14h55a20 20 0 0 1 20 20v20a20 20 0 0 1-16 20v13l-17-13H57a20 20 0 0 1-20-20V34a20 20 0 0 1 20-20Z" fill={`url(#bubble-${id})`}/>
    <circle cx="66" cy="44" r="5" fill="white"/><circle cx="85" cy="44" r="5" fill="white"/><circle cx="104" cy="44" r="5" fill="white"/>
  </svg>;
}
