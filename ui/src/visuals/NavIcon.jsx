import React from 'react';
const paths = {
  close: <path d="m6 6 12 12M18 6 6 18" />,
  offline: <><path d="m3 3 18 18M2 8a16 16 0 0 1 4-2m4-1a16 16 0 0 1 12 3M5 12a11 11 0 0 1 4-2m5 0a11 11 0 0 1 5 2m-11 4a6 6 0 0 1 7-1m-3 5v.1" /></>,
  attachment: <path d="m9 12 7-7a4 4 0 0 1 6 6L11 22a6 6 0 0 1-8-8L14 3a2 2 0 0 1 3 3L6 17" />,
  smile: <><circle cx="12" cy="12" r="9"/><path d="M8 14a4 4 0 0 0 8 0M8 9v.1M16 9v.1"/></>,
  image: <><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8" cy="8" r="1.5"/><path d="m3 17 6-6 4 4 3-3 5 5"/></>,
  more: <><circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/></>,
  compose: <><path d="M14 4H5a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h13a2 2 0 0 0 2-2v-9M12 12l9-9-3-3-9 9-1 4 4-1Z" /></>,
  chevron: <path d="m9 6 6 6-6 6" />,
  back: <path d="m14 5-7 7 7 7M7 12h14" />,
  info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v.1"/></>,
  send: <path d="m3 3 19 9-19 9 4-9-4-9Zm4 9h15" />,
  search: <><circle cx="10" cy="10" r="6" /><path d="m15 15 6 6" /></>,
  phone: <path d="M5 3h4l2 5-3 2a16 16 0 0 0 6 6l2-3 5 2v4a2 2 0 0 1-2 2C10 21 3 14 3 5a2 2 0 0 1 2-2Z" />,
  video: <><rect x="3" y="5" width="12" height="14" rx="3" /><path d="m15 9 6-3v12l-6-3" /></>,
  microphone: <><rect x="9" y="2" width="6" height="12" rx="3" /><path d="M5 10v2a7 7 0 0 0 14 0v-2m-7 9v3m-4 0h8" /></>,
  headphones: <path d="M3 14v-2a9 9 0 0 1 18 0v2M3 13h4v8H5a2 2 0 0 1-2-2v-6Zm18 0h-4v8h2a2 2 0 0 0 2-2v-6Z" />,
  chat: <path d="M21 11a8 8 0 0 1-8 8H9l-6 3 2-6a8 8 0 1 1 16-5Z" />,
  contacts: <><circle cx="12" cy="7" r="4" /><path d="M4 22v-2a8 8 0 0 1 16 0v2" /></>,
  groups: <><circle cx="9" cy="7" r="4" /><path d="M2 22v-2a7 7 0 0 1 14 0v2m-1-19a4 4 0 0 1 0 8m3 3a7 7 0 0 1 4 6v2" /></>,
  files: <path d="M3 7V5a2 2 0 0 1 2-2h5l3 4h6a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Zm0 0h10" />,
  links: <><path d="m9 15-2 2a4 4 0 0 1-5-6l4-4a4 4 0 0 1 6 0m3 2 2-2a4 4 0 0 1 5 6l-4 4a4 4 0 0 1-6 0m-3-2 6-6" /></>,
  diagnostics: <path d="M3 3v18h18M7 15l4-5 4 3 6-9" />,
  privacy: <><circle cx="12" cy="12" r="9" /><path d="m16 8-2 6-6 2 2-6 6-2Z" /></>,
  settings: <><path d="m9 3 1-2h4l1 2 2 1 2-.3 2 3.5-1.3 1.7V12l1.3 1.7-2 3.5-2-.3-2 1-1 2.1h-4l-1-2.1-2-1-2 .3-2-3.5L4.3 12V9.9L3 8.2l2-3.5L7 5l2-2Z" transform="translate(0 1)"/><circle cx="12" cy="12" r="3.5" /></>,
  security: <><path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Z" /><path d="m8 12 3 3 5-6" /></>
};
export default function NavIcon({ name }) { return <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[name]}</svg>; }
