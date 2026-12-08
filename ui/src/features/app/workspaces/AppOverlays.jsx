import React from 'react';
import { NetworkModeOverlays } from './NetworkModeOverlays.jsx';
import { CallOverlays } from './CallOverlays.jsx';
import { LocalLinkOverlays } from './LocalLinkOverlays.jsx';
import { SecurityOverlays } from './SecurityOverlays.jsx';
import { ContactOverlays } from './ContactOverlays.jsx';
import { GroupOverlays } from './GroupOverlays.jsx';
import { ShellOverlays } from './ShellOverlays.jsx';

export function AppOverlays({ scope }) {
  return (
    <>
      <NetworkModeOverlays scope={scope} />
      <CallOverlays scope={scope} />
      <LocalLinkOverlays scope={scope} />
      <SecurityOverlays scope={scope} />
      <ContactOverlays scope={scope} />
      <GroupOverlays scope={scope} />
      <ShellOverlays scope={scope} />
    </>
  );
}
