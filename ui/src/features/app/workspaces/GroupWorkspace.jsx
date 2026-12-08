import React from 'react';
import { GroupsView } from '../views/index.js';
import { GroupRoom } from './GroupRoom.jsx';

export function GroupWorkspace({ scope, room }) {
  return room ? <GroupRoom key={room.profileGroup.id} scope={room} /> : <GroupsView scope={scope} />;
}
