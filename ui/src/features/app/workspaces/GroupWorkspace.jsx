import React from 'react';
import { GroupsView } from '../views/index.js';

export function GroupWorkspace({ scope, callStage = null }) {
  return <>{callStage}<GroupsView scope={scope} /></>;
}
