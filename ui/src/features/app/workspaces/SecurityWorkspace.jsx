import React from 'react';
import { SecurityView } from '../views/index.js';
import { RecoveryWorkspace } from './RecoveryWorkspace.jsx';

export function SecurityWorkspace({ scope }) {
  return <RecoveryWorkspace><SecurityView scope={scope} /></RecoveryWorkspace>;
}
