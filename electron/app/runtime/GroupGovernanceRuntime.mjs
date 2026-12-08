import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const groupGovernanceRuntimeOperations = Object.freeze([
  'loadGroups', 'saveGroup', 'deleteGroup', 'recordRouteAcknowledgement', 'createGroupMailboxIdentity',
  'publishGroupMailbox', 'syncGroupMailbox', 'createGroupGovernanceProposal', 'createGroupGovernanceVote',
  'finalizeGroupGovernance', 'applyGroupGovernance', 'verifyGroupGovernance', 'calculateGroupMulticastTopology',
  'createGroupBootstrapLink', 'publishGroupBootstrapJoin', 'syncGroupBootstrapRequestsMain',
  'publishGroupBootstrapAdmissionMain', 'syncGroupBootstrapAdmissionsMain', 'bootstrapAbuseGuard'
]);

export function createGroupGovernanceRuntime(source) {
  return createSubsystemRuntime('GroupGovernance', source, groupGovernanceRuntimeOperations);
}
