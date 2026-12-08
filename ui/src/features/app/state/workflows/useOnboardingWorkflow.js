import { useMemo } from 'react';
import { onboardingWorkflowReducer } from './reducers/onboardingWorkflowReducer.js';
import { useWorkflowReducer } from './workflowReducerTools.js';

export { onboardingMachine, onboardingWorkflowReducer } from './reducers/onboardingWorkflowReducer.js';

const setterMap = Object.freeze({
  role: 'setRole', offerCode: 'setOfferCode', answerCode: 'setAnswerCode', answerInput: 'setAnswerInput', joinOfferInput: 'setJoinOfferInput',
  hostStage: 'setHostStage', joinStage: 'setJoinStage', secure: 'setSecure', safetyCode: 'setSafetyCode', localVerified: 'setLocalVerified',
  peerVerified: 'setPeerVerified', peerName: 'setPeerName', peerDevice: 'setPeerDevice', contacts: 'setContacts', profileContact: 'setProfileContact',
  contactConsent: 'setContactConsent', connectMethod: 'setConnectMethod', contactLinkInput: 'setContactLinkInput', nostrContactId: 'setNostrContactId',
  dhtContactId: 'setDhtContactId', onionRole: 'setOnionRole', onionAddressInput: 'setOnionAddressInput', onionInviteCode: 'setOnionInviteCode',
  onionJoinInput: 'setOnionJoinInput', onboardingDraft: 'setOnboardingDraft', contactDraft: 'setContactDraft',
});

export function useOnboardingWorkflow(initialState) {
  const result = useWorkflowReducer(onboardingWorkflowReducer, initialState, setterMap);
  return useMemo(() => ({ ...result.state, ...result.bindings }), [result]);
}
