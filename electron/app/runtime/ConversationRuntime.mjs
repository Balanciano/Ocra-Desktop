import { createSubsystemRuntime } from './SubsystemRuntime.mjs';

export const conversationRuntimeOperations = Object.freeze([
  'sanitizeConversationPolicy', 'groupEffectiveConversationPolicy', 'evaluateStoredConversationPolicy',
  'volatileHistoryVault', 'deletionLedger', 'publishDirectMailbox', 'syncDirectMailbox', 'mailboxResultTransport'
]);

export function createConversationRuntime(source) {
  return createSubsystemRuntime('Conversation', source, conversationRuntimeOperations);
}
