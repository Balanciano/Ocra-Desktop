import { createAuthenticationRuntime } from './AuthenticationRuntime.mjs';
import { createVaultRuntime } from './VaultRuntime.mjs';
import { createIdentityDeviceRuntime } from './IdentityDeviceRuntime.mjs';
import { createConversationRuntime } from './ConversationRuntime.mjs';
import { createGroupGovernanceRuntime } from './GroupGovernanceRuntime.mjs';
import { createOfflineDeliveryRuntime } from './OfflineDeliveryRuntime.mjs';
import { createFileTransferRuntime } from './FileTransferRuntime.mjs';
import { createCallRuntime } from './CallRuntime.mjs';
import { createNetworkModeRuntime } from './NetworkModeRuntime.mjs';
import { createDiagnosticsRuntime } from './DiagnosticsRuntime.mjs';

export const runtimeFactories = Object.freeze([
  createAuthenticationRuntime,
  createVaultRuntime,
  createIdentityDeviceRuntime,
  createConversationRuntime,
  createGroupGovernanceRuntime,
  createOfflineDeliveryRuntime,
  createFileTransferRuntime,
  createCallRuntime,
  createNetworkModeRuntime,
  createDiagnosticsRuntime,
]);

export function composeSubsystemRuntimes(source) {
  const runtimes = runtimeFactories.map(factory => factory(source));
  const owners = new Map();
  for (const runtime of runtimes) {
    for (const operation of runtime.operationNames) {
      if (owners.has(operation)) throw new Error(`Runtime operation ${operation} is owned by both ${owners.get(operation)} and ${runtime.name}`);
      owners.set(operation, runtime.name);
    }
  }
  const unowned = Object.keys(source).filter(operation => !owners.has(operation));
  if (unowned.length) throw new Error(`Runtime operations have no subsystem owner: ${unowned.join(', ')}`);
  return Object.freeze({
    runtimes: Object.freeze(Object.fromEntries(runtimes.map(runtime => [runtime.name, runtime]))),
    services: Object.freeze(Object.assign({}, ...runtimes.map(runtime => runtime.expose()))),
    ownership: Object.freeze(Object.fromEntries(owners)),
  });
}

export * from './AuthenticationRuntime.mjs';
export * from './VaultRuntime.mjs';
export * from './IdentityDeviceRuntime.mjs';
export * from './ConversationRuntime.mjs';
export * from './GroupGovernanceRuntime.mjs';
export * from './OfflineDeliveryRuntime.mjs';
export * from './FileTransferRuntime.mjs';
export * from './CallRuntime.mjs';
export * from './NetworkModeRuntime.mjs';
export * from './DiagnosticsRuntime.mjs';
