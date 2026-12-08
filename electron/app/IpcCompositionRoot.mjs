import { TypedIpcRouter } from '../ipc/TypedIpcRouter.mjs';
import { registerControllers } from '../ipc/controllers/registerControllers.mjs';
import { createBackendController } from '../ipc/controllers/backendController.mjs';
import { createHistoryController } from '../ipc/controllers/historyController.mjs';
import { createIdentityController } from '../ipc/controllers/identityController.mjs';
import { createLifecycleController } from '../ipc/controllers/lifecycleController.mjs';
import { createLocalDataController } from '../ipc/controllers/localDataController.mjs';
import { createMessagingController } from '../ipc/controllers/messagingController.mjs';
import { createNetworkSecurityController } from '../ipc/controllers/networkSecurityController.mjs';
import { createTorController } from '../ipc/controllers/torController.mjs';
import { createTransferController } from '../ipc/controllers/transferController.mjs';

export function installIpcComposition({ ipcMain, authorize, services, presenceCapabilities = null, authorizePresenceIssue = null }) {
  const router = new TypedIpcRouter({ ipcMain, authorize, presenceCapabilities, authorizePresenceIssue });
  registerControllers(router, [
    createLifecycleController(services),
    createBackendController(services),
    createLocalDataController(services),
    createNetworkSecurityController(services),
    createIdentityController(services),
    createHistoryController(services),
    createTransferController(services),
    createMessagingController(services),
    createTorController(services)
  ]);
  router.install();
  return router;
}
