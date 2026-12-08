import { assertControllerContract } from '../generated/controllerBindings.mjs'

export function registerControllers(router, controllers) {
  for (const controllerDefinition of controllers) {
    if (!controllerDefinition || typeof controllerDefinition !== 'object') throw new Error('Invalid IPC controller')
    router.registerController(controllerDefinition.name, controllerDefinition.handlers)
  }
  router.assertComplete()
  return router
}

export function controller(name, handlers) {
  assertControllerContract(name, handlers)
  return Object.freeze({ name, handlers: Object.freeze({ ...handlers }) })
}
