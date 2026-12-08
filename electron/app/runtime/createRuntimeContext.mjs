export function createRuntimeContext(values, state = {}) {
  const context = Object.create(null);
  Object.assign(context, values);
  for (const [name, access] of Object.entries(state)) {
    if (!access || typeof access.get !== 'function') throw new Error(`Runtime state ${name} requires a getter`);
    Object.defineProperty(context, name, {
      enumerable: true,
      configurable: false,
      get: access.get,
      set: typeof access.set === 'function' ? access.set : undefined,
    });
  }
  return Object.seal(context);
}
