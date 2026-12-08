const stub = new URL('./electron_startup_failure_stub.mjs', import.meta.url).href

export async function resolve(specifier, context, nextResolve) {
  if (specifier === 'electron') return { url: stub, shortCircuit: true }
  return nextResolve(specifier, context)
}

export async function load(url, context, nextLoad) {
  if (process.env.OCRA_TEST_FAILURE === 'import' && url.endsWith('/electron/MainProcessRuntime.mjs')) return { format: 'module', source: 'throw new Error("Injected main runtime import failure")', shortCircuit: true }
  return nextLoad(url, context)
}
