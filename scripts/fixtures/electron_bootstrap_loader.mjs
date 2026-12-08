const electronStubUrl = new URL('./electron_bootstrap_stub.mjs', import.meta.url).href

export async function resolve(specifier, context, nextResolve) {
  if (specifier === 'electron') return { url: electronStubUrl, shortCircuit: true }
  return nextResolve(specifier, context)
}
