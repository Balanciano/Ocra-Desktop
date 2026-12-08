import path from 'node:path'

export function nativeEnvironment(executable, platform = process.platform, inherited = process.env) {
  const env = { ...inherited }
  if (platform === 'linux') env.LD_LIBRARY_PATH = [path.dirname(path.resolve(executable)), inherited.LD_LIBRARY_PATH].filter(Boolean).join(path.delimiter)
  return env
}
