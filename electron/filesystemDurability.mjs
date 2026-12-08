import fs from 'node:fs'

const unsupportedWindowsDirectorySyncCodes = new Set(['EPERM', 'EINVAL', 'ENOSYS', 'ENOTSUP'])

export function isUnsupportedDirectorySyncError(error, platform = process.platform) {
  return platform === 'win32' && unsupportedWindowsDirectorySyncCodes.has(String(error?.code || ''))
}

export async function syncDirectory(directory, options = {}) {
  const platform = String(options.platform || process.platform)
  const openDirectory = typeof options.openDirectory === 'function'
    ? options.openDirectory
    : value => fs.promises.open(value, fs.constants.O_RDONLY)
  const handle = await openDirectory(directory)
  try {
    try {
      await handle.sync()
      return true
    } catch (error) {
      if (isUnsupportedDirectorySyncError(error, platform)) return false
      throw error
    }
  } finally {
    await handle.close()
  }
}

export const filesystemDurabilityConstants = Object.freeze({
  unsupportedWindowsDirectorySyncCodes: Object.freeze([...unsupportedWindowsDirectorySyncCodes])
})
