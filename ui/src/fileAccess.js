export const isFileHandle = value => typeof value === 'string' && /^gpqfile:v1:[a-f0-9]{32}$/.test(value);

export function requireFileHandle(value) {
  if (!isFileHandle(value)) throw new Error('File access is unavailable. Choose the file again before retrying.');
  return value;
}
