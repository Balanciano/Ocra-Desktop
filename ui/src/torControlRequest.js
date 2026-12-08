// Stored filesystem paths stay in the main process. Only explicitly issued
// capabilities may cross the renderer boundary as a cookie file selection.
export function torControlRequest(value = {}) {
  const { cookiePath, ...request } = value;
  return typeof cookiePath === 'string' && /^gpqfile:v1:[a-f0-9]{32}$/.test(cookiePath)
    ? { ...request, cookiePath }
    : request;
}
