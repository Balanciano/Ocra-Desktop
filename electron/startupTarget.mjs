import path from 'node:path'

export function startupTarget({ root, packaged, devUrl, exists }) {
  if (devUrl) {
    if (packaged) throw new Error('Development URLs are disabled in the packaged app.')
    const url = new URL(devUrl)
    if (url.protocol !== 'http:' || !['127.0.0.1', '127.1.0.1', 'localhost', '[::1]'].includes(url.hostname) || url.username || url.password) throw new Error('The development server must use a local HTTP address.')
    return { kind: 'url', value: url.href }
  }
  const file = path.join(root, 'dist-ui', 'index.html')
  if (!exists(file)) throw new Error('The Ocra interface is missing. Run BUILD_AND_RUN.bat to build the complete app.')
  return { kind: 'file', value: file }
}
