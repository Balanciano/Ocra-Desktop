import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(fileURLToPath(import.meta.url))
const normalized = value => value.split(path.sep).join('/')

function manualChunks(id) {
  const file = normalized(id)
  if (file.includes('/node_modules/react/') || file.includes('/node_modules/react-dom/') || file.includes('/node_modules/scheduler/')) return 'react-vendor'
  if (file.includes('/ui/src/visuals/')) return 'app-visuals'
  if (file.includes('/ui/src/features/app/controllers/')) return 'app-controllers'
  if (file.includes('/ui/src/features/app/workspaces/')) return 'app-workspaces'
  if (file.includes('/ui/src/features/app/views/')) return 'app-views'
  if (/\/ui\/src\/(secureRelayGroupMedia|torGroupMedia|relayGroupMedia|groupMeshMedia|highPrivacyRelayProtocol)\.(js|jsx)$/.test(file)) return 'media-runtime'
}

export default defineConfig({
  root: path.join(root, 'ui'),
  plugins: [react()],
  base: './',
  server: { host: '127.1.0.1', port: 5173, strictPort: true },
  build: {
    outDir: path.join(root, 'dist-ui'),
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: { output: { manualChunks } }
  }
})
