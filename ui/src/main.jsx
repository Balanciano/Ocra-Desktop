import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.jsx'
import RenderBoundary from './RenderBoundary.jsx'
import './styles.css'
import './glass.css'
import './connection-flows.css'
import './workspace.css'
import './messenger.css'
import './reference-theme.css'

const rootElement = document.getElementById('root')
const root = createRoot(rootElement)

if (!window.gpq) {
  root.render(
    <div style={{ minHeight: '100vh', boxSizing: 'border-box', display: 'grid', placeItems: 'center', padding: 32, background: '#101114', color: '#f2f4f8', fontFamily: 'system-ui, sans-serif' }}>
      <div style={{ width: 'min(720px, 100%)', border: '1px solid #353a44', borderRadius: 16, padding: 24, background: '#17191e' }}>
        <h1 style={{ margin: '0 0 12px', fontSize: 22 }}>Ocra could not load its secure desktop bridge</h1>
        <p style={{ margin: 0, lineHeight: 1.55, color: '#c8ccd4' }}>The renderer loaded, but the sandboxed Electron preload did not expose <code>window.gpq</code>. Close this client and review the sandbox diagnostics or rebuild the packaged application.</p>
      </div>
    </div>
  )
} else {
  root.render(<React.StrictMode><RenderBoundary><App /></RenderBoundary></React.StrictMode>)
}
