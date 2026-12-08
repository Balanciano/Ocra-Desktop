import React from 'react';

export default class RenderBoundary extends React.Component {
  state = { failed: false, exporting: false, exportFailed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return <section className="render-failure" role="alert">
      <span className="eyebrow">WORKSPACE RECOVERY</span>
      <h1>This view couldn’t load.</h1>
      <p>Reload the interface to try again. If the problem returns, export diagnostics to help investigate it. Reloading may discard an unsent draft.</p>
      <div className="flow-actions"><button className="primary" onClick={() => window.location.reload()}>Reload interface</button>
        {window.gpq && <button disabled={this.state.exporting} onClick={async () => {
          this.setState({ exporting: true, exportFailed: false });
          try { await window.gpq.exportDiagnostics(); } catch { this.setState({ exportFailed: true }); }
          finally { this.setState({ exporting: false }); }
        }}>{this.state.exporting ? 'Exporting…' : 'Export diagnostics'}</button>}</div>
      {this.state.exportFailed && <p>Diagnostics could not be exported. Restart Ocra and try again.</p>}
    </section>;
  }
}
