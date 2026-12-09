import NavIcon from '../../../visuals/NavIcon.jsx';
import React from 'react';

export function ShellOverlays({ scope }) {
  const {
    dragging,
    Toasts,
    toasts,
  } = scope;
  return (
    <>
    {dragging && (
      <div className="drop-overlay">
        <span><NavIcon name="package" /></span>
        <strong>Drop to add this file to the encrypted queue</strong>
      </div>
    )}
    <Toasts values={toasts} />
    </>
  );
}
