import React from 'react';
export default function BrandMark({ className = '' }) {
  return <span className={`brand-logo ${className}`} aria-hidden="true"><img className="brand-light" src="./logo-light.svg" alt="" /><img className="brand-dark" src="./logo-dark.svg" alt="" /></span>;
}
