import React from 'react';

export function Comment({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function FromUrl() {
  const q = new URLSearchParams(window.location.search).get('q');
  return <div dangerouslySetInnerHTML={{ __html: q }} />;  // expect: CWE-79
}

export function Safe() {
  const q = new URLSearchParams(window.location.search).get('q');
  return <div>{q}</div>;
}
