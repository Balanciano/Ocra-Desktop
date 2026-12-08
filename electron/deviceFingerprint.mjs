export function canonicalDeviceFingerprint(value) {
  const fingerprint = String(value || '').replace(/[:-]/g, '').toLowerCase();
  return /^[a-f0-9]{64}$/.test(fingerprint) ? fingerprint : '';
}

export function sameDeviceFingerprint(left, right) {
  const fingerprint = canonicalDeviceFingerprint(left);
  return Boolean(fingerprint && fingerprint === canonicalDeviceFingerprint(right));
}
