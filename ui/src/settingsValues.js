// Preference stores may rebuild objects or reorder keys during a native save.
// Compare JSON-compatible values so that only real edits stay pending.
export function sameSettingsValues(left, right) {
  if (Object.is(left, right)) return true;
  if (!left || !right || typeof left !== 'object' || typeof right !== 'object') return false;
  if (Array.isArray(left) !== Array.isArray(right)) return false;
  if (Array.isArray(left)) return left.length === right.length && left.every((value, index) => sameSettingsValues(value, right[index]));
  const keys = Object.keys(left).filter(key => left[key] !== undefined);
  const otherKeys = Object.keys(right).filter(key => right[key] !== undefined);
  return keys.length === otherKeys.length && keys.every(key => Object.hasOwn(right, key) && sameSettingsValues(left[key], right[key]));
}

export function reconcileSettingsDraft(current, submitted, saved, observed = submitted) {
  const result = { ...saved };
  for (const key of Object.keys(current)) {
    if (!sameSettingsValues(current[key], submitted[key]) && !sameSettingsValues(current[key], observed[key])) result[key] = current[key];
  }
  return result;
}
export const appearanceKeys = Object.freeze([
  'theme', 'density', 'fontScale', 'highContrast', 'colorBlindMode', 'reducedMotion', 'underlineLinks'
]);

export function appearanceValues(preferences) {
  return Object.fromEntries(appearanceKeys.map(key => [key, preferences[key]]));
}

