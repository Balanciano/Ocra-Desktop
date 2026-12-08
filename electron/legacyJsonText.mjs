export function stripLegacyJsonBom(value) {
  const text = String(value ?? '')
  if (text.charCodeAt(0) === 0xFEFF) return text.slice(1)
  if (text.startsWith('ï»¿')) return text.slice(3)
  return text
}

export function parseLegacyJsonText(value) {
  return JSON.parse(stripLegacyJsonBom(value))
}
