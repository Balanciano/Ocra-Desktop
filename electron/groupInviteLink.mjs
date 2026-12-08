const prefix = 'ocra://group/join?invite='
const codePattern = /^GPQG4:[A-Za-z0-9_-]+$/
export const maximumGroupInviteInput = prefix.length + 32768 + 2

export function groupInviteCode(value) {
  const input = String(value || '').trim()
  if (input.length > maximumGroupInviteInput) throw new Error('This group invitation is too long.')
  let code
  try {
    code = input.startsWith(prefix) ? decodeURIComponent(input.slice(prefix.length)) : input
  } catch {
    throw new Error('Paste an Ocra group invite link or a GPQG4 code.')
  }
  if (code.length > 32768 || !codePattern.test(code)) throw new Error('Paste an Ocra group invite link or a GPQG4 code.')
  return code
}

export function groupInviteLink(value) {
  return prefix + encodeURIComponent(groupInviteCode(value))
}

export function groupInviteFromArguments(args) {
  const link = args.find(value => typeof value === 'string' && value.startsWith(prefix))
  if (!link) return ''
  try { return groupInviteCode(link) } catch { return '' }
}
