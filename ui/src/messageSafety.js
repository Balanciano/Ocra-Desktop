export const MAX_CHAT_CODE_UNITS = 4000
export const MAX_CHAT_UTF8_BYTES = 16384
export const MAX_CHAT_LINES = 128
export const MAX_VISIBLE_MESSAGES = 500
export const MAX_EMOJI_ALIAS_LENGTH = 32

const encoder = new TextEncoder()
const markPattern = /\p{Mark}/u

function isAsciiAliasCharacter(code) {
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 43 || code === 45 || code === 95
}

function isBidiControl(codePoint) {
  return codePoint === 0x061c || codePoint === 0x200e || codePoint === 0x200f || (codePoint >= 0x202a && codePoint <= 0x202e) || (codePoint >= 0x2066 && codePoint <= 0x2069)
}

function isZeroWidthFormat(codePoint) {
  return codePoint === 0x200b || codePoint === 0x200c || codePoint === 0x200d || codePoint === 0x2060 || codePoint === 0xfeff
}

function appendWithinLimits(output, character, state) {
  const encodedLength = encoder.encode(character).length
  if (state.codeUnits + character.length > MAX_CHAT_CODE_UNITS || state.bytes + encodedLength > MAX_CHAT_UTF8_BYTES) return false
  output.push(character)
  state.codeUnits += character.length
  state.bytes += encodedLength
  return true
}

export function sanitizeChatText(value) {
  const source = String(value ?? '').slice(0, MAX_CHAT_UTF8_BYTES * 2)
  const output = []
  const state = { codeUnits: 0, bytes: 0 }
  let lines = 1
  let combiningRun = 0
  let zeroWidthRun = 0

  for (let index = 0; index < source.length;) {
    let character = source[index]
    const firstCode = source.charCodeAt(index)
    if (firstCode === 13) {
      character = '\n'
      index += source.charCodeAt(index + 1) === 10 ? 2 : 1
    } else {
      const codePoint = source.codePointAt(index)
      character = String.fromCodePoint(codePoint)
      index += character.length
    }

    const codePoint = character.codePointAt(0)
    if (isBidiControl(codePoint)) continue
    if ((codePoint < 0x20 && character !== '\n' && character !== '\t') || codePoint === 0x7f) continue

    if (character === '\n') {
      combiningRun = 0
      zeroWidthRun = 0
      if (lines >= MAX_CHAT_LINES) continue
      lines += 1
    }

    if (markPattern.test(character)) {
      combiningRun += 1
      if (combiningRun > 8) continue
    } else {
      combiningRun = 0
    }

    if (isZeroWidthFormat(codePoint)) {
      zeroWidthRun += 1
      if (zeroWidthRun > 4) continue
    } else {
      zeroWidthRun = 0
    }

    if (!appendWithinLimits(output, character, state)) break
  }

  return output.join('')
}

export function expandEmojiShortcodes(value, emojiByAlias) {
  const source = sanitizeChatText(value)
  if (!source.includes(':')) return source
  const output = []
  let index = 0

  while (index < source.length) {
    if (source.charCodeAt(index) !== 58) {
      output.push(source[index])
      index += 1
      continue
    }

    const aliasStart = index + 1
    let cursor = aliasStart
    while (cursor < source.length && cursor - aliasStart <= MAX_EMOJI_ALIAS_LENGTH && isAsciiAliasCharacter(source.charCodeAt(cursor))) cursor += 1
    const aliasLength = cursor - aliasStart
    if (aliasLength > 0 && aliasLength <= MAX_EMOJI_ALIAS_LENGTH && source.charCodeAt(cursor) === 58) {
      const alias = source.slice(aliasStart, cursor).toLowerCase()
      const emoji = emojiByAlias.get(alias)
      if (emoji) {
        output.push(emoji)
        index = cursor + 1
        continue
      }
    }

    output.push(':')
    index += 1
  }

  return sanitizeChatText(output.join(''))
}

export function prepareChatText(value, emojiByAlias) {
  return expandEmojiShortcodes(value, emojiByAlias).trim()
}

export function boundVisibleMessages(messages) {
  if (messages.length <= MAX_VISIBLE_MESSAGES) return messages
  return messages.slice(messages.length - MAX_VISIBLE_MESSAGES)
}
