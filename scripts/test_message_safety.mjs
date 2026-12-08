import assert from 'node:assert/strict'
import { performance } from 'node:perf_hooks'
import {
  MAX_CHAT_CODE_UNITS,
  MAX_CHAT_LINES,
  MAX_VISIBLE_MESSAGES,
  boundVisibleMessages,
  expandEmojiShortcodes,
  prepareChatText,
  sanitizeChatText
} from '../ui/src/messageSafety.js'

const emoji = new Map([['joy', '😂'], ['heart', '❤️'], ['+1', '👍']])

assert.equal(prepareChatText('<+4444444444a>', emoji), '<+4444444444a>')
assert.equal(prepareChatText('<script>alert(1)</script>', emoji), '<script>alert(1)</script>')
assert.equal(prepareChatText('hello :joy:', emoji), 'hello 😂')
assert.equal(prepareChatText(':+444444444444444444444444444444444444444444444444:', emoji).includes(':'), true)
assert.equal(sanitizeChatText('a\u202eb').includes('\u202e'), false)
assert.equal(sanitizeChatText(`a${'\u0301'.repeat(200)}`).length <= 9, true)
assert.equal(sanitizeChatText(Array(400).fill('line').join('\n')).split('\n').length <= MAX_CHAT_LINES, true)
assert.equal(sanitizeChatText('x'.repeat(200000)).length, MAX_CHAT_CODE_UNITS)
assert.equal(boundVisibleMessages(Array.from({ length: 900 }, (_, id) => ({ id }))).length, MAX_VISIBLE_MESSAGES)

const hostile = `${'<+4444444444a>'.repeat(25000)}${':'.repeat(25000)}${'\u0301'.repeat(25000)}`
const started = performance.now()
for (let index = 0; index < 100; index += 1) prepareChatText(hostile, emoji)
const elapsed = performance.now() - started
assert.ok(elapsed < 2500, `message parser took ${elapsed.toFixed(1)} ms`)

process.stdout.write(`Message safety tests passed in ${elapsed.toFixed(1)} ms\n`)
