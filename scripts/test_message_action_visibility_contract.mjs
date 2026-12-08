import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const chat = fs.readFileSync(path.join(root, 'ui/src/features/app/views/ChatView.jsx'), 'utf8')
const css = fs.readFileSync(path.join(root, 'ui/src/styles.css'), 'utf8')
const bodyClose = chat.indexOf('</div>\n                <div className="message-actions" role="toolbar"')
if (bodyClose < 0) throw new Error('Message action toolbar must be a sibling of message-body')
if (!chat.includes('aria-label="Message actions"')) throw new Error('Message action toolbar must have an accessible label')
for (const label of ['aria-label="Reply"', 'aria-label="React"', 'aria-label="Edit"']) {
  if (!chat.includes(label)) throw new Error(`Missing accessible action: ${label}`)
}
const modernMatch = css.match(/\.message-actions \{\n  position:relative;[\s\S]*?\n\}/)
if (!modernMatch) throw new Error('Message action toolbar must remain in the message row flow')
const modern = modernMatch[0]
if (/top:\s*-/.test(modern)) throw new Error('Message action toolbar must not use a negative top offset')
if (!/visibility:\s*hidden/.test(modern) || !/pointer-events:\s*none/.test(modern)) throw new Error('Hidden toolbar must preserve layout without intercepting pointer input')
if (!css.includes('.message:hover .message-actions,.message:focus-within .message-actions')) throw new Error('Toolbar must be visible on hover and keyboard focus')
console.log('Message hover action viewport-visibility contract passed')
