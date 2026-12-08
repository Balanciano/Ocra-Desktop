import React from 'react'

const MAX_SEGMENTS = 512

function Spoiler({ children }) {
  const [revealed, setRevealed] = React.useState(false)
  return <button type="button" className="spoiler" aria-label={revealed ? undefined : 'Reveal spoiler'} aria-pressed={revealed} onClick={() => setRevealed(!revealed)}>{children}</button>
}

function inline(text, keyPrefix) {
  const source = String(text ?? '').slice(0, 16384)
  const result = []
  let plain = ''
  let index = 0
  let segments = 0
  const flush = () => {
    if (plain) {
      result.push(plain)
      plain = ''
    }
  }
  while (index < source.length && segments < MAX_SEGMENTS) {
    const rest = source.slice(index)
    const code = rest.match(/^`([^`\n]{1,1000})`/u)
    if (code) {
      flush()
      result.push(<code key={`${keyPrefix}-c-${index}`}>{code[1]}</code>)
      index += code[0].length
      segments += 1
      continue
    }
    const bold = rest.match(/^\*\*([^*\n]{1,2000})\*\*/u)
    if (bold) {
      flush()
      result.push(<strong key={`${keyPrefix}-b-${index}`}>{bold[1]}</strong>)
      index += bold[0].length
      segments += 1
      continue
    }
    const italic = rest.match(/^\*([^*\n]{1,2000})\*/u)
    if (italic) {
      flush()
      result.push(<em key={`${keyPrefix}-i-${index}`}>{italic[1]}</em>)
      index += italic[0].length
      segments += 1
      continue
    }
    const spoiler = rest.match(/^\|\|([^|\n]{1,2000})\|\|/u)
    if (spoiler) {
      flush()
      result.push(<Spoiler key={`${keyPrefix}-s-${index}-${spoiler[1]}`}>{spoiler[1]}</Spoiler>)
      index += spoiler[0].length
      segments += 1
      continue
    }
    const decoration = rest.match(/^(?:~~([^~\n]{1,2000})~~|__([^_\n]{1,2000})__)/u)
    if (decoration) {
      flush()
      const Tag = decoration[1] ? 's' : 'u'
      result.push(<Tag key={`${keyPrefix}-d-${index}`}>{decoration[1] || decoration[2]}</Tag>)
      index += decoration[0].length
      segments += 1
      continue
    }
    plain += source[index]
    index += 1
  }
  if (index < source.length) plain += source.slice(index)
  flush()
  return result
}

export function MarkdownLite({ text }) {
  const source = String(text ?? '').slice(0, 16384)
  const lines = source.split('\n').slice(0, 128)
  const blocks = []
  let codeLines = null
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]
    if (line.startsWith('```')) {
      if (codeLines) {
        blocks.push(<pre key={`pre-${index}`}><code>{codeLines.join('\n').slice(0, 12000)}</code></pre>)
        codeLines = null
      } else codeLines = []
      continue
    }
    if (codeLines) {
      codeLines.push(line)
      continue
    }
    if (line.startsWith('> ')) blocks.push(<blockquote key={`q-${index}`}>{inline(line.slice(2), `q-${index}`)}</blockquote>)
    else blocks.push(<React.Fragment key={`l-${index}`}>{inline(line, `l-${index}`)}{index < lines.length - 1 && <br />}</React.Fragment>)
  }
  if (codeLines) blocks.push(<pre key="pre-tail"><code>{codeLines.join('\n').slice(0, 12000)}</code></pre>)
  return <div className="markdown-lite" dir="auto">{blocks}</div>
}
