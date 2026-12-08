import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const controllerDirectory = path.join(root, 'ui', 'src', 'features', 'app', 'controllers');
const output = path.join(controllerDirectory, 'generated', 'controllerScopes.js');
const files = fs.readdirSync(controllerDirectory).filter(name => /Controller\.(?:js|jsx)$/.test(name)).sort();

function matchingBrace(source, start) {
  let depth = 0;
  let quote = '';
  let escaped = false;
  for (let index = start; index < source.length; index += 1) {
    const character = source[index];
    if (quote) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === quote) quote = '';
      continue;
    }
    if (character === '"' || character === "'" || character === '`') {
      quote = character;
      continue;
    }
    if (character === '{') depth += 1;
    else if (character === '}') {
      depth -= 1;
      if (depth === 0) return index;
    }
  }
  throw new Error('Unterminated controller scope destructuring');
}

const contracts = {};
for (const file of files) {
  const source = fs.readFileSync(path.join(controllerDirectory, file), 'utf8');
  const expression = /export function (create[A-Za-z0-9]+Actions)\(scope\)\s*\{/g;
  for (const match of source.matchAll(expression)) {
    const destructuring = source.indexOf('const {', match.index + match[0].length);
    if (destructuring < 0) throw new Error(`${match[1]} does not destructure its scope`);
    const start = source.indexOf('{', destructuring);
    const end = matchingBrace(source, start);
    if (!/^\s*=\s*scope\b/.test(source.slice(end + 1))) throw new Error(`${match[1]} has an unsupported scope declaration`);
    const names = source.slice(start + 1, end).split(',').map(value => value.trim()).filter(Boolean).map(value => value.split('=')[0].split(':')[0].trim());
    if (names.some(name => !/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name))) throw new Error(`${match[1]} contains an unsupported scope field`);
    if (new Set(names).size !== names.length) throw new Error(`${match[1]} contains duplicate scope fields`);
    contracts[match[1]] = names.sort();
  }
}

const source = `const controllerScopes = ${JSON.stringify(contracts, null, 2)}
for (const fields of Object.values(controllerScopes)) Object.freeze(fields)
export const GENERATED_CONTROLLER_SCOPES = Object.freeze(controllerScopes)

export function enforceControllerScope(name, scope) {
  const expected = GENERATED_CONTROLLER_SCOPES[name]
  if (!expected) throw new Error(\`Unknown renderer controller scope: \${name}\`)
  if (!scope || typeof scope !== 'object') throw new TypeError(\`Renderer controller \${name} requires a scope object\`)
  const actual = Object.keys(scope).sort()
  const missing = expected.filter(field => !actual.includes(field))
  const extra = actual.filter(field => !expected.includes(field))
  if (missing.length || extra.length) throw new Error(\`Renderer controller \${name} scope mismatch; missing=[\${missing.join(', ')}] extra=[\${extra.join(', ')}]\`)
  return Object.freeze(Object.fromEntries(expected.map(field => [field, scope[field]])))
}
`;

if (process.argv.includes('--check')) {
  if (!fs.existsSync(output) || fs.readFileSync(output, 'utf8') !== source) throw new Error('Generated renderer controller scopes are stale');
  process.stdout.write(`Verified ${Object.keys(contracts).length} renderer controller scopes.\n`);
} else {
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, source);
  process.stdout.write(`Generated ${Object.keys(contracts).length} renderer controller scopes.\n`);
}
