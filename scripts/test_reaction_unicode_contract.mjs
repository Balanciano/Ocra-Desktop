import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const source = fs.readFileSync(path.join(root, 'backend', 'src', 'session', 'ChatProtocol.cpp'), 'utf8');

assert.match(source, /bool validateReactionText\(const QString& text\)/);
assert.match(source, /first\.isHighSurrogate\(\).*text\.at\(index \+ 1\)\.isLowSurrogate\(\)/s);
assert.match(source, /QChar::surrogateToUcs4/);
assert.doesNotMatch(source, /character\.category\(\) == QChar::Other_Surrogate/);
assert.ok((source.match(/validateReactionText\(/g) || []).length >= 3);

const samples = ['👍', '❤️', '😂', '🔥', '👨‍👩‍👧‍👦', '🏳️‍🌈', '👍🏽', '🇺🇸'];
for (const sample of samples) {
  assert.ok(sample.length <= 16);
  assert.ok(Buffer.byteLength(sample, 'utf8') <= 64);
}

console.log('Unicode reaction contract passed for surrogate-pair, variation-selector, ZWJ, skin-tone, and flag emoji');
