import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import WebSocket from 'ws';
import { OcraClient } from '../sdk/ocra.mjs';
import { parseGroupBootstrapInvite } from '../electron/groupBootstrap.mjs';
import { groupInviteCode } from '../electron/groupInviteLink.mjs';
const require = createRequire(import.meta.url);
const root = path.resolve(import.meta.dirname, '..');
const axeSource = await fs.readFile(require.resolve('axe-core/axe.min.js'), 'utf8');
const accessibility = [];
const output = path.join(root, 'test-results', 'redesign');
await fs.mkdir(output, { recursive: true });
const profile = await fs.mkdtemp(path.join(output, 'desktop-'));
const reservation = net.createServer();
await new Promise(resolve => reservation.listen(0, '127.0.0.1', resolve));
const port = reservation.address().port;
await new Promise(resolve => reservation.close(resolve));
const env = { ...process.env, OCRA_LOCAL_API: '1', GPQ_TEST_SANDBOX_ROOT: profile, GPQ_TEST_CLIENT_LABEL: 'DESIGN' };
delete env.ELECTRON_RUN_AS_NODE;
delete env.OCRA_DEV_URL;
const child = spawn(require('electron'), ['.', '--gpq-startup-report', '--disable-gpu', `--remote-debugging-port=${port}`], { cwd: root, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; let socket;
child.stdout.on('data', bytes => { log += bytes; }); child.stderr.on('data', bytes => { log += bytes; });
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function waitFor(check) {
  const end = Date.now() + 45000;
  while (Date.now() < end) { if (rendererErrors.length) throw new Error(rendererErrors.join('\n')); try { const result = await check(); if (result) return result; } catch {} await delay(200); }
  let state;
  if (socket?.readyState === WebSocket.OPEN) {
    state = await evaluate(`({ focus: document.activeElement?.outerHTML?.slice(0,600), recovery: document.querySelector('.render-failure')?.innerText, view: document.querySelector('.workspace-detail')?.innerText?.slice(0,300) })`);
    await fs.writeFile(path.join(output, 'interaction-failure.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  }
  throw new Error(`Desktop test timed out: ${check.toString()}\n${JSON.stringify(state)}\n${log.slice(-5000)}`);
}
let sequence = 0; const pending = new Map();
const rendererErrors = [];
function command(method, params = {}) {
  return new Promise((resolve, reject) => { const id = ++sequence; pending.set(id, { resolve, reject }); socket.send(JSON.stringify({ id, method, params })); });
}
async function evaluate(expression) {
  const result = await command('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result?.value;
}
async function settleFrame() {
  await evaluate('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');
  await delay(80);
}
const searchFocusChecks = [];
async function checkSearchFocus(selector, name) {
  const directory = path.join(output, 'focus');
  await fs.mkdir(directory, { recursive: true });
  for (const theme of ['light', 'midnight']) for (const scale of [1, 1.25, 1.5, 2]) {
    await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: scale, mobile: false });
    await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(theme)}; document.activeElement.blur()`);
    await settleFrame();
    const measure = () => evaluate(`(() => { const e = document.querySelector(${JSON.stringify(selector)}), input = e.querySelector('input'), r = e.getBoundingClientRect(), s = getComputedStyle(e), i = getComputedStyle(input); return { x:r.x, y:r.y, width:r.width, height:r.height, borders:[s.borderTopWidth,s.borderRightWidth,s.borderBottomWidth,s.borderLeftWidth], shadow:s.boxShadow, outline:s.outlineStyle, inputOutline:i.outlineStyle, inputShadow:i.boxShadow }; })()`);
    const before = await measure();
    const clip = { x: before.x - 5, y: before.y - 5, width: before.width + 10, height: before.height + 10, scale: 1 };
    const capture = async state => fs.writeFile(path.join(directory, `${name}-${theme}-${scale * 100}-${state}.png`), Buffer.from((await command('Page.captureScreenshot', { clip })).data, 'base64'));
    await capture('unfocused');
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).querySelector('input').focus()`);
    await settleFrame();
    const after = await measure();
    if (['x','y','width','height'].some(key => before[key] !== after[key]) || after.borders.some(width => width !== '1px') || !after.shadow.includes('0px 0px 0px 1px') || after.outline !== 'none' || after.inputOutline !== 'none' || after.inputShadow !== 'none') throw new Error(`Uneven or unstable search focus: ${name}/${theme}/${scale}: ${JSON.stringify({before,after})}`);
    await capture('focused');
    searchFocusChecks.push({ name, theme, scale, stableDimensions: true, uniformFocus: true });
  }
  await evaluate("document.documentElement.dataset.theme = 'light'; document.activeElement.blur()");
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await command('Emulation.setEmulatedMedia', { features: [{ name: 'forced-colors', value: 'active' }] });
  await evaluate(`document.querySelector(${JSON.stringify(selector)}).querySelector('input').focus()`);
  await settleFrame();
  if (!(await evaluate(`(() => { const s = getComputedStyle(document.querySelector(${JSON.stringify(selector)})); return s.outlineWidth === '2px' && s.outlineStyle === 'solid'; })()`))) throw new Error(`${name}: forced-color focus indicator missing`);
  await command('Emulation.setEmulatedMedia', { features: [] });
  await evaluate('document.activeElement.blur()');
}
async function auditView(name) {
  if (process.argv.includes('--layout-only')) return;
  await evaluate(axeSource);
  const result = await evaluate(`axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a','wcag2aa','wcag21aa','wcag22aa'] } }).then(result => ({ violations: result.violations.map(rule => ({ id: rule.id, impact: rule.impact, nodes: rule.nodes.map(node => ({ target: node.target, summary: node.failureSummary })) })), incomplete: result.incomplete.map(rule => rule.id) }))`);
  accessibility.push({ name, ...result });
  await fs.writeFile(path.join(output, 'accessibility.json'), JSON.stringify(accessibility, null, 2));
}
function inspectControlLayout() {
  const problems = [];
  const visible = element => element.getClientRects().length && getComputedStyle(element).visibility !== 'hidden';
  const describe = element => `${element.tagName}.${element.className}: ${(element.textContent || element.getAttribute('aria-label') || '').trim().slice(0,70)}`;
  for (const button of document.querySelectorAll('button')) {
    if (!visible(button)) continue;
    const bounds = button.getBoundingClientRect();
    if (!button.closest('.settings-tabs') && (bounds.left < -2 || bounds.right > innerWidth + 2)) problems.push({ kind: 'button outside window', element: describe(button), left: bounds.left, right: bounds.right });
    const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      if (!walker.currentNode.textContent.trim()) continue;
      let ancestor = walker.currentNode.parentElement;
      let ellipsis = false;
      while (ancestor && ancestor !== button) {
        if (getComputedStyle(ancestor).textOverflow === 'ellipsis') ellipsis = true;
        ancestor = ancestor.parentElement;
      }
      const range = document.createRange(); range.selectNodeContents(walker.currentNode);
      for (const rect of range.getClientRects()) {
        if ((!ellipsis && (rect.left < bounds.left - 2 || rect.right > bounds.right + 2)) || rect.top < bounds.top - 2 || rect.bottom > bounds.bottom + 2) problems.push({ kind: 'button text clipped', element: describe(button) });
      }
    }
  }
  for (const input of document.querySelectorAll('input:not([type=checkbox]):not([type=radio]):not([type=range]), select, textarea')) {
    if (!visible(input)) continue;
    const style = getComputedStyle(input);
    const line = parseFloat(style.lineHeight) || parseFloat(style.fontSize) * 1.2;
    const contentHeight = input.clientHeight - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
    if (contentHeight + 2 < line) problems.push({ kind: 'field text clipped vertically', element: describe(input), contentHeight, line });
  }
  for (const toggle of document.querySelectorAll('.toggle-row')) {
    if (!visible(toggle)) continue;
    const track = toggle.querySelector('.toggle-ui').getBoundingClientRect();
    const copy = toggle.lastElementChild.getBoundingClientRect();
    if (copy.left < track.right + 3 || copy.right > toggle.getBoundingClientRect().right + 2) problems.push({ kind: 'toggle copy overlaps track or container', element: describe(toggle) });
  }
  const heading = document.querySelector('.modern-channel-header .conversation-heading');
  const actions = document.querySelector('.modern-channel-header .header-actions');
  if (heading && actions && visible(heading) && heading.getBoundingClientRect().right > actions.getBoundingClientRect().left - 2) problems.push({ kind: 'conversation header collision' });
  return problems;
}
async function checkControlLayout(name) {
  const problems = await evaluate(`(${inspectControlLayout.toString()})()`);
  if (problems.length) {
    await fs.writeFile(path.join(output, 'layout-failure.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
    throw new Error(`${name}: ${JSON.stringify(problems.slice(0,15))}`);
  }
}
try {
  const target = await waitFor(async () => (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(page => page.url.includes('dist-ui')));
  socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.once('open', resolve); socket.once('error', reject); });
  socket.on('message', bytes => { const data = JSON.parse(bytes); if (data.method === 'Runtime.exceptionThrown') rendererErrors.push(data.params.exceptionDetails.text); if (data.method === 'Runtime.consoleAPICalled' && data.params.type === 'error') rendererErrors.push(data.params.args.map(arg => arg.description || arg.value || '').join(' ')); const request = pending.get(data.id); if (request) { pending.delete(data.id); if (data.error) request.reject(new Error(data.error.message)); else request.resolve(data.result); } });
  await command('Runtime.enable');
  await waitFor(() => evaluate('!!document.querySelector(".first-run-card")'));
  await auditView('Setup identity');
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await settleFrame();
  await fs.writeFile(path.join(output, 'setup-identity.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await evaluate(`(() => { const input = document.querySelector('#setup-username'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'DesktopTest'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await waitFor(() => evaluate('!document.querySelector(".setup-button").disabled'));
  await evaluate('document.querySelector(".setup-button").click()');
  await waitFor(() => evaluate('!!document.querySelector(".setup-network-options")'));
  await auditView('Setup network');
  for (const mode of ['direct', 'paused', 'tor']) {
    await evaluate(`document.querySelector('input[value="${mode}"]').click()`);
    await waitFor(() => evaluate(`document.querySelector('input[value="${mode}"]').checked`));
  }
  await command('Emulation.setDeviceMetricsOverride', { width: 640, height: 620, deviceScaleFactor: 1, mobile: false });
  await settleFrame();
  const setupLayout = await evaluate(`(() => { const page = document.querySelector('.setup-page'); const card = document.querySelector('.setup-card'); const back = document.querySelector('.setup-top-back'); return { overflow: page.scrollWidth > page.clientWidth || card.scrollWidth > card.clientWidth, back: !!back && back.getBoundingClientRect().top >= 0 && back.getBoundingClientRect().bottom <= innerHeight }; })()`);
  if (setupLayout.overflow || !setupLayout.back) throw new Error('Compact setup must fit and provide Back navigation');
  await fs.writeFile(path.join(output, 'setup-network-compact.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await evaluate('document.querySelector(".setup-actions .flow-back").click()');
  await waitFor(() => evaluate('document.querySelector("#setup-username")?.value === "DesktopTest"'));
  await evaluate('document.querySelector(".setup-button").click()');
  await waitFor(() => evaluate('!!document.querySelector(".setup-network-options")'));
  await evaluate('document.querySelector("input[value=paused]").click()');
  await delay(150);
  await fs.writeFile(path.join(output, 'setup-network.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await evaluate('document.querySelector(".setup-button").click()');
  await waitFor(() => evaluate('!!document.querySelector(".connection-hero")'));
  await evaluate(`(async () => { const prefs = await window.gpq.loadUiPreferences(); if (!prefs.onboardingComplete || prefs.username !== 'DesktopTest' || prefs.networkMode !== 'paused') throw new Error('Setup did not persist correctly'); await window.gpq.saveUiPreferences({ ...prefs, screenCaptureProtection: false }); await window.gpq.setContentProtection(false); })()`);
  await command('Page.reload');
  await waitFor(() => evaluate('!!document.querySelector(".connection-hero")'));
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await delay(1200);
  // Public documentation captures must precede all fixture contacts.
  const captureCleanWorkspace = async name => {
    if (await evaluate('window.gpq.loadContacts().then(items => items.length)') !== 0)
      throw new Error('Documentation screenshots require a profile with zero saved connections');
    await settleFrame();
    const clip = await evaluate(`({x:0,y:document.querySelector('.titlebar').getBoundingClientRect().bottom,width:innerWidth,height:innerHeight-document.querySelector('.titlebar').getBoundingClientRect().bottom,scale:1})`);
    await fs.writeFile(path.join(output, name + '.png'), Buffer.from((await command('Page.captureScreenshot', { clip })).data, 'base64'));
  };
  await captureCleanWorkspace('fresh-messages');
  if (await evaluate('!!document.querySelector(".modern-channel-header .header-actions")')) throw new Error('Call actions need a conversation');
  await evaluate('document.querySelector(".inbox-actions button[aria-label*=groups]").click()');
  await waitFor(() => evaluate('!!document.querySelector(".rail-nav button[aria-label=Groups].active")'));
  await evaluate('document.querySelector(".rail-nav button[aria-label=Messages]").click()');
  await waitFor(() => evaluate('!!document.querySelector(".connection-hero")'));
  await evaluate("document.querySelector('.rail-more summary').click()");
  await waitFor(() => evaluate('document.querySelector(".rail-more").open'));
  await captureCleanWorkspace('fresh-more-menu');
  await evaluate("document.querySelector('.rail-more summary').click()");
  await evaluate('document.querySelector(\'.modern-nav button[aria-label="Settings"]\').click()');
  await waitFor(() => evaluate('document.querySelector(".workspace-detail").getAttribute("aria-label") === "Settings"'));
  await captureCleanWorkspace('fresh-settings');
  await evaluate('document.querySelector(\'.modern-nav button[aria-label="Messages"]\').click()');
  await waitFor(() => evaluate('!!document.querySelector(".connection-hero")'));
  await evaluate(`(async () => { await window.gpq.saveContact({ id: crypto.randomUUID(), username: 'SandboxContact', nickname: 'Sandbox contact', dateAdded: new Date().toISOString(), endpoints: { onion: '', nostrRelays: [], magnetDht: '', googleStun: false } }); await window.gpq.saveContact({ id: crypto.randomUUID(), username: 'EngineeringOperationsTeam', nickname: 'Alexandra Montgomery — Engineering & network operations', dateAdded: new Date().toISOString(), endpoints: { onion: '', nostrRelays: [], magnetDht: '', googleStun: false } }); })()`);
  await command('Page.reload');
  await waitFor(() => evaluate('!!document.querySelector(".conversation-item")'));
  await evaluate(`(() => { const input = document.querySelector('.conversation-search input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'no such connection'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await waitFor(() => evaluate('document.querySelector(".conversation-list-empty")?.textContent.includes("No people found")'));
  await evaluate(`(() => { const input = document.querySelector('.conversation-search input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ''); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await waitFor(() => evaluate('!!document.querySelector(".conversation-item")'));
  await evaluate(`(() => { const input = document.querySelector('.conversation-search input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, '@Engineering'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await waitFor(() => evaluate('document.querySelectorAll(".conversation-item").length === 1'));
  await evaluate('document.querySelector(".search-clear").click()');
  await waitFor(() => evaluate('document.querySelectorAll(".conversation-item").length === 2'));
  if (!(await evaluate('document.activeElement === document.querySelector(".conversation-search input")'))) throw new Error('Clearing conversation search did not preserve focus');
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 });
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 });
  if (!(await evaluate('document.activeElement === document.querySelectorAll(".conversation-item")[1]'))) throw new Error('Conversation arrow navigation failed');
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Home', code: 'Home', windowsVirtualKeyCode: 36 });
  if (!(await evaluate('document.activeElement === document.querySelector(".conversation-item")'))) throw new Error('Home did not return to the first conversation');
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r', unmodifiedText: '\r' });
  await command('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  await waitFor(() => evaluate('!!document.querySelector(".saved-conversation")'));
  await auditView('Saved conversation');
  await evaluate(`(() => { const input = document.querySelector('.saved-composer textarea'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, 'kept draft'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await evaluate('document.querySelectorAll(".inbox-filters button")[1].click()');
  await waitFor(() => evaluate('document.querySelectorAll(".conversation-item").length === 1 && document.querySelector(".conversation-item").textContent.includes("kept draft")'));
  await evaluate('document.querySelectorAll(".inbox-filters button")[2].click()');
  await waitFor(() => evaluate('document.querySelector(".conversation-list-empty")?.textContent.includes("No shared files")'));
  await evaluate('document.querySelector(".conversation-list-empty button").click()');
  await waitFor(() => evaluate('document.querySelectorAll(".conversation-item").length === 2'));
  await evaluate("document.querySelector('.modern-nav button[aria-label=Files]').click()");
  await evaluate("document.querySelector('.modern-nav button[aria-label=Messages]').click()");
  await evaluate('document.querySelector(".conversation-item").click()');
  if (await evaluate('document.querySelector(".saved-composer textarea").value') !== 'kept draft') throw new Error('Conversation navigation lost an unsent draft');
  await evaluate('document.querySelector(".conversation-details").focus(); document.querySelector(".conversation-details").click()');
  await waitFor(() => evaluate('!!document.querySelector("[aria-modal=true]")'));
  const sourceCard = await evaluate(`(async () => { const grid = document.createElement('div'); grid.className = 'source-grid'; const button = document.createElement('button'); const img = document.createElement('img'); img.src = './logo-light.svg'; img.alt = ''; const label = document.createElement('span'); label.textContent = 'A screen or window with a long descriptive name'; button.append(img, label); grid.append(button); document.querySelector('[aria-modal=true]').append(grid); await img.decode(); const picture = img.getBoundingClientRect(), caption = label.getBoundingClientRect(), card = button.getBoundingClientRect(); const result = { pictureBottom: picture.bottom, captionTop: caption.top, captionRight: caption.right, cardRight: card.right }; grid.remove(); return result; })()`);
  if (sourceCard.captionTop < sourceCard.pictureBottom || sourceCard.captionRight > sourceCard.cardRight + 1) throw new Error('Screen-source card caption overlaps its preview: ' + JSON.stringify(sourceCard));
  await auditView('Connection details dialog');
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, modifiers: 8 });
  if (!(await evaluate('document.querySelector("[aria-modal=true]").contains(document.activeElement)'))) throw new Error('Dialog focus escaped');
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  await waitFor(() => evaluate('!document.querySelector("[aria-modal=true]")'));
  if (!(await evaluate('document.activeElement === document.querySelector(".conversation-details")'))) throw new Error('Dialog did not restore keyboard focus');
  await auditView('Messages');
  const api = await OcraClient.fromFile(path.join(profile, 'electron-user-data', 'local-api.json'));
  if ((await api.status()).networkMode !== 'paused') throw new Error('Expected paused local API');
  let blocked = false;
  try { await api.send('must not send while paused'); } catch { blocked = true; }
  if (!blocked) throw new Error('API failed to enforce paused mode');
  const report = await evaluate(`({ theme: document.documentElement.dataset.theme, font: getComputedStyle(document.body).fontFamily, navigation: [...document.querySelectorAll('.modern-nav button')].map(button => button.getAttribute('aria-label')), disabledCalls: [...document.querySelectorAll('.header-actions button')].slice(0,2).every(button => button.disabled), overflow: document.documentElement.scrollWidth > innerWidth })`);
  if (report.theme !== 'light' || !report.font.includes('Inter') || report.navigation.length !== 9 || !report.disabledCalls || report.overflow) throw new Error(JSON.stringify(report));
  await fs.writeFile(path.join(output, 'workspace.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await command('Emulation.setDeviceMetricsOverride', { width: 1586, height: 992, deviceScaleFactor: 1, mobile: false });
  await evaluate("document.fonts.load('700 36px Inter')");
  await evaluate('document.activeElement.blur()');
  await command('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 2, y: 88 });
  await settleFrame();
  report.referenceLayout = await evaluate(`(() => { const properties = selector => { const element = document.querySelector(selector), rect = element.getBoundingClientRect(), style = getComputedStyle(element); return { x: rect.x, y: rect.y, width: rect.width, height: rect.height, font: style.font, letterSpacing: style.letterSpacing }; }; return { fontLoaded: document.fonts.check('700 36px Inter'), title: properties('.conversation-start h1'), composer: properties('.saved-composer'), heading: properties('.conversation-heading'), list: properties('.conversation-list') }; })()`);
  if (!report.referenceLayout.fontLoaded) throw new Error('Bundled Inter font did not load');
  if (!(await evaluate(`(() => { const img = document.querySelector('.titlebar .brand-light'); return img.complete && img.naturalWidth > 0 && getComputedStyle(img).display !== 'none' && getComputedStyle(document.querySelector('.titlebar .brand-dark')).display === 'none'; })()`))) throw new Error('Light logo did not load');
  await fs.writeFile(path.join(output, 'reference-light.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await evaluate("document.documentElement.dataset.theme = 'midnight'");
  await settleFrame();
  if (!(await evaluate(`(() => { const img = document.querySelector('.titlebar .brand-dark'); return img.complete && img.naturalWidth > 0 && getComputedStyle(img).display !== 'none' && getComputedStyle(document.querySelector('.titlebar .brand-light')).display === 'none'; })()`))) throw new Error('Dark logo did not load');
  await fs.writeFile(path.join(output, 'reference-dark.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await checkSearchFocus('.conversation-search', 'conversation');
  await evaluate("document.documentElement.dataset.theme = 'light'");
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await evaluate("document.querySelector('.composer-emoji summary').click()");
  await auditView('Emoji picker');
  await evaluate('document.fonts.load(\'16px "Noto Emoji"\')');
  await settleFrame();
  await command('DOM.enable');
  await command('CSS.enable');
  const { root: pageRoot } = await command('DOM.getDocument');
  const { nodeIds: emojiNodes } = await command('DOM.querySelectorAll', {
    nodeId: pageRoot.nodeId,
    selector: '.emoji-quick .emoji-glyph',
  });
  if (emojiNodes.length === 0) throw new Error('The quick emoji picker has no glyphs');
  for (const [index, nodeId] of emojiNodes.entries()) {
    const { fonts } = await command('CSS.getPlatformFontsForNode', { nodeId });
    if (!fonts.length || fonts.some(font => !font.isCustomFont || font.familyName !== 'Noto Emoji')) {
      throw new Error(`Emoji picker option ${index + 1} uses unexpected fonts: ${JSON.stringify(fonts)}`);
    }
  }
  await evaluate("document.querySelector('.emoji-quick button[aria-label=Heart]').click()");
  if (!(await evaluate("document.querySelector('.saved-composer textarea').value === 'kept draft❤️' && !document.querySelector('.composer-emoji').open && document.activeElement === document.querySelector('.saved-composer textarea')"))) throw new Error('Emoji selection did not update the draft and restore focus');
  await evaluate("document.querySelector('.composer-emoji summary').click(); document.querySelector('.emoji-quick button').focus()");
  await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  if (await evaluate("document.querySelector('.composer-emoji').open")) throw new Error('Emoji picker did not close on Escape');
  await evaluate("document.querySelector('.composer-emoji summary').click(); document.querySelector('.conversation-search input').focus()");
  if (await evaluate("document.querySelector('.composer-emoji').open")) throw new Error('Emoji picker did not dismiss on outside focus');
  await evaluate("document.querySelector('.rail-more summary').click()");
  const outsidePoint = await evaluate("(() => { const r = document.querySelector('.conversation-start h1').getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()");
  await command('Input.dispatchMouseEvent', { type: 'mousePressed', ...outsidePoint, button: 'left', clickCount: 1 });
  await command('Input.dispatchMouseEvent', { type: 'mouseReleased', ...outsidePoint, button: 'left', clickCount: 1 });
  if (await evaluate("document.querySelector('.rail-more').open")) throw new Error('More tools did not dismiss on outside click');
  await evaluate("document.querySelectorAll('.conversation-item')[1].click()");
  for (const width of [1380, 1024, 820, 640, 320]) {
    await command('Emulation.setDeviceMetricsOverride', { width, height: 780, deviceScaleFactor: 1, mobile: false });
    for (const scale of [1, 1.6]) {
      await evaluate(`document.documentElement.style.setProperty('--font-scale', '${scale}')`);
      await evaluate(`(() => { const input = document.querySelector('.saved-composer textarea'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, 'A multiline draft\\nwith a second line\\nand a third line.'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await settleFrame();
      await checkControlLayout(`Saved conversation ${width}px / ${scale * 100}% text`);
      const draftLayout = await evaluate(`(() => { const e = document.querySelector('.saved-composer textarea'); return { height: e.clientHeight, content: e.scrollHeight, overflow: getComputedStyle(e).overflowY, right: e.getBoundingClientRect().right, lines: e.value.split('\\n').length }; })()`);
      if (draftLayout.lines !== 3) throw new Error('Multiline draft fixture must contain three lines');
      if (draftLayout.right > width || (draftLayout.content > draftLayout.height + 2 && draftLayout.overflow !== 'auto')) throw new Error(`Draft was clipped: ${JSON.stringify(draftLayout)}`);
      if (width === 640 && scale === 1.6) await fs.writeFile(path.join(output, 'draft-enlarged-text.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
    }
  }
  await evaluate(`(() => { const input = document.querySelector('.saved-composer textarea'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, 'A long draft line\\n'.repeat(100)); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await settleFrame();
  if (!(await evaluate(`(() => { const input = document.querySelector('.saved-composer textarea'); return input.clientHeight <= 160 && input.scrollHeight > input.clientHeight && getComputedStyle(input).overflowY === 'auto'; })()`))) throw new Error('Long draft must scroll inside its bounded composer');
  await evaluate("document.documentElement.style.setProperty('--font-scale', '1')");
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await evaluate(`(() => { const input = document.querySelector('.saved-composer textarea'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(input, 'kept draft'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await settleFrame();
  if (await evaluate("document.querySelector('.saved-composer textarea').clientHeight > 40")) throw new Error('Composer did not shrink after replacing a multiline draft');
  await evaluate("document.querySelector('.conversation-item').click()");
  await evaluate("document.querySelector('.conversation-start button:not(.primary)').click()");
  if (!await evaluate("document.activeElement === document.querySelector('.saved-composer textarea')")) throw new Error('Write a draft did not focus the composer');
  if ((await api.status()).networkMode !== 'paused') throw new Error('Writing a draft enabled networking');
  for (const selector of ['.network-paused-banner > button', '.conversation-start button.primary']) {
    await evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
    await waitFor(() => evaluate('!!document.querySelector(".network-mode-card")'));
    if ((await api.status()).networkMode !== 'paused') throw new Error('Conversation action enabled networking without consent');
    await evaluate("document.querySelector('.modern-nav button[aria-label=Messages]').click()");
    await evaluate("document.querySelector('.conversation-item').click()");
    await waitFor(() => evaluate('!!document.querySelector(".saved-conversation")'));
  }
  report.emojiKeyboard = true;
  report.offlineActionsOpenSettings = true;
  if (await evaluate('!!document.querySelector("canvas, .hero-orbit, .ripple-sphere")')) throw new Error('Sphere must not render');
  const connectionChecks = [];
  for (const width of [1380, 720, 640]) {
    await command('Emulation.setDeviceMetricsOverride', { width, height: width === 640 ? 620 : 900, deviceScaleFactor: 1, mobile: false });
    await evaluate('document.querySelector(".sidebar-connect").click()');
    await waitFor(() => evaluate('!!document.querySelector(".connection-page")'));
    for (const method of ['Tor onion', 'Direct connection', 'Nostr relay', 'Magnet DHT']) {
      await evaluate(`([...document.querySelectorAll('.connection-options button')].find(button => button.textContent.includes(${JSON.stringify(method)}))).click()`);
      await waitFor(() => evaluate(`document.querySelector('.connection-options button[aria-pressed="true"]')?.textContent.includes(${JSON.stringify(method)})`));
      if (width === 1380) await auditView(`Connection ${method}`);
      const roles = ['Tor onion', 'Direct connection', 'Magnet DHT'].includes(method) ? [0, 1] : [null];
      for (const role of roles) {
        if (role !== null) { await evaluate(`document.querySelectorAll('.flow-segments button')[${role}].click()`); await waitFor(() => evaluate(`document.querySelectorAll('.flow-segments button')[${role}]?.getAttribute('aria-pressed') === 'true'`)); }
        await settleFrame();
        const layout = await evaluate(`(() => { const page = document.querySelector('.connection-page'); const panel = document.querySelector('.connection-panel'); return { pageOverflow: page.scrollWidth > page.clientWidth, panelOverflow: panel.scrollWidth > panel.clientWidth, bigFields: [...panel.querySelectorAll('input,textarea,select')].some(input => input.getBoundingClientRect().height > 140), backVisible: document.querySelector('.flow-back').getBoundingClientRect().top >= 0, returnPath: !!document.querySelector('.flow-settings') }; })()`);
        if (layout.pageOverflow || layout.panelOverflow || layout.bigFields || !layout.backVisible || !layout.returnPath) throw new Error(`Connection layout ${width} ${method} ${role}: ${JSON.stringify(layout)}`);
        await checkControlLayout(`Connection ${method} ${role} at ${width}px`);
        connectionChecks.push({ width, method, role });
        if ((method === 'Tor onion' && role === 1) || (method === 'Direct connection' && role === 0)) await fs.writeFile(path.join(output, `connection-${method === 'Tor onion' ? 'onion-join' : 'direct-host'}-${width}.png`), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      }
      if (method === 'Tor onion') {
        await evaluate('document.querySelector(".connection-page").scrollTop = 10000');
        await settleFrame();
        if (!(await evaluate('document.querySelector(".flow-page-header .flow-back").getBoundingClientRect().top >= 0'))) throw new Error('Back navigation must remain visible when scrolling');
        await evaluate('document.querySelector(".connection-page").scrollTop = 0');
      }
    }
    await evaluate('document.querySelector(".flow-page-header .flow-back").click()');
    await waitFor(() => evaluate('!!document.querySelector(".modern-nav")'));
  }
  await evaluate('document.querySelector(".sidebar-connect").click()');
  await waitFor(() => evaluate('!!document.querySelector(".connection-page")'));
  await evaluate('document.querySelector(".flow-settings").click()');
  await waitFor(() => evaluate('!!document.querySelector(".settings-page")'));
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  for (const name of ['Connections', 'Groups', 'Files', 'Local Links', 'Diagnostics', 'Network privacy', 'Settings', 'Security']) {
    await evaluate(`document.querySelector('.rail-more').open = true; ([...document.querySelectorAll('.modern-nav button')].find(button => button.getAttribute('aria-label') === ${JSON.stringify(name)})).click(); document.querySelector('.rail-more').open = false;`);
    await delay(250);
    if (!(await evaluate('document.querySelector(".modern-main-pane").innerText')).includes(name)) throw new Error(`Missing workspace ${name}`);
    if (!(await evaluate('!!document.querySelector(".workspace-detail > .page")'))) throw new Error(`Missing content for ${name}`);
    if (await evaluate('!!document.querySelector(".workspace-detail .header-actions")')) throw new Error(`Conversation controls appeared on ${name}`);
    for (const width of [1380, 640]) {
      await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
      await settleFrame();
      const layout = await evaluate(`(() => { const page = document.querySelector('.workspace-detail > .page'); return { overflow: page.scrollWidth > page.clientWidth + 1, failed: !!document.querySelector('.render-failure'), offenders: [...page.querySelectorAll('*')].filter(element => element.getBoundingClientRect().right > page.getBoundingClientRect().right + 1).slice(0,12).map(element => ({tag: element.tagName, class: element.className, text: element.textContent.slice(0,60)})) }; })()`);
      await checkControlLayout(`${name} ${width}px`);
      if (name === 'Settings') {
        for (const category of ['messaging', 'profile', 'media', 'privacy', 'appearance', 'updates']) {
          await evaluate(`document.querySelector('[role=tab][aria-controls$="panel-${category}"]').click()`);
          await settleFrame();
          if (await evaluate("document.querySelectorAll('[role=tabpanel]:not([hidden])').length") !== 1) throw new Error('Settings must show exactly one panel');
          await checkControlLayout(`Settings ${category} ${width}px`);
        }
        await evaluate("document.querySelector('[role=tab][aria-controls$=panel-network]').click()");
      }
      if (layout.overflow || layout.failed) { layout.sizes = await evaluate(`(() => { const p = document.querySelector('.workspace-detail > .page'); return { client: p.clientWidth, scroll: p.scrollWidth, rect: p.getBoundingClientRect().width, items: [...p.querySelectorAll('*')].filter(e => e.getBoundingClientRect().right > p.getBoundingClientRect().left + p.clientWidth).slice(0,8).map(e => ({tag:e.tagName,cls:e.className,width:e.getBoundingClientRect().width,right:e.getBoundingClientRect().right})) }; })()`); await fs.writeFile(path.join(output, 'layout-failure.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64')); throw new Error(`Workspace layout ${name} at ${width}: ${JSON.stringify(layout)}`); }
    }
    await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
    await settleFrame();
    await fs.writeFile(path.join(output, `page-${name.toLowerCase().replaceAll(' ', '-')}.png`), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
    await auditView(name);
    if (name === 'Groups') {
      if (!(await evaluate("Boolean(document.querySelector('.groups-page .empty-state-icon svg path')) && !document.querySelector('.groups-page .empty-state-icon').textContent.trim()"))) {
        throw new Error('The Groups empty state must use an Ocra icon');
      }
      await evaluate("[...document.querySelectorAll('.group-page-actions button')].find(button => button.textContent === 'Create group').click()");
      await waitFor(() => evaluate("Boolean(document.querySelector('.group-create-form input'))"));
      await evaluate(`(() => {
        const input = document.querySelector('.group-create-form input');
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'Fixture group');
        input.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await waitFor(() => evaluate("!document.querySelector('.group-create-form [type=submit]').disabled"));
      await evaluate("document.querySelector('.group-create-form [type=submit]').click()");
      await waitFor(() => evaluate("Boolean(document.querySelector('.group-tabs'))"));
      if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Invites') throw new Error('Group creation did not open Invites');
      const activate = tab => evaluate(`[...document.querySelectorAll('.group-tabs > button')].find(button => button.textContent === ${JSON.stringify(tab)}).click()`);
      await activate('Members');
      if (!(await evaluate("document.querySelector('.group-room [role=tabpanel]:not([hidden])').innerText.includes('Approved voting member · You')"))) throw new Error('The group creator was not shown as an approved member');
      await activate('Invites');
      if (await evaluate("document.querySelectorAll('.group-room [role=tabpanel]:not([hidden])').length") !== 1) throw new Error('Group panels overlap');
      if (!(await evaluate("[...document.querySelectorAll('.group-room [role=tabpanel]:not([hidden]) button')].some(button => button.textContent.trim() === 'Copy private invite link')"))) throw new Error('The group creator cannot see the invite-link action');
      const backToGroups = () => evaluate("document.querySelector('.group-room-header [aria-label=\"Back to groups\"]').click()");
      await backToGroups();
      await waitFor(() => evaluate("document.activeElement?.matches('.group-card')"));
      await evaluate("document.querySelector('[aria-label=\"Settings for Fixture group\"]').click()");
      if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Group settings') throw new Error('Group settings shortcut opened the wrong panel');
      await backToGroups();
      await evaluate("document.querySelector('.group-card').click()");
      await waitFor(() => evaluate("document.activeElement?.matches('.group-room-header h2')"));
      if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Chat') throw new Error('Opening a group did not open its chat');
      for (const width of [1380, 640, 320]) {
        await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
        await settleFrame();
        const fits = await evaluate(`(() => {
          const room = document.querySelector('.workspace-detail > .group-room');
          if (!room || document.querySelector('[aria-modal=true]')) return false;
          const { clientWidth, clientHeight } = room.parentElement;
          const bounds = room.getBoundingClientRect();
          const composer = room.querySelector('.group-room-composer').getBoundingClientRect();
          return Math.abs(bounds.width - clientWidth) <= 1 && Math.abs(bounds.height - clientHeight) <= 1 &&
            composer.height > 0 && composer.bottom <= bounds.bottom &&
            [...room.querySelectorAll('.group-room-header button')].every(button => {
              const rect = button.getBoundingClientRect();
              return rect.width > 0 && rect.left >= bounds.left && rect.right <= bounds.right;
            });
        })()`);
        if (!fits) throw new Error(`Group chat does not fit its workspace at ${width}px`);
        await auditView(`Group chat at ${width}px`);
        if (width === 1380) await fs.writeFile(path.join(output, 'group-room.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      }
      await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
      await evaluate("document.querySelector('.group-room-header [aria-label=\"Group settings\"]').click()");
      if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Group settings') throw new Error('The chat header did not open group settings');
      await activate('Chat');
      await evaluate("document.querySelector('.group-room-header [aria-label=\"Copy invite\"]').click()");
      if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Invites') throw new Error('Copy invite did not open relay setup while offline');
      await backToGroups();
    }
    if (name === 'Settings') {
      await evaluate("document.querySelector('[role=tab][aria-controls$=panel-appearance]').click()");
      if (!(await evaluate("document.querySelector('.settings-save button').disabled"))) throw new Error('Unchanged settings should not require another save');
      const previewTheme = theme => evaluate(`(() => {
        const input = document.querySelector('[aria-labelledby$=tab-appearance] select');
        input.value = ${JSON.stringify(theme)};
        input.dispatchEvent(new Event('change', { bubbles: true }));
      })()`);
      await previewTheme('crimson');
      await waitFor(() => evaluate("document.documentElement.dataset.theme === 'crimson'"));
      if (await evaluate("window.gpq.loadUiPreferences().then(p => p.theme)") === 'crimson') throw new Error('A theme preview changed saved preferences');
      await evaluate("document.querySelector('.settings-save button').click()");
      await waitFor(() => evaluate("window.gpq.loadUiPreferences().then(p => p.theme === 'crimson')"));
      await waitFor(() => evaluate("document.querySelector('.settings-save button').disabled"));
      await previewTheme('light');
      await waitFor(() => evaluate("document.documentElement.dataset.theme === 'light'"));
      await evaluate("document.querySelector('.settings-save button').click()");
      await waitFor(() => evaluate("document.querySelector('.settings-save button').disabled"));
      await evaluate(`(() => { const field = [...document.querySelectorAll('label.field')].find(e => e.firstElementChild.textContent === 'Message density').querySelector('select'); field.value = 'compact'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await waitFor(() => evaluate("!document.querySelector('.settings-save button').disabled"));
      await evaluate("document.querySelector('[role=tab][aria-controls$=panel-media]').click(); document.querySelector('[role=tab][aria-controls$=panel-appearance]').click()");
      if (!(await evaluate("[...document.querySelectorAll('label.field')].find(e => e.firstElementChild.textContent === 'Message density').querySelector('select').value === 'compact'"))) throw new Error('Switching tabs discarded an unsaved edit');
      await evaluate(`(() => { const input = document.querySelector('.settings-search input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'no matching preference xyz'); input.dispatchEvent(new Event('input', { bubbles: true })); })()`);
      await waitFor(() => evaluate("!!document.querySelector('.settings-no-results')"));
      await auditView('Settings no results');
      await evaluate("document.querySelector('.settings-search .search-clear').click()");
      if (!(await evaluate("[...document.querySelectorAll('label.field')].find(e => e.firstElementChild.textContent === 'Message density').querySelector('select').value === 'compact'"))) throw new Error('Settings filtering discarded an unsaved edit');
      await evaluate(`(() => { const input = document.querySelector('.settings-search input'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, 'message density'); input.dispatchEvent(new Event('input', { bubbles: true })); input.focus(); })()`);
      await waitFor(() => evaluate("document.querySelectorAll('.settings-grid>article:not([hidden])').length === 1"));
      await settleFrame();
      await auditView('Filtered settings');
      await fs.writeFile(path.join(output, 'settings-search.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Control', code: 'ControlLeft', windowsVirtualKeyCode: 17, modifiers: 2 });
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 's', code: 'KeyS', windowsVirtualKeyCode: 83, modifiers: 2 });
      await command('Input.dispatchKeyEvent', { type: 'keyUp', key: 's', code: 'KeyS', windowsVirtualKeyCode: 83, modifiers: 2 });
      await command('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Control', code: 'ControlLeft', windowsVirtualKeyCode: 17 });
      await waitFor(() => evaluate("document.querySelector('.settings-save button').disabled && document.querySelector('.settings-save').textContent.includes('Settings saved')"));
      if (await evaluate("window.gpq.loadUiPreferences().then(p => p.density)") !== 'compact') throw new Error('Settings keyboard save did not persist');
      await evaluate(`(() => { const field = [...document.querySelectorAll('label.field')].find(e => e.firstElementChild.textContent === 'Message density').querySelector('select'); field.value = 'cozy'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`);
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
      await waitFor(() => evaluate("document.querySelector('.settings-search input').value === ''"));
      await evaluate("document.querySelector('.settings-save button').click()");
      await waitFor(() => evaluate("window.gpq.loadUiPreferences().then(p => p.density === 'cozy')"));
      if (await evaluate("document.querySelectorAll('[role=tabpanel]').length") !== 7) throw new Error('Settings panels are missing');
      if (!(await evaluate("document.querySelector('[role=tab][aria-selected=true]').textContent === 'Appearance'"))) throw new Error('Clearing search did not restore the browsing tab');
      await evaluate("document.querySelector('[role=tab][aria-selected=true]').focus()");
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Home', code: 'Home', windowsVirtualKeyCode: 36 });
      if (!(await evaluate("document.activeElement.getAttribute('aria-selected') === 'true' && document.activeElement.textContent === 'Network'"))) throw new Error('Tab Home activation failed');
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight', windowsVirtualKeyCode: 39 });
      if (!(await evaluate("document.activeElement.textContent === 'Messaging' && document.activeElement.getAttribute('aria-selected') === 'true'"))) throw new Error('Tab ArrowRight activation failed');
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowLeft', code: 'ArrowLeft', windowsVirtualKeyCode: 37 });
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'End', code: 'End', windowsVirtualKeyCode: 35 });
      if (!(await evaluate("document.activeElement.textContent === 'Updates' && document.querySelector('[role=tabpanel]:not([hidden])').querySelector('h2').textContent === 'Ocra updates'"))) throw new Error('Tab End activation failed');
      if (await evaluate("!!document.querySelector('.settings-group>header')")) throw new Error('Category titles must not be repeated in panel content');
      await evaluate("document.querySelector('.network-paused-banner>button').click()");
      await waitFor(() => evaluate("document.querySelector('[role=tab][aria-selected=true]').textContent === 'Network' && document.activeElement.textContent === 'Client network mode'"));
      await evaluate("document.querySelector('[role=tab][aria-controls$=panel-appearance]').click()");
      await evaluate("document.documentElement.style.setProperty('--font-scale', '1.6')");
      await command('Emulation.setDeviceMetricsOverride', { width: 640, height: 900, deviceScaleFactor: 1, mobile: false });
      await settleFrame();
      await evaluate("document.querySelector('[role=tab][aria-controls$=panel-appearance]').click()");
      await settleFrame();
      await checkControlLayout('Settings 640px / 160% text');
      await fs.writeFile(path.join(output, 'settings-enlarged-text.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      await command('Emulation.setDeviceMetricsOverride', { width: 320, height: 780, deviceScaleFactor: 1, mobile: false });
      await evaluate("document.querySelector('[role=tab][aria-controls$=panel-network]').focus()");
      await command('Input.dispatchKeyEvent', { type: 'keyDown', key: 'End', code: 'End', windowsVirtualKeyCode: 35 });
      await settleFrame();
      if (!(await evaluate("(() => { const t = document.activeElement, r = t.getBoundingClientRect(), s = t.parentElement.getBoundingClientRect(); return t.textContent === 'Updates' && t.getAttribute('aria-selected') === 'true' && r.left >= s.left + 4 && r.right <= s.right - 4; })()"))) throw new Error('Narrow tab keyboard navigation did not bring the selected tab and its focus ring into view');
      await checkControlLayout('Settings 320px / 160% text');
      const pinned = await evaluate("['.settings-page>.page-heading','.settings-search-row','.settings-tabs'].map(s => document.querySelector(s).getBoundingClientRect().top)");
      await evaluate("document.querySelector('[role=tabpanel]:not([hidden])').scrollTop = 10000");
      await settleFrame();
      if (JSON.stringify(pinned) !== JSON.stringify(await evaluate("['.settings-page>.page-heading','.settings-search-row','.settings-tabs'].map(s => document.querySelector(s).getBoundingClientRect().top)"))) throw new Error('Settings header moved when the panel scrolled');
      await auditView('Settings at 320px and 160% text');
      await fs.writeFile(path.join(output, 'settings-narrow.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      await evaluate("document.documentElement.style.setProperty('--font-scale', '1')");
      await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
      await checkSearchFocus('.settings-search', 'settings');
      await evaluate("document.documentElement.dataset.theme = 'midnight'");
      await auditView('Settings dark theme');
      await fs.writeFile(path.join(output, 'settings-dark.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
      await evaluate("document.documentElement.dataset.theme = 'light'");
    }
  }
  await evaluate("document.querySelector('.modern-nav button').click()");
  await command('Emulation.setDeviceMetricsOverride', { width: 720, height: 760, deviceScaleFactor: 1, mobile: false });
  await delay(300);
  await fs.writeFile(path.join(output, 'compact.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await auditView('Compact messages');
  await command('Emulation.setDeviceMetricsOverride', { width: 320, height: 780, deviceScaleFactor: 1, mobile: false });
  await settleFrame();
  if (!(await evaluate('document.querySelector(".conversation-list").getBoundingClientRect().width > 0'))) throw new Error('Small screens must keep conversations reachable');
  const reflow = await evaluate(`['.conversation-list','.conversation-search','.sidebar-connect'].map(selector => ({selector, right: document.querySelector(selector).getBoundingClientRect().right, width: document.querySelector(selector).getBoundingClientRect().width}))`);
  if (reflow.some(item => item.right > 321 || item.width <= 0)) { const parents = await evaluate(`['.app','.messenger-shell','.messenger-main','.workspace-content','.conversation-list'].map(s => {const e=document.querySelector(s),c=getComputedStyle(e);return {selector:s,width:e.getBoundingClientRect().width,minWidth:c.minWidth,flex:c.flex,cols:c.gridTemplateColumns}})`); throw new Error('Narrow messaging controls are clipped: ' + JSON.stringify({reflow,parents})); }
  await auditView('Messages at 320px');
  await fs.writeFile(path.join(output, 'reflow-320.png'), Buffer.from((await command('Page.captureScreenshot')).data, 'base64'));
  await evaluate('document.querySelector(".conversation-item").click()');
  await settleFrame();
  if (!(await evaluate('document.querySelector(".mobile-chat-back").getBoundingClientRect().width > 0'))) throw new Error('Small conversation needs a Back control');
  await auditView('Saved conversation at 320px');
  await evaluate('document.querySelector(".mobile-chat-back").click()');
  await command('Emulation.setDeviceMetricsOverride', { width: 1380, height: 900, deviceScaleFactor: 1, mobile: false });
  await evaluate("document.documentElement.dataset.theme = 'midnight'");
  await settleFrame();
  await auditView('Messages dark theme');
  await evaluate("document.documentElement.dataset.theme = 'high-contrast'");
  await settleFrame();
  await auditView('Messages high contrast');
  await evaluate("document.documentElement.dataset.theme = 'light'");
  const savedCount = await evaluate('document.querySelectorAll(".conversation-item").length');
  const rightClickContact = async () => {
    const point = await evaluate(`(() => {
      const {left,top,width,height} = document.querySelector('.conversation-item').getBoundingClientRect();
      return {x:left+width/2,y:top+height/2};
    })()`);
    await command('Input.dispatchMouseEvent', { type: 'mousePressed', ...point, button: 'right', buttons: 2, clickCount: 1 });
    await command('Input.dispatchMouseEvent', { type: 'mouseReleased', ...point, button: 'right', buttons: 0, clickCount: 1 });
  };
  const deleteMenuAction = 'document.querySelector(".conversation-actions-menu .danger-text").click()';
  await rightClickContact();
  await waitFor(() => evaluate('document.querySelector(".conversation-actions-menu")?.contains(document.activeElement)'));
  if (!await evaluate(`[...document.querySelectorAll('.conversation-actions-menu button')].length === 3 && [...document.querySelectorAll('.conversation-actions-menu button')].every(button => {
    const r = button.getBoundingClientRect();
    return r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth && document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)?.closest('button') === button;
  })`)) throw new Error('A right-click menu action is clipped or covered');
  await evaluate(`document.activeElement.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true,cancelable:true}))`);
  await waitFor(() => evaluate('!document.querySelector(".conversation-actions-menu") && document.activeElement === document.querySelector(".conversation-item")'));
  await evaluate('document.querySelector(".conversation-more").click()');
  await waitFor(() => evaluate('document.querySelector(".conversation-more").getAttribute("aria-expanded") === "true"'));
  await evaluate('document.querySelector(".conversation-more").click()');
  await waitFor(() => evaluate('!document.querySelector(".conversation-actions-menu")'));
  await evaluate(`document.querySelector('.conversation-item').dispatchEvent(new KeyboardEvent('keydown',{key:'F10',shiftKey:true,bubbles:true,cancelable:true}))`);
  await waitFor(() => evaluate('!!document.querySelector(".conversation-actions-menu")'));
  await delay(5500);
  await evaluate(deleteMenuAction);
  await waitFor(() => evaluate('document.body.innerText.includes("The saved connection could not be deleted.")'));
  if (await evaluate('window.gpq.loadContacts().then(items => items.length)') !== savedCount) throw new Error('Deletion without trusted user confirmation changed the saved contacts');
  const openWorkspace = name => evaluate(`[...document.querySelectorAll('.modern-nav button')].find(button => button.getAttribute('aria-label') === ${JSON.stringify(name)}).click()`);
  await openWorkspace('Groups');
  await evaluate("document.querySelector('[aria-label=\"Invites for Fixture group\"]').click()");
  await evaluate("[...document.querySelectorAll('.group-setup-note button')].find(button => button.textContent === 'Network settings').click()");
  await waitFor(() => evaluate("Boolean(document.querySelector('.network-mode-card'))"));
  await evaluate("document.querySelector('.network-mode-card input[aria-label^=\"Use with my own VPN\"]').click()");
  await evaluate("document.querySelector('[aria-modal=true] button.primary').click()");
  await waitFor(() => evaluate("document.querySelector('.network-mode-state.direct') !== null"));
  await settleFrame();
  await evaluate("Promise.allSettled(document.querySelector('.network-mode-card').getAnimations({ subtree: true }).map(animation => animation.finished))");
  const switchStates = await evaluate(`[...document.querySelectorAll('.network-mode-card .toggle-row')].map(row => {
    const track = row.querySelector('.toggle-ui');
    const face = getComputedStyle(track);
    const thumb = getComputedStyle(track, '::after');
    const transform = new DOMMatrix(thumb.transform === 'none' ? undefined : thumb.transform);
    const px = value => parseFloat(value);
    const rgb = value => value.match(/\\d+/g).slice(0, 3).map(Number);
    const luminance = value => rgb(value).map(n => n / 255)
      .map(n => n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4)
      .reduce((sum, n, i) => sum + n * [0.2126, 0.7152, 0.0722][i], 0);
    const checked = row.querySelector('input').checked;
    const top = px(face.borderTopWidth) + px(thumb.top);
    const bottom = track.offsetHeight - top - px(thumb.height);
    const left = px(face.borderLeftWidth) + px(thumb.left) + transform.m41;
    const right = track.offsetWidth - left - px(thumb.width);
    const colors = [luminance(face.backgroundColor), luminance(thumb.backgroundColor)].sort((a, b) => b - a);
    return { checked, centered: top === bottom, edge: checked ? right : left, contrast: (colors[0] + 0.05) / (colors[1] + 0.05) };
  })`);
  if (!switchStates.some(item => item.checked) || !switchStates.some(item => !item.checked) ||
      switchStates.some(item => !item.centered || Math.abs(item.edge - 3) > 0.5 || item.contrast < 3)) {
    throw new Error(`Switch contrast or geometry failed: ${JSON.stringify(switchStates)}`);
  }
  await evaluate("window.gpq.readText().then(text => { globalThis.testClipboardBeforeInvite = text; })");
  try {
    await openWorkspace('Messages');
    await evaluate("document.querySelector('.sidebar-connect').click()");
    await evaluate("[...document.querySelectorAll('.connection-options button')].find(button => button.textContent.includes('Magnet DHT')).click()");
    const flowButton = label => `[...document.querySelectorAll('.connection-panel button')].find(button => button.textContent.trim() === ${JSON.stringify(label)})`;
    await evaluate(`${flowButton('Create an invite')}.click()`);
    if (await evaluate(`${flowButton('Publish invite')}.disabled`)) throw new Error('Magnet DHT publishing is disabled in direct mode');
    await evaluate(`${flowButton('Use an invite')}.click()`);
    if (!(await evaluate(`${flowButton('Find and connect')}.disabled`))) throw new Error('Magnet DHT joining needs a capability or saved contact');
    await evaluate("window.gpq.generateMagnet({}).then(magnet => window.gpq.copyText(magnet))");
    await evaluate(`${flowButton('Paste link')}.click()`);
    await waitFor(() => evaluate(`!${flowButton('Find and connect')}.disabled`));
    await evaluate("document.querySelector('.flow-back').click()");
    await openWorkspace('Groups');
    await evaluate("document.querySelector('[aria-label=\"Invites for Fixture group\"]').click()");
    await evaluate("[...document.querySelectorAll('.group-setup-note button')].find(button => button.textContent === 'Use suggested relays').click()");
    await waitFor(() => evaluate("[...document.querySelectorAll('.group-room [role=tabpanel]:not([hidden]) button')].some(button => button.textContent.trim() === 'Copy private invite link' && !button.disabled)"));
    await evaluate("document.querySelector('.group-tabs button[aria-controls$=panel-chat]').click()");
    const copyInvite = `document.querySelector('.group-room-header [aria-label="Copy invite"]')`;
    await evaluate(`${copyInvite}.click()`);
    if (await evaluate("document.querySelector('.group-tabs [aria-selected=true]').textContent") !== 'Chat') throw new Error('Copy invite left the active chat');
    await evaluate("document.querySelector('.group-tabs button[aria-controls$=panel-invite]').click()");
    const result = await waitFor(() => evaluate("document.querySelector('.group-room [role=status].setting-note:is(.ok,.failed)')?.innerText"));
    if (!result.startsWith('Link copied.')) throw new Error(`Group invite creation failed: ${result}`);
    const link = await evaluate('window.gpq.readText()');
    const invite = parseGroupBootstrapInvite(groupInviteCode(link));
    if (!link.startsWith('ocra://group/join?invite=') || invite.groupName !== 'Fixture group' || invite.abusePolicy.publiclyPosted) {
      throw new Error('The copied link did not describe a private invitation to the created group');
    }
    const savedCapabilityId = await evaluate('window.gpq.loadGroups().then(groups => groups.find(group => group.name === "Fixture group")?.bootstrapCapabilityId)');
    if (savedCapabilityId !== invite.capabilityId) throw new Error('The group did not retain the copied invite capability');
    await evaluate("document.querySelector('.group-tabs button[aria-controls$=panel-chat]').click()");
    await evaluate(`${copyInvite}.click()`);
    await waitFor(() => evaluate('document.body.innerText.includes("Group invite link copied")'));
    if (await evaluate('window.gpq.readText()') !== link) throw new Error('Copying the private invite replaced the existing link');
  } finally {
    await evaluate("window.gpq.copyText(globalThis.testClipboardBeforeInvite).finally(() => { delete globalThis.testClipboardBeforeInvite; })");
    await evaluate("window.gpq.setNetworkMode('paused')");
  }
  await fs.writeFile(path.join(output, 'accessibility.json'), JSON.stringify(accessibility, null, 2));
  if (accessibility.some(view => view.violations.length)) throw new Error('Accessibility violations found. See test-results/redesign/accessibility.json');
  if (rendererErrors.length) throw new Error(`Renderer exceptions: ${rendererErrors.join('; ')}`);
  await fs.writeFile(path.join(output, 'report.json'), JSON.stringify({ ...report, setupBackPreservesName: true, conversationSearch: true, conversationKeyboard: true, popoverDismissal: true, settingsSearch: true, settingsKeyboardSave: true, dialogKeyboard: true, settingsCategoryTabs: true, settingsNetworkNavigation: true, settingsPinnedHeader: true, searchFocusChecks, composerAutoSizing: true, screenSourceCardLayout: true, controlLayoutsChecked: 57, workspaceLayoutsChecked: 16, rendererExceptions: rendererErrors.length, connectionChecks }, null, 2));
  console.log(JSON.stringify({ passed: true, ...report, setupBackPreservesName: true, connectionLayoutsChecked: connectionChecks.length }));
  await evaluate('setTimeout(() => window.gpq.close(), 50); true');
  await Promise.race([new Promise(resolve => child.once('exit', resolve)), delay(5000)]);
} finally { socket?.close(); if (child.exitCode === null) child.kill(); }
