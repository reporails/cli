// usage: node xray_panels.mjs <page-url> <mode> [<session file> <row>]
// With a session file and a row, the page is the real `ails xray` on that file and a view update is the row appended to it; without them the page is
// served over a fixture view and an update swaps the fixture.
// Drives the Sources panel, the right column and the details contents of the bundled page and prints one JSON object.
import { appendFileSync } from 'node:fs';
import { openPage, toGraph, sleep, nameBox, SPLIT_WORDS } from './xray_cdp.mjs';

const [url, mode, sessionFile, row] = process.argv.slice(2);
const page = await openPage(url, 1440, 1000);
await toGraph(page);
const ready = await page.until(`!!document.querySelector('#sources .ssec') && !!document.querySelector('#inspector .ix-head')`);
const out = { ready: !!ready };
const click = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return false; e.click(); return true; })()`);
const groups = () => page.ev(`[...document.querySelectorAll('#sources .ssec')].map(s => ({
  kind: s.dataset.kind, used: (s.querySelector('.ct .used') || {}).textContent || '', total: (s.querySelector('.ct .tot') || {}).textContent || '',
  title: (s.querySelector('.ct') || {}).title || '', finds: (s.querySelector('.sx-sub.gf') || {}).textContent || null,
  off: (s.querySelector('.sx-sub.off') || {}).textContent || null, eye: s.querySelector('.sx-eye') ? s.querySelector('.sx-eye').getAttribute('aria-label') : null,
  rows: s.querySelectorAll('.sr').length, more: (s.querySelector('.smore') || {}).textContent || null, dots: s.querySelectorAll('.sh .sdot').length }))`);

if (mode === 'eye' && ready) {
  await click('[data-groups="open"]');
  await click('#sources .smore');
  await sleep(100);
  out.before = await groups();
  out.cardsBefore = await page.ev(`document.querySelectorAll('.card[data-node]').length`);
  await click('.sx-eye[data-eye="agent"]');
  await sleep(150);
  out.after = await groups();
  out.cardsAfter = await page.ev(`document.querySelectorAll('.card[data-node]').length`);
}

if (mode === 'rows' && ready) {
  await click('[data-groups="open"]');
  await sleep(100);
  out.groups = await groups();
  out.rows = await page.ev(`[...document.querySelectorAll('#sources .sr')].map(r => ({ id: r.dataset.source || r.dataset.peek, name: r.querySelector('.sn').textContent, line2: r.querySelector('.sw').textContent, scoped: !!r.querySelector('.scoped'), never: r.classList.contains('never') }))`);
}

if (mode === 'column' && ready) {
  const read = () => page.ev(`({ kicker: document.querySelector('#inspector .ix-kicker').textContent, back: (document.querySelector('#inspector .ix-back') || {}).textContent || null,
    name: document.querySelector('#inspector .nm').textContent, output: (document.querySelector('#inspector .ix-out') || {}).textContent || null,
    chips: document.querySelectorAll('#inspector .ix-chips .chip[aria-label]').length, tiles: [...document.querySelectorAll('#inspector .ix-tile')].map(t => t.textContent),
    total: document.querySelector('#inspector .ix-total').textContent,
    rows: [...document.querySelectorAll('#inspector .ic')].map(r => ({ size: r.querySelector('.ic-k').textContent, label: r.querySelector('.ic-n').textContent, source: r.dataset.source || null, peek: r.dataset.peek || null })),
    tools: [...document.querySelectorAll('#inspector .ix-tool')].map(r => ({ tool: r.dataset.tool, n: Number(r.querySelector('.n').textContent) })),
    withheld: [...document.querySelectorAll('#inspector .ix-quiet')].map(q => q.textContent), drill: !!document.querySelector('#inspector [data-drill]') })`);
  out.main = await read();
  await click('.card[data-node="a4"]');
  await sleep(150);
  out.sub = await read();
  await click('#inspector .ix-back');
  await sleep(150);
  out.again = await read();
}

if (mode === 'open_mark' && ready) {
  const marked = () => page.ev(`[...document.querySelectorAll('.open')].map(e => ({ tag: e.tagName, peek: e.dataset.peek || null, source: e.dataset.source || null, expanded: e.getAttribute('aria-expanded') }))`);
  out.card = await page.ev(`(document.querySelector('.snode[data-source]') || { dataset: {} }).dataset.source || null`);
  out.none = await marked();
  await click(`.snode[data-source=${JSON.stringify(out.card)}]`);
  await page.until(`!!document.querySelector('.pk-dialog')`);
  out.afterCard = await marked();
  await click('[data-close-peek].pk-x');
  await sleep(100);
  out.afterClose = await marked();
  await click('#inspector [data-peek="peak:main"]');
  await page.until(`!!document.querySelector('.pk-dialog .pk-lg')`);
  out.afterRow = await marked();
}

if (mode === 'open_layout' && ready) {
  const look = (sel, dot) => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const c = getComputedStyle(e);
    const d = e.querySelector(${JSON.stringify(dot)});
    return { open: e.classList.contains('open'), display: c.display, marginTop: c.marginTop, textAlign: c.textAlign, dot: d ? d.getBoundingClientRect().width : null }; })()`);
  await click('[data-groups="open"]');
  await sleep(100);
  const rows = await page.ev(`[...document.querySelectorAll('#sources .sr[data-source]')].slice(0, 2).map(r => r.dataset.source)`);
  const srSel = id => `#sources .sr[data-source=${JSON.stringify(id)}]`;
  out.srKeys = rows;
  out.srPlain = await look(srSel(rows[1]), '.sdot');
  await click(srSel(rows[0]));
  await page.until(`!!document.querySelector('.pk-dialog')`);
  out.srOpen = await look(srSel(rows[0]), '.sdot');
  out.srSibling = await look(srSel(rows[1]), '.sdot');
  await click('[data-close-peek].pk-x');
  await sleep(100);
  const ic = await page.ev(`[...document.querySelectorAll('#inspector .ic[data-peek], #inspector .ic[data-source]')].slice(0, 2).map(r => r.dataset.peek ? 'peek=' + r.dataset.peek : 'source=' + r.dataset.source)`);
  const icSel = k => { const [a, v] = k.split('='); return `#inspector .ic[data-${a}=${JSON.stringify(v)}]`; };
  out.icKeys = ic;
  out.icPlain = await look(icSel(ic[1]), '.chip');
  await click(icSel(ic[0]));
  await page.until(`!!document.querySelector('.pk-dialog')`);
  out.icOpen = await look(icSel(ic[0]), '.chip');
  out.icSibling = await look(icSel(ic[1]), '.chip');
}

if (mode === 'open_more' && ready) {
  const state = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); return e ? { expanded: e.getAttribute('aria-expanded'), on: e.classList.contains('on') || e.classList.contains('open') } : null; })()`);
  out.stationKey = await page.ev(`(document.querySelector('.station[data-source]') || { dataset: {} }).dataset.source || null`);
  await click('.station[data-source]');
  await page.until(`!!document.querySelector('.pk-dialog')`);
  out.station = await state('.station[data-source]');
  await click('[data-close-peek].pk-x');
  await sleep(100);
  await click('.tab[data-tab="calls"]');
  await page.until(`!!document.querySelector('#view-calls .vl-row[data-peek]')`);
  out.peek = await page.ev(`document.querySelector('#view-calls .vl-row[data-peek]').dataset.peek`);
  await click(`#view-calls .vl-row[data-peek=${JSON.stringify(out.peek)}]`);
  await page.until(`!!document.querySelector('#side-calls .pk-title')`);
  out.row = await state(`#view-calls .vl-row[data-peek=${JSON.stringify(out.peek)}]`);
  out.rowCount = await page.ev(`document.querySelectorAll('#view-calls .vl-row').length`);
  await page.ev(`(() => { const v = document.querySelector('#view-calls .vl'); v.scrollTop = v.scrollHeight; })()`);
  await sleep(300);
  out.away = await state(`#view-calls .vl-row[data-peek=${JSON.stringify(out.peek)}]`);
  await page.ev(`(() => { const v = document.querySelector('#view-calls .vl'); v.scrollTop = 0; })()`);
  await sleep(300);
  out.back = await state(`#view-calls .vl-row[data-peek=${JSON.stringify(out.peek)}]`);
  out.strip = await page.ev(`(() => { const e = document.querySelector('.tb-canvas'); return { expanded: e.getAttribute('aria-expanded'), open: e.classList.contains('open') || e.classList.contains('on') }; })()`);
}

if (mode === 'details' && ready) {
  await click('#sources .sr[data-source="CLAUDE.md"]');
  await page.until(`!!document.querySelector('.pk-dialog pre.peek')`);
  out.source = await page.ev(`({ title: document.querySelector('.pk-title').textContent, text: document.querySelector('.pk-dialog pre.peek').textContent, body: document.querySelector('.pk-dialog').textContent })`);
  await click('[data-close-peek].pk-x');
  await sleep(100);
  await click('#inspector [data-peek="peak:main"]');
  await page.until(`!!document.querySelector('.pk-dialog .pk-lg')`);
  out.peak = await page.ev(`({ title: document.querySelector('.pk-title').textContent, pcts: [...document.querySelectorAll('.pk-dialog .pk-lg .pct')].map(e => e.textContent), sizes: [...document.querySelectorAll('.pk-dialog .pk-lg .v')].map(e => e.textContent) })`);
  await click('[data-close-peek].pk-x');
  await sleep(100);
  await click('#inspector [data-peek="cost:main"]');
  await page.until(`!!document.querySelector('.pk-dialog .pk-kv')`);
  out.cost = await page.ev(`document.querySelector('.pk-dialog').textContent`);
}

if (mode === 'unpriced' && ready) {
  await click('#inspector [data-peek="cost:main"]');
  await page.until(`!!document.querySelector('.pk-dialog .pk-kv')`);
  out.cost = await page.ev(`document.querySelector('.pk-dialog').textContent`);
}

if (mode === 'eye_hover' && ready) {
  await click('[data-groups="open"]');
  await sleep(100);
  await click('.sx-eye[data-eye="agent"]');
  await sleep(150);
  const sel = '#sources .ssec[data-kind="agent"] .sr';
  await page.ev(`document.querySelector(${JSON.stringify(sel)}).scrollIntoView({ block: 'center' }); 0`);
  const p = await page.ev(`(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: p.x, y: p.y, button: 'none' });
  await sleep(300);
  out.eyePressed = await page.ev(`document.querySelector('.sx-eye[data-eye="agent"]').getAttribute('aria-pressed')`);
  out.hovered = await page.ev(`document.querySelector(${JSON.stringify(sel)}).classList.contains('on')`);
}

const swap = view => page.ev(`fetch('/test/swap?view=${view}').then(() => 0)`);
// The page's own view version, as the server's ETag says it.
const viewVersion = () => page.ev(`fetch('/view', { headers: { 'x-xray-token': document.querySelector('meta[name="xray-token"]').content } }).then(r => r.headers.get('etag'))`);
const grow = async () => { if (sessionFile) appendFileSync(sessionFile, row + '\n'); else await swap('view_sample'); };
const SUB_CARD = '.card[data-node]:not([data-node="main"])';
const centre = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.scrollIntoView({ block: 'center', inline: 'center' }); const r = e.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
const hoverOn = async sel => { const p = await centre(sel); await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: p.x, y: p.y, button: 'none' }); await sleep(250); };

if (mode === 'hover_calm' && ready) {
  const column = () => page.ev(`document.querySelector('#inspector').innerText`);
  const open = () => page.ev(`[...document.querySelectorAll('#sources .sh[data-source-group]')].map(b => b.dataset.sourceGroup + ':' + b.getAttribute('aria-expanded')).join(' ')`);
  out.columnBefore = await column();
  out.openBefore = await open();
  const spine = await page.ev(`[...document.querySelectorAll('#canvas [data-source]')].filter(e => e.tagName !== 'path').map(e => e.tagName.toLowerCase() + '[data-source="' + e.dataset.source + '"]')`);
  out.hovered = 0;
  for (const sel of spine.slice(0, 8)) { await hoverOn(sel); out.hovered++; }
  await hoverOn('#sources .ssec .sh[data-source-group]');
  await hoverOn('#sources .ssec:last-child .sh');
  out.columnAfter = await column();
  out.openAfter = await open();
  // A station where the spine has one, else the card of a source that entered the context (an arrow is drawing only).
  const target = (await page.ev(`!!document.querySelector('#canvas .station[data-source]')`)) ? '#canvas .station[data-source]' : '#canvas .snode[data-source]';
  out.station = await page.ev(`(() => { const e = document.querySelector(${JSON.stringify(target)}); return e ? e.dataset.source : null; })()`);
  const at = await centre(target);
  for (const type of ['mousePressed', 'mouseReleased']) await page.send('Input.dispatchMouseEvent', { type, x: at.x, y: at.y, button: 'left', clickCount: 1 });
  out.dialog = !!(await page.until(`!!document.querySelector('.pk-dialog .pk-title')`));
  out.title = await page.ev(`(document.querySelector('.pk-title') || {}).textContent || ''`);
}

if (mode === 'pin' && ready) {
  const name = () => page.ev(`(document.querySelector('#canvas .fbanner b') || {}).textContent || ''`);
  const rows = await page.ev(`[...document.querySelectorAll('#sources .sr[data-source]')].map(r => r.dataset.source)`);
  await click(`#sources .sr[data-source="${rows[0]}"]`);
  await page.until(`!!document.querySelector('.pk-dialog .pk-act')`);
  out.pinnedByClick = await page.ev(`!!document.querySelector('#canvas [data-clear]')`);
  await page.ev(`[...document.querySelectorAll('.pk-dialog .pk-act')].find(b => b.textContent.trim() === 'Pin on graph').click(); 0`);
  await sleep(200);
  out.pinned = await name();
  out.clearAtOnce = await page.ev(`!!document.querySelector('#canvas [data-clear]')`);
  await hoverOn(`#sources .sr[data-source="${rows[1]}"]`);
  out.whileHovering = await name();
  out.versionBefore = await viewVersion();
  await grow();
  await sleep(3000);
  out.versionAfter = await viewVersion();
  out.afterUpdate = await name();
  out.clearAfterUpdate = await page.ev(`!!document.querySelector('#canvas [data-clear]')`);
  await click('#canvas [data-clear]');
  await sleep(200);
  out.clearAfterClear = await page.ev(`!!document.querySelector('#canvas [data-clear]')`);
}

if (mode === 'eye_line' && ready) {
  out.rows = await page.ev(`[...document.querySelectorAll('#sources .ssec')].filter(s => s.querySelector('.sx-eye')).map(s => {
    const t = s.querySelector('.sx-title').getBoundingClientRect(), e = s.querySelector('.sx-eye').getBoundingClientRect(), sub = s.querySelector('.sx-sub');
    return { kind: s.dataset.kind, titleTop: t.top, titleBottom: t.bottom, eyeTop: e.top, eyeBottom: e.bottom, subTop: sub ? sub.getBoundingClientRect().top : null };
  })`);
  await click('.sx-eye[data-eye="agent"]');
  await sleep(150);
  out.hiddenRow = await page.ev(`(() => { const s = document.querySelector('#sources .ssec[data-kind="agent"]'); const t = s.querySelector('.sx-title').getBoundingClientRect(), e = s.querySelector('.sx-eye').getBoundingClientRect(), sub = s.querySelector('.sx-sub.off'); return { titleTop: t.top, titleBottom: t.bottom, eyeTop: e.top, eyeBottom: e.bottom, subTop: sub ? sub.getBoundingClientRect().top : null }; })()`);
}

if (mode === 'sub_cost' && ready) {
  const tiles = () => page.ev(`[...document.querySelectorAll('#inspector .ix-tile.cost')].map(t => t.innerText)`);
  out.mainTile = await tiles();
  await click(SUB_CARD);
  await sleep(200);
  out.subTile = await tiles();
}

if (mode === 'handoff' && ready) {
  const opened = async pill => {
    await click(`.card[data-node="a4"]`);
    await page.until(`!!document.querySelector('.pill-arch.${pill}[data-peek]')`);
    await click(`.pill-arch.${pill}[data-peek]`);
    await page.until(`!!document.querySelector('.pk-dialog pre.peek')`);
    const seen = await page.ev(`({ kicker: document.querySelector('.pk-k').textContent, text: document.querySelector('.pk-dialog pre.peek').textContent, tag: document.querySelector('.pill-arch.${pill}[data-peek]').tagName })`);
    await click('[data-close-peek].pk-x');
    await sleep(100);
    return seen;
  };
  out.down = await opened('down');
  out.up = await opened('up');
}

if (mode === 'short_pills' && ready) {
  await click('.card[data-node="a4"]');
  await page.until(`!!document.querySelector('.pill-arch.up[data-peek]')`);
  const rect = pill => page.ev(`(() => { const r = document.querySelector('.pill-arch.${pill}[data-peek]').getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }; })()`);
  out.down = { rect: await rect('down') };
  out.up = { rect: await rect('up') };
  for (const pill of ['down', 'up']) {
    // Whatever is on top at the pill's centre takes a user's click.
    const r = out[pill].rect;
    out[pill].top = await page.ev(`(() => { const e = document.elementFromPoint(${(r.left + r.right) / 2}, ${(r.top + r.bottom) / 2}); return e && e.classList.contains('pill-arch') ? [...e.classList].find(c => c === 'down' || c === 'up') : null; })()`);
    await click(`.pill-arch.${pill}[data-peek]`);
    await page.until(`!!document.querySelector('.pk-dialog pre.peek')`);
    out[pill].kicker = await page.ev(`document.querySelector('.pk-k').textContent`);
    await click('[data-close-peek].pk-x');
    await sleep(100);
  }
}

if (mode === 'failed_handback' && ready) {
  await click('.card[data-node="a9"]');
  await page.until(`!!document.querySelector('.pill-arch.up[data-peek]')`);
  await click('.pill-arch.up[data-peek]');
  await page.until(`!!document.querySelector('.pk-dialog pre.peek')`);
  out.pill = await page.ev(`({ kicker: document.querySelector('.pk-k').textContent, title: document.querySelector('.pk-dialog').textContent, text: document.querySelector('.pk-dialog pre.peek').textContent })`);
  await click('[data-close-peek].pk-x');
  await sleep(100);
  await click('.card[data-node="a9"]');
  await page.until(`!!document.querySelector('#inspector [data-drill]')`);
  await click('#inspector [data-drill]');
  await page.until(`!!document.querySelector('.card.bottom[data-peek]')`);
  const line = await page.ev(`(document.querySelector('.card.bottom') || {}).textContent`);
  await click('.card.bottom[data-peek]');
  await page.until(`!!document.querySelector('.pk-dialog pre.peek')`);
  out.failed = await page.ev(`({ line: ${JSON.stringify(line)}, kicker: document.querySelector('.pk-k').textContent, text: document.querySelector('.pk-dialog pre.peek').textContent })`);
}

// Text that does not fit its box: the page is narrowed to 1280 px, then each box is measured as drawn.
const narrow = async () => { await page.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false }); await sleep(250); };
const fit = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const c = getComputedStyle(e), r = e.getBoundingClientRect();
  return { textOverflow: c.textOverflow, clipped: e.scrollWidth > e.clientWidth, right: r.right, width: r.width, text: e.textContent }; })()`);

// The own context row at each width: its name, its second line (the item count and the basis) and its size.
if (mode === 'own_row' && ready) {
  out.widths = {};
  for (const width of [1280, 1920]) {
    await page.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false });
    await sleep(250);
    out.widths[width] = {
      name: await nameBox(page, '#inspector [data-own-group] .ic-n'),
      detail: await fit('#inspector [data-own-group] .ic-w'),
      size: await fit('#inspector [data-own-group] .ic-k'),
    };
  }
}

// Every time and basis in the right column, at each width: the box holds the whole text, whatever the row's name holds.
if (mode === 'row_clips' && ready) {
  out.widths = {};
  for (const width of [1280, 1920]) {
    await page.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false });
    await sleep(250);
    out.widths[width] = await page.ev(`[...document.querySelectorAll('#inspector .ic-s, #inspector [data-own-group] .ic-w')].map(e => {
      const text = document.createRange(); text.selectNodeContents(e);
      return { kind: e.classList.contains('ic-w') ? 'basis' : 'time', text: e.textContent, width: e.getBoundingClientRect().width,
        whole: text.getBoundingClientRect().width, clipped: e.scrollWidth > e.clientWidth, name: (e.parentElement.querySelector('.ic-n') || {}).textContent };
    })`);
    out.names = { ...out.names, [width]: await nameBox(page, '#inspector [data-own-group] .ic-n') };
  }
}

if (mode === 'crumb' && ready) {
  await narrow();
  out.crumb = await fit('.crumbs .crumb.here');
  out.crumbs = await page.ev(`document.querySelector('.crumbs').getBoundingClientRect().right`);
}

if (mode === 'kv_words' && ready) {
  await click('#sources .sr[data-source="CLAUDE.md"]');
  await page.until(`!!document.querySelector('.pk-dialog .pk-kv')`);
  // A word is split when its own box spans two lines; a value of one word (a path) is measured as to its box instead.
  out.values = await page.ev(`[...document.querySelectorAll('.pk-dialog .pk-kv .v')].map(v => {
    const words = [...v.textContent.matchAll(/\\S+/g)];
    const split = (${SPLIT_WORDS})(v.firstChild).map(w => w[0]);
    const box = v.getBoundingClientRect(), dialog = document.querySelector('.pk-dialog').getBoundingClientRect();
    return { text: v.textContent, words: words.length, split, over: v.scrollWidth > v.clientWidth, outside: box.right > dialog.right + 0.5 };
  })`);
  out.dialog = await page.ev(`({ over: document.querySelector('.pk-dialog').scrollWidth > document.querySelector('.pk-dialog').clientWidth, body: (b => b.scrollWidth > b.clientWidth)(document.querySelector('.pk-dialog .pk-body')) })`);
}

await page.close();
console.log(JSON.stringify(out));
