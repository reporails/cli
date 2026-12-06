// usage: node xray_layout_floor.mjs <page-url> <width>
// Drives the bundled page at one width, opens each kind of details once, and prints what text did not fit its box and which cards overlap.
import { openPage, toGraph, sleep, nameBox, SPLIT_WORDS } from './xray_cdp.mjs';

const [url, width] = [process.argv[2], Number(process.argv[3])];
const page = await openPage(url, width, 1000);
await toGraph(page);
const ready = await page.until(`!!document.querySelector('#sources .ssec') && !!document.querySelector('.snode')`);
const out = { ready: !!ready, width, states: {} };
const click = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return false; e.click(); return true; })()`);

// One measuring function, run inside the page. `roots` names the boxes whose prose is checked word by word.
const MEASURE = `(roots => {
  const name = e => (e.tagName.toLowerCase() + (typeof e.className === 'string' && e.className ? '.' + e.className.trim().split(/\\s+/).join('.') : ''));
  const clipped = [], clamped = [];
  let boxes = 0;
  for (const e of document.querySelectorAll('body *')) {
    const c = getComputedStyle(e);
    if (c.display === 'none' || !e.getClientRects().length) continue;
    const clip = v => v === 'hidden' || v === 'clip';
    const text = (e.textContent || '').trim();
    if (clip(c.overflowX) && text) {
      boxes++;
      if (e.scrollWidth > e.clientWidth + 1 && c.textOverflow !== 'ellipsis') clipped.push({ at: name(e), text: text.slice(0, 80), scroll: e.scrollWidth, client: e.clientWidth });
    }
    const lc = c.webkitLineClamp;
    if (lc && lc !== 'none' && (!clip(c.overflowY) || !/box|flow-root/.test(c.display))) clamped.push({ at: name(e), text: text.slice(0, 80) });
  }
  const broken = [], split = ${SPLIT_WORDS};
  let words = 0;
  for (const root of document.querySelectorAll(roots)) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n; (n = walker.nextNode());) {
      const parent = n.parentElement;
      if (!parent || parent.closest('pre, code, script, style') || !parent.getClientRects().length) continue;
      words += [...n.textContent.matchAll(/\\S+/g)].length;
      for (const w of split(n)) {
        // a token wider than the box that holds it wraps anywhere on purpose
        const box = parent.closest('.v, .pk-body, .pk-li, .pk-title, p, li, div') || parent;
        const alone = document.createElement('span');
        alone.style.cssText = 'position:absolute;visibility:hidden;white-space:nowrap;font:' + getComputedStyle(parent).font;
        alone.textContent = w[0]; document.body.append(alone);
        const wide = alone.getBoundingClientRect().width > box.clientWidth; alone.remove();
        if (!wide) broken.push({ at: name(parent), word: w[0], text: parent.textContent.trim().slice(0, 80) });
      }
    }
  }
  return { boxes, clipped, clamped, words, broken };
})(ROOTS)`;
const measure = (roots = '.pk-dialog, #side-calls') => page.ev(MEASURE.replace('ROOTS', JSON.stringify(roots)));
const closePeek = async () => { await click('[data-close-peek].pk-x'); await sleep(120); };
// The kind a clicked element opens, as the page names it: the head of its data-peek, or `src` for a source card.
const kindOf = sel => page.ev(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) return null; const p = e.dataset.peek;
  return p ? p.slice(0, p.indexOf(':')) : e.dataset.source ? 'src' : null; })()`);
const opened = async (name, sel, wait) => {
  const kind = await kindOf(sel);
  out.states[name] = { found: await click(sel), kind, shown: !!await page.until(wait) };
  out.states[name].measured = await measure();
};

// the canvas, before anything is opened
out.canvas = await page.ev(`(() => {
  const box = e => { const r = e.getBoundingClientRect(); return { left: r.left, right: r.right, top: r.top, bottom: r.bottom }; };
  const name = e => e.tagName.toLowerCase() + '.' + String(e.className.baseVal ?? e.className).trim().split(/\\s+/).join('.') + ' "' + (e.textContent || '').trim().slice(0, 40) + '"';
  const cards = [...document.querySelectorAll('#canvas .card, #canvas .snode')].filter(e => e.getClientRects().length);
  const others = [...document.querySelectorAll('#canvas svg.trackg, #canvas .tlabel, #canvas .brk span, #canvas .blabel, #canvas .bracket')].filter(e => e.getClientRects().length);
  const hit = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
  const over = [];
  cards.forEach((a, i) => {
    cards.slice(i + 1).forEach(b => { if (hit(box(a), box(b))) over.push(name(a) + ' over ' + name(b)); });
    others.forEach(o => { if (hit(box(a), box(o))) over.push(name(a) + ' over ' + name(o)); });
  });
  return { cards: cards.length, snodeColumns: new Set([...document.querySelectorAll('#canvas .snode')].map(e => Math.round(e.getBoundingClientRect().left))).size,
    others: others.length, tracks: document.querySelectorAll('#canvas svg.trackg path.tpath').length, overlaps: over };
})()`);
out.states.page = { measured: await measure('#canvas') };
out.states.header = { measured: await measure('.crumbs') };

await opened('card', '.snode[data-source]', `!!document.querySelector('.pk-dialog')`);
await closePeek();
await opened('station', '.station[data-source]', `!!document.querySelector('.pk-dialog')`);
await closePeek();
await click('.card[data-node="a4"]');
await page.until(`!!document.querySelector('.pill-arch[data-peek]')`);
await opened('pill', '.pill-arch[data-peek]', `!!document.querySelector('.pk-dialog')`);
await closePeek();
await opened('output', '[data-peek^="output:"]', `!!document.querySelector('.pk-dialog')`);
await closePeek();
await click('.card[data-node="main"]');
await page.until(`!!document.querySelector('[data-own-group]')`);
if (!await page.ev(`!!document.querySelector('[data-own-item]')`)) await click('[data-own-group]');
await page.until(`!!document.querySelector('[data-own-item][data-peek]')`);
out.states.own_row = { measured: await measure('#inspector') };
// An ellipsis may end a label, but the own context row's name keeps at least its first word after the fold arrow.
out.ownName = await nameBox(page, '[data-own-group] .ic-n');
await opened('own_item', '[data-own-item][data-peek]', `!!document.querySelector('.pk-dialog')`);
await closePeek();
// The details of the other kinds, opened from the selected agent's tiles, its compaction list and the canvas.
const DIALOG = `!!document.querySelector('.pk-dialog')`;
for (const [name, sel] of [
  ['peak', '.ix-tile.peak [data-peek]'], ['cost', '.ix-tile.cost [data-peek]'], ['compaction', '[data-peek^="compaction:"]'],
  ['reply', '.ic[data-peek^="reply:"]'], ['loadgroup', '[data-peek^="loadgroup:"]'],
  ['workflow', '.card.workflow[data-peek]'],
]) {
  await opened(name, sel, DIALOG);
  await closePeek();
}
await click('.tab[data-tab="calls"]');
await page.until(`!!document.querySelector('#view-calls .vl-row[data-peek]')`);
await opened('call_row', '#view-calls .vl-row[data-peek]', `!!document.querySelector('#side-calls .pk-title')`);

await page.close();
console.log(JSON.stringify(out));
