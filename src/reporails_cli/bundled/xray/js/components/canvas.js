// The canvas: the current agent's spine over time, its subagents as cards with arches, the stations on the spine and
// the side track of everyday calls. Card placement, scale, arches and ticks are geometry; every fact comes from the view.
import { el, svg, sync } from '../dom.js';
import { clock, k1, range, tk } from '../format.js';
import { callDetail } from '../api.js';
import {
  BAND_OPACITY, BOT_H, FOLD_H, SCOLX, BOT_W, CH, COLX, CW, GROUP_TILES, SH, SPINE_HALF_MAX, SPINE_HALF_MIN, SPX, STATION_EDGE, STATION_HIT, STRIPE_HALF, SW, TOP_W, TOP_Y, TRACK_STEP, TRACK_X0, W, Y0,
  bandColour, fitZoom, layoutTime, labelSlot, lengthFor, mergeStations, placeSources, replyAt, setTracks, stationSide, tickMarks, trackRight,
} from '../geometry.js';
import { foldKey, groupOpen } from '../state.js';
import { FILE_STATE_WORDS } from './compaction.js';
import { markOpen } from './details.js';
import { callIndex, childrenOf, groupFirsts, groupKey, isSpine, kindOfSource, replyParts, sourceFirsts, typeOf } from '../views.js';
import { rendererFor } from './nodes/index.js';
import './loadgroups.js';
import { workflowCard } from './workflows.js';
import * as rail from './rail.js';
import { tile } from './nodes/agent.js';

const VIOLET = '#A594FF', BLUE = '#6EA8FF', WHITE = '#ECECEC', FIND = '#F0883E', NEUTRAL_EDGE = 'rgba(236,236,236,0.20)';

const abs = (cls, left, top, tag = 'div') => {
  const e = el(tag, cls);
  e.style.left = `${left}px`;
  e.style.top = `${top}px`;
  return e;
};

// Makes `e` (made with the 'button' tag) a button that opens the details `peek`, named by its `label`.
function peekButton(e, peek, label, now) {
  e.type = 'button';
  e.dataset.peek = peek;
  markOpen(e, now, [peek]);
  e.setAttribute('aria-label', `${label}: open details`);
}

const hasIt = (focus, node) => !focus || focus.had_by.includes(node.id);

function banner(env, cur, kids) {
  const f = env.graphFocus;
  const box = el('div', 'fbanner');
  if (!f) { box.hidden = true; return box; }
  box.append(el('b', null, f.name), ' ');
  if (!f.had_by.length) box.append('Never loaded by any agent in this session.');
  else {
    if (f.agent_type) {
      const n = kids.filter(c => f.had_by.includes(c.id)).length;
      box.append(`${n} of ${kids.length} subagents here are ${f.label}${f.builtin ? ' (built in)' : ''}`);
    } else {
      const n = (cur.child_sources || {})[f.id] || 0;
      const parts = [f.had_by.includes(cur.id) ? 'This agent had it' : 'This agent didn’t have it'];
      if (kids.length) parts.push(`${n} of ${kids.length} subagents here did`);
      if (f.tokens_est) parts.push(`${tk(f.tokens_est, true)} each (estimated)`);
      box.append(parts.join(' · '));
    }
  }
  if (env.state.pinned) {
    const clear = el('button', 'clear', 'Clear');
    clear.dataset.clear = '1';
    box.append(clear);
  }
  return box;
}

// The spine: its outline follows the exact total of the replies (SPINE_HALF_MIN at zero up to SPINE_HALF_MAX at the agent's
// own peak) and the categories stack inside it, left to right in the adapter's order. A band's share of the width is its
// value over the reply's total; a negative remainder counts as 0, and when the estimates overshoot the total the shares are
// taken over their own sum so the bands never leave the spine. Each shape is sampled at the same times, so a band's points
// sit on the outline's.
function spineShapes(cur, scale, cuts, order) {
  const comp = cur.detail.composition;
  const rows = comp && comp.replies ? comp.replies : [];
  const peak = Math.max(1, ...rows.map(r => r[1]));
  const times = [];
  for (let i = 0; i <= 60; i++) times.push(cur.start + (cur.end - cur.start) * i / 60);
  for (const c of cuts) times.push(c - 0.001, c);
  for (const r of rows) if (r[0] >= cur.start && r[0] <= cur.end) times.push(r[0]);
  times.sort((a, b) => a - b);
  const samples = times.map(t => {
    const row = rows.length ? replyAt(rows, cuts, t) : null;
    const total = row ? row[1] : 0;
    const half = SPINE_HALF_MIN + (SPINE_HALF_MAX - SPINE_HALF_MIN) * total / peak;
    const parts = row ? replyParts(comp, row).map(v => Math.max(0, v)) : [];
    const denom = Math.max(1e-9, total, parts.reduce((a, b) => a + b, 0));
    return { y: scale.y(t), half, parts, denom };
  });
  const outline = ptsOf(samples, () => 0, () => 1);
  const bands = [];
  for (const c of order) {
    const i = comp ? comp.keys.indexOf(c.key) : -1;
    if (i < 0) continue;
    const before = sm => sm.parts.slice(0, i).reduce((a, b) => a + b, 0) / sm.denom;
    bands.push({ key: c.key, index: i, points: ptsOf(samples, before, sm => before(sm) + (sm.parts[i] || 0) / sm.denom) });
  }
  return { outline, bands };
}

// The polygon between two fractions of the spine's width at every sample, down the left edge and back up the right.
function ptsOf(samples, from, to) {
  const x = (sm, f) => (SPX - sm.half + 2 * sm.half * f).toFixed(1);
  const left = samples.map(sm => `${x(sm, from(sm))},${sm.y.toFixed(1)}`);
  const right = samples.map(sm => `${x(sm, to(sm))},${sm.y.toFixed(1)}`).reverse();
  return [...left, ...right].join(' ');
}

function ticks(cur, scale) {
  return tickMarks(cur, scale.y).filter(m => !scale.inFold(m.t)).map(m => {
    const e = abs('tick', 0, m.y - 7);
    e.textContent = clock(m.t);
    return e;
  });
}

// A 2 px bar beside the time labels wherever the scale was stretched, and the one-line note saying so.
function stretches(scale) {
  const link = abs('callslink', 0, 24, 'button');
  link.dataset.tab = 'calls';
  link.dataset.callsScope = 'one';
  link.textContent = 'open in Tool calls →';
  if (!scale.stretches.length) return [link];
  const out = scale.stretches.map(s => {
    const e = abs('stretch', 40, s.y0);
    e.style.height = `${s.y1 - s.y0}px`;
    e.title = `Scale stretched ${s.factor.toFixed(1)}× between ${clock(s.t0)} and ${clock(s.t1)}`;
    return e;
  });
  const note = abs('scalenote mono', 0, 6);
  note.textContent = '▍ time scale stretched where agents fan out';
  return [...out, note, link];
}

// A stripe or failure-run label has its whole text and a short form (a duration, a count): with little room it shows the
// short form, with none it shows no text.
function labelOf(e, full, short) {
  e.textContent = full;
  e.dataset.full = full;
  e.dataset.short = short;
  return e;
}

const ruler = document.createElement('canvas').getContext('2d');
const textWidth = (e, text) => { ruler.font = getComputedStyle(e).font; return ruler.measureText(text).width; };

// A label that shows less than its whole text gives the whole text on hover and to screen readers, from the label itself
// or, with no text left to point at, from its stripe or bracket.
function showForm(label, marker, form) {
  const { full, short } = label.dataset;
  label.textContent = form === 'full' ? full : form === 'short' ? short : '';
  const reach = form === 'short' ? label : form === 'none' ? marker : null;
  for (const e of [label, marker]) {
    e.classList.toggle('cut', e === reach);
    if (e === reach) { e.title = full; e.setAttribute('role', 'img'); e.setAttribute('aria-label', full); }
    else for (const a of ['title', 'role', 'aria-label']) e.removeAttribute(a);
  }
}

function breaks(scale) {
  return scale.marks.map(b => {
    const e = abs('brk', 0, b.y0);
    e.style.height = `${Math.max(6, b.y1 - b.y0)}px`;
    const minutes = `${Math.round((b.end - b.start) / 60)} min`;
    e.append(labelOf(el('span'), `no activity · ${minutes}`, minutes));
    return e;
  });
}

function topNode(env, cur, focus) {
  const box = abs('card top' + (hasIt(focus, cur) ? '' : ' dim') + (focus && hasIt(focus, cur) ? ' ring' : ''), SPX - TOP_W / 2, TOP_Y);
  box.dataset.node = cur.id;
  box.title = cur.name;
  box.style.width = `${TOP_W}px`;
  box.style.height = `${CH}px`;
  box.append(rendererFor(cur.kind).card(cur, { ...env, top: true }));
  return box;
}

function childCard(env, c, p, match, selected) {
  const focus = env.graphFocus;
  const box = abs('card', p.left, p.top);
  box.dataset.node = c.id;
  box.title = c.name;
  if (p.launchY !== undefined) box.dataset.launchY = p.launchY.toFixed(1);
  box.dataset.kind = c.kind;
  box.tabIndex = 0;
  box.setAttribute('role', 'button');
  box.setAttribute('aria-label', `${c.kind} ${c.name}${c.descendants ? `, has ${c.descendants} nested` : ''}`);
  box.style.width = `${CW}px`;
  box.style.height = `${CH}px`;
  if (selected) box.classList.add('sel');
  if (c.descendants > 0) box.classList.add('stackcard');
  if (!match) box.classList.add('dim');
  if (focus && match) box.classList.add('ring');
  for (const [cls, y] of [['h1', 14], ['h2', CH - 22]]) {
    const h = el('i', 'hd ' + cls);
    h.style.left = '-4px';
    h.style.top = `${y}px`;
    box.append(h);
  }
  box.append(rendererFor(c.kind).card(c, { ...env, top: false }));
  // The name carries what the card shows: its duration and what each slot chip says.
  const facts = [box.querySelector('.sub'), ...box.querySelectorAll('.chip[aria-label]')].filter(Boolean).map(n => n.getAttribute('aria-label') || n.textContent);
  box.setAttribute('aria-label', [box.getAttribute('aria-label'), ...facts].join(', '));
  return box;
}

// The y the child's way back lands on the spine, or null while it has not come back.
function backY(c, edge, scale) {
  const outcome = edge ? edge.outcome : null;
  const backT = edge && edge.back_t != null ? edge.back_t : outcome === 'running' || outcome === null ? null : c.end;
  return backT == null ? null : scale.y(backT);
}

// A collapsed group: one thick edge out at the first launch, one thin edge back from the card per member.
function groupEdges(env, grp, p, scale, matchOf, g, marks) {
  const match = grp.members.some(matchOf);
  const dim = match ? NEUTRAL_EDGE : 'rgba(236,236,236,0.05)';
  const ys = p.launchY;
  const mx = (SPX + p.inner) / 2, ay = p.top + 18, by = p.top + CH - 18;
  const w = Math.min(3, 1.1 + (grp.burst.down_tokens || 0) / 4500);
  g.append(svg('path', {
    d: `M${SPX},${ys.toFixed(1)} C${mx.toFixed(1)},${ys.toFixed(1)} ${mx.toFixed(1)},${ay.toFixed(1)} ${p.inner.toFixed(1)},${ay.toFixed(1)}`,
    fill: 'none', 'data-group': grp.key, stroke: match ? VIOLET : dim, 'stroke-width': w.toFixed(2), class: 'arch out',
  }));
  marks.append(svg('circle', { cx: SPX, cy: ys.toFixed(1), r: 2.5, fill: VIOLET, opacity: match ? 0.8 : 0.2 }));
  for (const c of grp.members) {
    const ye = backY(c, env.ix.edges.get(c.id), scale);
    if (ye === null) continue;
    g.append(svg('path', {
      d: `M${p.inner.toFixed(1)},${by.toFixed(1)} C${mx.toFixed(1)},${by.toFixed(1)} ${mx.toFixed(1)},${ye.toFixed(1)} ${SPX},${ye.toFixed(1)}`,
      fill: 'none', 'data-group': grp.key, stroke: dim, 'stroke-width': 0.9, class: 'arch back group-back',
    }));
    marks.append(svg('circle', { cx: SPX, cy: ye.toFixed(1), r: 2.5, fill: '#8A8C92', opacity: match ? 0.6 : 0.15 }));
  }
}

function groupCard(env, grp, p, match) {
  const picked = grp.members.find(m => m.id === env.state.sel);
  const box = abs('card group' + (match || picked ? '' : ' dim') + (env.graphFocus && match ? ' ring' : '') + (picked ? ' picked' : ''), p.left, p.top, 'button');
  box.dataset.group = grp.key;
  box.dataset.launchY = p.launchY.toFixed(1);
  box.setAttribute('aria-expanded', 'false');
  box.setAttribute('aria-label', `${grp.members.length} subagents launched in parallel, ${range(grp.burst.first_launch, grp.burst.last_return)}. Expand to see them.`);
  box.style.width = `${CW}px`;
  box.style.height = `${CH}px`;
  const head = el('span', 'gh');
  head.append(el('span', 'gn mono', `⇉ ${grp.members.length}`), el('b', 'nm', picked ? `● ${picked.name}` : 'in parallel'));
  const tiles = el('span', 'gt');
  const shown = grp.members.length > GROUP_TILES ? GROUP_TILES - 1 : grp.members.length;
  for (const m of grp.members.slice(0, shown)) tiles.append(tile(env.ix, m, 16));
  if (shown < grp.members.length) tiles.append(el('span', 'gm mono', `+${grp.members.length - shown}`));
  const when = el('span', 'gs');
  when.append(el('span', 'sub mono', range(grp.burst.first_launch, grp.burst.last_return)), el('span', 'gx', 'expand ›'));
  box.append(head, when, tiles);
  return box;
}

// The dashed box and header of an expanded group.
function groupBox(grp, p) {
  const box = abs('gbox', p.box.left, p.box.top);
  box.style.width = `${p.box.width}px`;
  box.style.height = `${p.box.height}px`;
  const head = abs('ghead', COLX.R1, p.box.top + 4);
  const label = el('span', 'mono', `⇉ fan-out · ${grp.members.length} subagents in parallel · ${range(grp.burst.first_launch, grp.burst.last_return)}`);
  const btn = el('button', 'gcollapse', 'collapse');
  btn.dataset.group = grp.key;
  btn.setAttribute('aria-expanded', 'true');
  head.append(label, btn);
  return [box, head];
}

function arches(env, kids, placedMap, scale, matchOf, groups) {
  const g = svg('g', { class: 'arches' });
  const marks = svg('g', { class: 'marks' });
  const pills = [];
  for (const c of kids) {
    const p = placedMap.get(c.id);
    const edge = env.ix.edges.get(c.id);
    const on = env.state.sel === c.id;
    const match = matchOf(c);
    const outT = edge ? edge.out_t : c.start;
    const ys = p.launchY !== undefined ? p.launchY : scale.y(outT);
    const outcome = edge ? edge.outcome : null;
    const ye = backY(c, edge, scale);
    const backT = ye;
    const mx = (SPX + p.inner) / 2, ay = p.top + 18, by = p.top + CH - 18;
    const dim = match ? NEUTRAL_EDGE : 'rgba(236,236,236,0.05)';
    const down = edge ? edge.down : 0;
    const wOut = Math.min(3, (1.1 + down / 4500)) * (on ? 1.2 : 1);
    g.append(svg('path', {
      d: `M${SPX},${ys.toFixed(1)} C${mx.toFixed(1)},${ys.toFixed(1)} ${mx.toFixed(1)},${ay.toFixed(1)} ${p.inner.toFixed(1)},${ay.toFixed(1)}`,
      fill: 'none', 'data-node': c.id, stroke: on ? VIOLET : dim, 'stroke-width': wOut.toFixed(2), class: 'arch out' + (on ? ' flow' : ''),
    }));
    if (ye !== null) {
      const returned = outcome === 'returned';
      const wBack = Math.min(3, 0.9 + ((edge && edge.back) || 0) / 2600) * (on ? 1.2 : 1);
      const path = svg('path', {
        d: `M${p.inner.toFixed(1)},${by.toFixed(1)} C${mx.toFixed(1)},${by.toFixed(1)} ${mx.toFixed(1)},${ye.toFixed(1)} ${SPX},${ye.toFixed(1)}`,
        fill: 'none', 'data-node': c.id, stroke: returned ? (on ? BLUE : dim) : 'rgba(164,166,172,0.55)', 'stroke-width': returned ? wBack.toFixed(2) : 1,
        class: 'arch back' + (returned ? '' : ' dashed') + (on && returned ? ' flow' : ''),
      });
      g.append(path);
      marks.append(svg('circle', { cx: SPX, cy: ye.toFixed(1), r: on ? 4 : 2.5, fill: on && returned ? BLUE : '#8A8C92', opacity: on ? 1 : match ? 0.55 : 0.12 }));
    }
    marks.append(svg('circle', { cx: SPX, cy: ys.toFixed(1), r: on ? 4 : 2.5, fill: on ? VIOLET : '#8A8C92', opacity: on ? 1 : match ? 0.55 : 0.12 }));
    if (on) pills.push(...selectedPills(env, c, p, edge, ys, ye, outcome));
  }
  for (const grp of groups) if (!grp.expanded) groupEdges(env, grp, placedMap.get(grp.key), scale, matchOf, g, marks);
  return { arches: g, marks, pills };
}

// Canvas room two stacked arch pills need between their times; a nearer pair sits above and below its times instead of centred on them.
const PILL_PAIR_CLEAR = 24;

function selectedPills(env, c, p, edge, ys, ye, outcome) {
  const pill = (cls, label, y, peek) => {
    const e = abs('pill-arch ' + cls + ' left', SPX, y, peek ? 'button' : 'div');
    e.textContent = label;
    if (!peek) return e;
    peekButton(e, peek, label, env.state.peek);
    return e;
  };
  const out = [pill('down', `↓ ${tk(edge ? edge.down : null, true)} · ${clock(edge ? edge.out_t : c.start)}`, ys, `task:${c.id}`)];
  if (outcome === 'returned' && ye !== null) out.push(pill('up', `↑ ${tk(edge.back, true)} · ${clock(edge.back_t)}`, ye, c.detail.output_source ? `output:${c.id}` : null));
  else if (outcome !== 'returned' && c.detail.output_source) out.push(pill('up', `↑ ${tk(edge ? edge.back : null, true)} · ${clock(edge && edge.back_t != null ? edge.back_t : c.end)}`, ye !== null ? ye : ys, `output:${c.id}`));
  if (out.length === 2 && (ye === null ? 0 : ye - ys) < PILL_PAIR_CLEAR) { out[0].classList.add('above'); out[1].classList.add('below'); }
  return out;
}

// Room a station pill needs beyond a stripe's edge: half of a dot's click area, which stays the same on screen as the
// graph zooms out.
let drawnZoom = 1;
const stationClear = () => STATION_HIT / 2 / drawnZoom;
const shownSource = (env, sid) => { const k = kindOfSource(env.ix, sid); return !k || env.state.layers[k.key]; };

// A kind's label in lower case and singular ("Hooks" is "hook"): what a pill's members are.
const nounOf = k => (k ? k.label.toLowerCase().replace(/s$/, '') : 'source');
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const sharedNoun = ms => (new Set(ms.map(m => m.noun)).size === 1 ? `${ms[0].noun} ` : '');

// What a merged pill holds, in the page's words: "3 hook loads", "1 hook load · 3 firings".
function mergedLabel(members) {
  const loads = members.filter(m => m.type === 'load'), stretches = members.filter(m => m.type === 'hook');
  const parts = [];
  if (loads.length) parts.push(plural(loads.length, `${sharedNoun(loads)}load`));
  if (stretches.length) {
    const n = stretches.reduce((sum, m) => sum + m.calls, 0);
    const bare = loads.length && sharedNoun(members);
    parts.push(plural(n, `${bare ? '' : sharedNoun(stretches)}firing`));
  }
  return parts.join(' · ');
}

// Hooks stay on the spine: a one-off hook load is a station and a repeated stretch of firings is one pill at its middle.
function stationItems(env, cur, scale, folded) {
  const { ix } = env;
  const st = ix.stations.get(cur.id);
  if (!st) return [];
  const stripes = [...scale.cuts.values()].map(c => c.y);
  // A pill keeps clear of a compaction stripe's band: it sits just above or just below it, and one of the segment after a
  // compaction never above that compaction's stripe.
  const room = STRIPE_HALF + stationClear();
  const clear = (yy, seg) => {
    const sy0 = seg > 0 ? scale.cuts.get(`cut:${seg - 1}`).y : null;
    if (sy0 !== null && yy < sy0 + room) yy = sy0 + room;
    const s = stripes.find(sy => Math.abs(yy - sy) < room);
    return s === undefined ? yy : s + (yy < s ? -1 : 1) * room;
  };
  const items = [];
  for (const l of st.loads) {
    if (!isSpine(ix, l.source) || !shownSource(env, l.source) || folded.has(l.segment)) continue;
    const s = ix.sources.get(l.source);
    const k = kindOfSource(ix, l.source);
    items.push({
      type: 'load', source: l.source, noun: nounOf(k), name: s ? s.label : l.source, when: ix.triggers.get(l.trigger) || l.trigger, y: clear(scale.y(l.t ?? cur.start), l.segment), small: l.small, letter: k ? k.letter : '?',
      tokens: l.tokens_est, find: !!(s && s.findings && s.findings.count > 0),
      title: `${k ? k.label : 'Source'} · ${s ? s.label : l.source} · ${l.tokens_est == null ? 'size unknown' : tk(l.tokens_est, true) + ' loaded (estimated)'}` +
        ` · ${l.t == null ? 'time unknown, shown at the start' : 'at ' + clock(l.t)} · ${ix.triggers.get(l.trigger) || l.trigger}${l.event ? ' ' + l.event : ''}` +
        `${s && s.findings && s.findings.count ? ' · has findings' : ''}`,
    });
  }
  for (const h of st.hooks || []) {
    if (!shownSource(env, h.source) || folded.has(h.segment)) continue;
    const k = kindOfSource(ix, h.source);
    const s = ix.sources.get(h.source);
    items.push({
      type: 'hook', source: h.source, noun: nounOf(k), y: clear(scale.y((h.first + h.last) / 2), h.segment), letter: k ? k.letter : '?', calls: h.count, tokens: h.tokens_est,
      name: s ? s.label : h.source,
      title: `${s ? s.label : h.source} · ${h.count} firing${h.count === 1 ? '' : 's'} ${clock(h.first)}–${clock(h.last)} · ${tk(h.tokens_est, true)} loaded (estimated)`,
    });
  }
  return items;
}

// Cards that load within this many seconds of one another right after a compaction share its unit in the scale.
const RESTART_S = 5;

// The cards (source cards and group cards) that load within RESTART_S of one another right after a compaction: the compaction's
// unit in the scale.
function restartCards(firsts, cuts) {
  return cuts.map((c, i) => {
    const out = [];
    let prev = c.t;
    for (const f of firsts.filter(f => f.seg === i + 1).sort((a, b) => a.t - b.t)) {
      if (f.t - prev > RESTART_S) break;
      out.push({ key: f.key, t: f.t });
      prev = f.t;
    }
    return out;
  });
}

// The y each card the scale put in a compaction's unit was given, by card key.
function drawnCards(scale) {
  const drawn = new Map();
  for (const c of scale.cuts.values()) for (const [k, yy] of c.cards) drawn.set(k, yy);
  return drawn;
}

function sourceItems(env, firsts, scale) {
  const { ix } = env;
  const drawn = drawnCards(scale);
  return firsts.map(f => {
    const id = f.id;
    const s = ix.sources.get(id);
    const k = kindOfSource(ix, id);
    const clusters = f.clusters;
    const calls = clusters.reduce((n, m) => n + m.calls, 0);
    const tokens = f.load ? f.load.tokens_est : null;
    const find = !!(s && s.findings && s.findings.count > 0);
    const label = s ? s.label : id;
    return {
      key: f.key, source: id, label, letter: k ? k.letter : '?', t: f.t, y: drawn.get(f.key) ?? scale.y(f.t), tokens, find, clusters, calls,
      sub: calls ? `⇄ ${calls} call${calls === 1 ? '' : 's'}` : `↓ ${tokens == null ? 'size unknown' : tk(tokens, true)} · ${clock(f.t)}`,
      title: `${k ? k.label : 'Source'} · ${label} · ${tokens == null ? 'size unknown' : tk(tokens, true) + ' loaded (estimated)'} · ${f.load && f.load.t == null ? 'time unknown, shown at the start' : 'at ' + clock(f.t)}${f.load ? ' · ' + (ix.triggers.get(f.load.trigger) || f.load.trigger) : ''}` +
        `${calls ? ` · ${calls} call${calls === 1 ? '' : 's'}` : ''}${find ? ' · has findings' : ''}`,
    };
  }).sort((a, b) => a.y - b.y);
}

// The instruction loads the view grouped (a hook's firing caused them, or one file loaded again and again) as source nodes: a
// hook's group is one card named by the hook with its file and token counts that opens the loads; a file's repeats are its own
// card carrying the count. Every number is the view's.
function groupItems(env, cur, folded, scale) {
  const { ix } = env;
  const st = ix.stations.get(cur.id);
  const drawn = drawnCards(scale);
  const out = [];
  ((st && st.groups) || []).forEach(g => {
    const hooked = !!g.hook;
    // The loads are instruction loads whatever caused them: with the hook's layer off the card stays, named by its first file,
    // while a layer of one of its files is on.
    const named = hooked && shownSource(env, g.hook);
    if (folded.has(g.segment) || !(named || g.files.some(f => shownSource(env, f.source)))) return;
    const sid = named ? g.hook : g.files[0].source;
    const s = ix.sources.get(sid);
    const k = kindOfSource(ix, sid);
    const label = s ? s.label : sid;
    const sub = hooked
      ? `${g.files.length} file${g.files.length === 1 ? '' : 's'} · ${tk(g.tokens_est, true)}`
      : `×${g.count} · ${tk(g.tokens_est, true)}`;
    out.push({
      key: groupKey(g), source: sid, label, letter: k ? k.letter : '?', t: g.first, y: drawn.get(groupKey(g)) ?? scale.y(g.first), tokens: g.tokens_est, find: false, clusters: [], calls: 0,
      group: hooked ? g.id : null, sub,
      title: `${label} · ${hooked ? `${named ? 'caused' : 'holds'} ${g.count} instruction load${g.count === 1 ? '' : 's'} of ${g.files.length} file${g.files.length === 1 ? '' : 's'}` : `loaded ${g.count} times`} · ${tk(g.tokens_est, true)} (estimated) · ${clock(g.first)}–${clock(g.last)}`,
    });
  });
  return out;
}

function sourceNode(env, it, p) {
  const hot = env.graphFocus && env.graphFocus.id === it.source;
  const dim = env.graphFocus && !hot;
  const b = abs('snode' + (it.find ? ' find' : '') + (hot ? ' hot' : '') + (dim ? ' dim' : ''), p.left, p.top, 'button');
  if (it.group) {
    b.dataset.peek = `loadgroup:${it.group}`;
    b.classList.add('lgroup');
    markOpen(b, env.state.peek, [b.dataset.peek]);
  } else {
    b.dataset.source = it.source;
    markOpen(b, env.state.peek, [`src:${it.source}`]);
  }
  b.dataset.card = it.key;
  b.title = it.title;
  b.setAttribute('aria-label', it.title);
  b.style.width = `${SW}px`;
  b.style.height = `${SH}px`;
  const text = el('span', 'sx');
  text.append(el('b', 'sn', it.label), el('span', 'ss mono', it.sub));
  b.append(el('span', 'kl', it.letter), text);
  return b;
}

// One group for every source node's edges: the edge into the spine ending in an arrowhead at the load time, and a round
// trip to every cluster of an MCP server's calls.
function sourceEdges(env, items, placed, scale) {
  const g = svg('g', { class: 'srcedges' });
  for (const it of items) {
    const p = placed.get(it.key);
    const hot = env.graphFocus && env.graphFocus.id === it.source;
    const dim = env.graphFocus && !hot;
    const colour = hot ? WHITE : dim ? 'rgba(236,236,236,0.05)' : it.find ? 'rgba(242,166,110,0.55)' : 'rgba(236,236,236,0.28)';
    const ny = p.top + SH / 2, mx = (p.inner + SPX) / 2;
    g.append(svg('path', {
      d: `M${p.inner.toFixed(1)},${ny.toFixed(1)} C${mx.toFixed(1)},${ny.toFixed(1)} ${mx.toFixed(1)},${it.y.toFixed(1)} ${SPX - 6},${it.y.toFixed(1)}`,
      fill: 'none', stroke: colour, 'stroke-width': (1 + Math.min(2.4, (it.tokens || 400) / 2500)).toFixed(2), class: 'srcedge', 'data-source': it.source,
    }));
    g.append(svg('path', { d: `M${SPX - 7},${(it.y - 3.5).toFixed(1)} L${SPX - 1},${it.y.toFixed(1)} L${SPX - 7},${(it.y + 3.5).toFixed(1)} Z`, fill: colour, class: 'srcarrow', 'data-source': it.source }));
    for (const m of it.clusters) {
      const yt = scale.y((m.first + m.last) / 2);
      g.append(svg('path', {
        d: `M${p.inner.toFixed(1)},${(ny + 6).toFixed(1)} C${mx.toFixed(1)},${(ny + 6).toFixed(1)} ${mx.toFixed(1)},${yt.toFixed(1)} ${SPX},${yt.toFixed(1)}`,
        fill: 'none', stroke: hot ? WHITE : dim ? 'rgba(236,236,236,0.04)' : 'rgba(180,156,255,0.4)', 'stroke-width': (0.8 + Math.min(2, m.calls / 6)).toFixed(2), class: 'srctrip', 'data-source': it.source,
      }));
      g.append(svg('circle', { cx: SPX, cy: yt.toFixed(1), r: 3, fill: '#0D0E10', stroke: callIndex(env.ix).serverColour(it.source), 'stroke-width': 1.5, opacity: dim ? 0.2 : 0.9, class: 'tripmark', 'data-source': it.source }));
    }
  }
  return g;
}

// One pill for a lone station; for a run of stations that fall within MERGE_GAP, one button naming how many, whose tooltip
// lists each member and whose click and hover focus the first.
function stationPill(env, cl) {
  const [it] = cl.members;
  const many = cl.members.length > 1;
  const hot = env.graphFocus && cl.members.some(m => m.source === env.graphFocus.id);
  const dim = env.graphFocus && !hot;
  const lone = !many && it.small && it.type === 'load';
  const cls = 'station' + (many ? ' merged' : it.type === 'hook' ? ' hook' : '') + (lone ? ' dot' : '')
    + (cl.members.some(m => m.find) ? ' find' : '') + (hot ? ' hot' : '') + (dim ? ' dim' : '');
  const b = abs(cls, SPX, cl.y, 'button');
  b.dataset.source = it.source;
  markOpen(b, env.state.peek, cl.members.map(m => `src:${m.source}`));
  b.dataset.sources = cl.members.map(m => m.source).join(' ');
  b.dataset.station = many ? 'merged' : it.type;
  if (many) {
    const label = mergedLabel(cl.members);
    b.title = cl.members.map(m => [m.name, m.tokens == null ? 'size unknown' : tk(m.tokens, true), m.when].filter(Boolean).join(' · ')).join('\n');
    b.setAttribute('aria-label', `${label}: ${cl.members.map(m => m.name).join(', ')}`);
    b.append(label);
    return b;
  }
  b.title = it.title;
  b.setAttribute('aria-label', it.title);
  if (!lone) {
    const body = it.type === 'hook' ? `↓×${it.calls}` : `↓ ${tk(it.tokens, true)}`.trim();
    b.append(el('span', 'kl', it.letter), body);
  }
  return b;
}

function stations(env, cur, scale, held, folded) {
  const out = mergeStations(stationItems(env, cur, scale, folded)).map(cl => stationPill(env, cl));
  held.forEach((c, i) => out.push(compactStripe(env, cur, c, i, scale.cuts.get(`cut:${i}`).y, env.ix, folded.has(i))));
  return out;
}

// The files a compaction left in the context and the ones it did not, as the view states them (`in_context`).
const filesOf = (ix, c, back) => (c.files || []).filter(f => !!f.in_context === back).map(f => {
  const s = ix.sources.get(f.source);
  return { name: s ? s.label : f.source, state: f.state };
});

// A compaction: a thin band across the canvas at its time that opens its details.
function compactStripe(env, cur, c, i, y, ix, folded) {
  const both = c.before != null && c.after != null;
  const m = abs('compact', 0, y - STRIPE_HALF, 'button');
  m.type = 'button';
  m.dataset.peek = `compaction:${cur.id}:${i}`;
  markOpen(m, env.state.peek, [m.dataset.peek]);
  m.setAttribute('aria-label', `Compaction${c.trigger ? ', ' + c.trigger : ''}, at ${clock(c.t)}${both ? `, context ${k1(c.before)} to ${k1(c.after)}` : ''}: open details`);
  const label = el('span', null, `compacted${both ? ` · ${k1(c.before)} → ${k1(c.after)}` : ''} · at ${clock(c.t)}${c.trigger ? ' · ' + c.trigger : ''}`);
  m.append(label);
  if (folded) {
    // The segment above is folded, so the stripe keeps what the compaction dropped in view.
    const back = filesOf(ix, c, true), gone = filesOf(ix, c, false);
    const list = (word, files) => `${word} ${files.length}${files.length ? ': ' + files.map(f => f.name).join(', ') : ''}`;
    label.append(` · ${list('back', back)} · ${list('not back', gone)}`);
    label.style.whiteSpace = 'nowrap';
    m.dataset.back = back.map(f => f.name).join('\n');
    m.dataset.notBack = gone.map(f => f.name).join('\n');
    m.title = [...back.map(f => `${f.name} · came back`), ...gone.map(f => `${f.name} · ${(FILE_STATE_WORDS[f.state] || [f.state])[0]}`)].join('\n');
  }
  return m;
}

// Moves each no-activity label clear of the cards, pills, failure-run labels, spine and side track in its stripe's rows, once
// the page has measured the label. Every box is read first and every label written after, so the page lays out once. The
// stripe itself stays full width, and so does a compaction stripe, which holds no place for a label to avoid.
const BRK_BLOCKS = ':scope > :is(.card, .snode, .station, .pill-arch, .gbox, .blabel, .bracket, .nokids, .selband)';

function settleBreaks(cv) {
  const at = cv.getBoundingClientRect(), zoom = at.width / W || 1;
  const rel = e => {
    const r = e.getBoundingClientRect();
    return { left: (r.left - at.left) / zoom, right: (r.right - at.left) / zoom, top: (r.top - at.top) / zoom, bottom: (r.bottom - at.top) / zoom };
  };
  const blocks = [...cv.querySelectorAll(BRK_BLOCKS)];
  const boxes = blocks.map(rel);
  const lanes = cv.querySelector(':scope > .trackg');
  const from = lanes ? lanes.width.baseVal.value : 0;
  const spine = { left: SPX - SPINE_HALF_MAX, right: SPX + SPINE_HALF_MAX, top: -Infinity, bottom: Infinity };
  const placed = [...cv.querySelectorAll(':scope > .brk')].map(band => {
    const label = band.firstElementChild, row = rel(band);
    const here = [spine, ...boxes].filter(b => b.top < row.bottom && b.bottom > row.top);
    return [band, label, labelSlot(from, textWidth(label, label.dataset.full), textWidth(label, label.dataset.short), here)];
  });
  for (const [band, label, { x, form }] of placed) {
    label.style.marginLeft = `${x}px`;
    showForm(label, band, form);
  }
  settleFailureLabels(cv, rel, boxes.filter((_, i) => !blocks[i].matches('.blabel')), spine, from);
}

// A failure run's label sits in the first free spot in its row, never over a card or another label. Where the row has none it
// shows its count beside the track, or no text with its whole text on hover. Labels are placed top to bottom, each avoiding
// the ones already placed.
function settleFailureLabels(cv, rel, boxes, spine, from) {
  const reads = [...cv.querySelectorAll(':scope > .blabel')].map(lab => ({ lab, me: rel(lab), full: textWidth(lab, lab.dataset.full), short: textWidth(lab, lab.dataset.short) }));
  const taken = [];
  const writes = reads.map(({ lab, me, full, short }) => {
    const here = [spine, ...boxes, ...taken].filter(b => b.top < me.bottom && b.bottom > me.top);
    const { x, form } = labelSlot(from, full, short, here);
    if (form !== 'none') taken.push({ left: x, right: x + (form === 'full' ? full : short), top: me.top, bottom: me.bottom });
    return { lab, x, form };
  });
  for (const { lab, x, form } of writes) {
    lab.style.left = `${x}px`;
    showForm(lab, lab.previousElementSibling, form);
  }
}

// Places each drawn station pill by `stationSide` among the cards, once the page has measured its width.
function settleStations(cv, rects) {
  for (const e of cv.querySelectorAll('.station')) {
    const where = stationSide(parseFloat(e.style.top), e.offsetWidth, rects);
    if (where === 'right') { e.style.left = `${SPX + STATION_EDGE}px`; e.classList.add('side-r'); }
    else if (where === 'left') { e.style.left = `${SPX - STATION_EDGE}px`; e.classList.add('side-l'); }
    else if (where === 'dot') {
      e.replaceChildren();
      e.classList.add('dot', 'squeezed');
    }
  }
}

function failureLabel(run) {
  const e = callDetail(run.call_id);
  const cmd = e.text ? e.text.split('\n')[0].slice(0, 44) : '';
  return `${cmd ? cmd + ' ' : ''}×${run.count} · failed every time${e.error ? ' (command text unavailable)' : ''}`;
}

const TICK_W = 11;

// The side track: per tracked category a label, a faint line and ONE path holding every tick; the ticks that belong to a
// failure run, to a source or to the focused source are drawn once more in their own path so they stand out.
function sideTrack(env, cur, scale, sel, height, cols) {
  const { ix, focus } = env;
  const tr = ix.track.get(cur.id) || { calls: [], failure_runs: [], breaks: [] };
  const colX = new Map(cols.map((c, i) => [c.key, TRACK_X0 + i * TRACK_STEP]));
  const out = [];
  const len = scale.end - Y0;
  const ticks = svg('svg', { width: trackRight(cols.length), height, class: 'trackg' });
  cols.forEach(c => {
    const x = colX.get(c.key);
    const lab = abs('tlabel', x + 7, Y0 - 12);
    lab.textContent = c.label.toLowerCase();
    const line = abs('tline', x + 6, Y0);
    line.style.height = `${len}px`;
    out.push(lab, line);
  });
  if (sel) {
    const band = abs('selband', TRACK_X0 - 6, scale.y(sel.start));
    band.style.width = `${trackRight(cols.length) - (TRACK_X0 - 6)}px`;
    band.style.height = `${scale.y(sel.end) - scale.y(sel.start)}px`;
    out.push(band);
  }
  const inRun = c => c.failed && tr.failure_runs.some(r => c.t >= r.first && c.t <= r.last);
  const groups = new Map(cols.map(c => [c.key, { all: [], bad: [], src: [], hot: [] }]));
  for (const c of tr.calls) {
    const g = groups.get(c.category);
    if (!g) continue;
    const seg = `M${colX.get(c.category) + 1},${scale.y(c.t).toFixed(1)}h${TICK_W}`;
    g.all.push(seg);
    if (focus && c.source === focus.id) g.hot.push(seg);
    else if (inRun(c)) g.bad.push(seg);
    else if (c.source) g.src.push(seg);
  }
  for (const c of cols) {
    const g = groups.get(c.key);
    const add = (cls, list, stroke, extra = {}) => {
      if (list.length) ticks.append(svg('path', { d: list.join(''), stroke, 'stroke-width': 1.5, fill: 'none', class: cls, 'data-category': c.key, ...extra }));
    };
    add('tpath', g.all, c.colour || '#6E7076', { opacity: focus ? 0.35 : 0.8 });
    add('tmark src', g.src, '#A9C2FF');
    add('tmark bad', g.bad, FIND);
    add('tmark hot', g.hot, WHITE);
  }
  out.push(ticks);
  for (const r of tr.failure_runs) {
    const first = tr.calls.find(c => c.use_id === r.call_id) || tr.calls.find(c => c.failed && c.t >= r.first && c.t <= r.last);
    const runX = first ? colX.get(first.category) : undefined;
    if (runX === undefined || scale.inFold(r.first)) continue;
    const y0 = scale.y(r.first);
    const br = abs('bracket', runX - 5, y0);
    br.style.height = `${Math.max(6, scale.y(r.last) - y0)}px`;
    const lab = abs('blabel', trackRight(cols.length) + 4, y0 - 2);
    lab.dataset.call = r.call_id;
    labelOf(lab, failureLabel(r), `×${r.count}`);
    out.push(br, lab);
  }
  return out;
}

// The node's fan-out groups: its bursts with the members that are on this canvas, collapsed unless a member is selected
// or the user opened the group.
function groupsOf(cur, kids, state) {
  const byId = new Map(kids.map(c => [c.id, c]));
  const out = [];
  for (const burst of cur.bursts || []) {
    const members = burst.members.map(id => byId.get(id)).filter(Boolean).sort((a, b) => a.start - b.start);
    if (members.length < 2) continue;
    const key = `${cur.id}:${members[0].id}`;
    out.push({ key, burst, members, expanded: groupOpen(state, key, members.map(m => m.id)) });
  }
  return out;
}

// Whether subagents are drawn: the source kind whose vocabulary entry holds definitions is the one the eye hides them with.
function agentsShown(ix, state) {
  const k = ix.view.adapter.source_kinds.find(x => x.definitions);
  return !k || state.layers[k.key] !== false;
}

// Landmarks for the jump rail, each with an anchor on the canvas.
function railMarks(cur, tr, scale, groups, placedMap, sel, shownAgents) {
  const marks = [];
  for (const r of tr.failure_runs.filter(r => !scale.inFold(r.first))) marks.push({ y: scale.y(r.first), kind: 'fail', label: `Repeated failure · ${r.count} times at ${clock(r.first)}` });
  if (shownAgents) {
    for (const g of groups) {
      const p = placedMap.get(g.key);
      marks.push({ y: g.expanded ? p.box.top : p.top, kind: 'fan', label: `Fan-out · ${g.members.length} subagents at ${clock(g.burst.first_launch)}` });
    }
    const p = sel && placedMap.get(sel.id);
    if (p) marks.push({ y: p.top, kind: 'sel', label: `Selected · ${sel.name}` });
  }
  marks.push({ y: scale.end, kind: 'end', label: `End of ${cur.name}` });
  return marks.map((m, i) => ({ ...m, id: `xr-j-${i}` }));
}

// The one line a folded segment keeps: what it loaded (its own loads, its groups' loads and its hook stretches' loads), the
// agents it launched (every agent it started, the workflow runs' among them) and the context before and after its compaction.
function foldBand(env, cur, f, scale, held, kids) {
  const { ix } = env;
  const cuts = held.map(c => c.t);
  const c = held[f.seg];
  const top = scale.folds.find(x => x.key === f.key).top;
  const station = ix.stations.get(cur.id) || { loads: [], groups: [], hooks: [] };
  const inSeg = list => (list || []).filter(x => x.segment === f.seg);
  const loads = inSeg(station.loads).length + inSeg(station.groups).concat(inSeg(station.hooks)).reduce((n, x) => n + x.count, 0);
  const agents = inSeg(kids).length;
  const both = c.before != null && c.after != null;
  const from = f.seg ? cuts[f.seg - 1] : cur.start;
  const b = abs('card group fold', SCOLX.L2, top, 'button');
  b.dataset.group = f.key;
  b.dataset.loads = String(loads);
  b.dataset.agents = String(agents);
  if (c.before != null) b.dataset.before = String(c.before);
  if (c.after != null) b.dataset.after = String(c.after);
  b.setAttribute('aria-expanded', 'false');
  b.style.width = `${COLX.R2 + CW - SCOLX.L2}px`;
  b.style.height = `${FOLD_H}px`;
  const stats = `${loads} load${loads === 1 ? '' : 's'} · ${agents} agent${agents === 1 ? '' : 's'}${both ? ` · context ${k1(c.before)} → ${k1(c.after)}` : ''}`;
  b.setAttribute('aria-label', `Folded: ${range(from, c.t)}. ${stats}. Expand to see it.`);
  const head = el('span', 'gh');
  head.append(el('span', 'gn mono', '▸ folded'), el('b', 'nm', range(from, c.t)));
  const when = el('span', 'gs');
  when.append(el('span', 'sub mono', stats), el('span', 'gx', 'expand ›'));
  b.append(head, when);
  return b;
}

// The control that folds an open segment before the newest compaction again.
function foldClose(f, scale) {
  const at = f.seg ? scale.cuts.get(`cut:${f.seg - 1}`).y - STRIPE_HALF : Y0 - 20;
  const head = abs('ghead', COLX.R2 + CW - 70, at);
  const btn = el('button', 'gcollapse', 'fold');
  btn.dataset.group = f.key;
  btn.setAttribute('aria-expanded', 'true');
  btn.setAttribute('aria-label', `Fold the segment before compaction ${f.seg + 1}`);
  head.append(btn);
  return head;
}

export function render(box, env) {
  const { ix, state, focus } = env;
  const tracked = ix.view.adapter.categories.filter(c => c.track);
  setTracks(tracked.length);
  const zoom = fitZoom((box.closest('.canvaswrap') || box.parentElement).clientWidth || W);
  drawnZoom = zoom;
  box.style.setProperty('--hit', `${STATION_HIT / zoom}px`);
  box.style.zoom = zoom;
  box.style.setProperty('--z', zoom);
  box.style.setProperty('--cvw', `${W}px`);
  const cur = ix.nodes.get(state.path[state.path.length - 1]);
  const isRoot = cur.parent === null;
  const kids = childrenOf(ix, cur);
  const shownAgents = agentsShown(ix, state);
  const tr = ix.track.get(cur.id) || { calls: [], failure_runs: [], breaks: [] };
  const held = (ix.stations.get(cur.id) || { compactions: [] }).compactions;
  const cuts = held.map(c => c.t);
  // Every segment before the newest compaction folds, unless the user opened it or it holds the selected agent.
  const allGroups = groupsOf(cur, kids, state);
  // A picked call opens the segment it ran in, as a selected agent does.
  const pickedCall = state.peek && state.peek.kind === 'call' ? tr.calls.find(c => c.use_id === state.peek.id) : null;
  const pickedSeg = pickedCall ? pickedCall.segment : -1;
  const folds = [];
  for (let i = 0; i < held.length; i++) {
    const key = foldKey(cur.id, i);
    const ids = [...kids.filter(c => c.segment === i).map(c => c.id), ...allGroups.filter(g => g.burst.segment === i).flatMap(g => g.members.map(m => m.id))];
    folds.push({ key, seg: i, open: groupOpen(state, key, ids) || pickedSeg === i });
  }
  const folded = new Set(folds.filter(f => !f.open).map(f => f.seg));
  const groups = shownAgents ? allGroups.filter(g => !folded.has(g.burst.segment)) : [];
  const drawnKids = shownAgents ? kids.filter(c => !folded.has(c.segment)) : [];
  const inGroup = new Set(groups.flatMap(g => g.members.map(m => m.id)));
  const units = [
    ...drawnKids.filter(c => !inGroup.has(c.id)).map(c => ({ key: c.id, t: c.start, members: 0, expanded: false })),
    ...groups.map(g => ({ key: g.key, t: g.burst.first_launch, members: g.members.length, expanded: g.expanded })),
  ];
  const runs = isRoot ? (ix.view.workflows || []).filter(w => !folded.has(w.segment)) : [];
  units.push(...runs.map(w => ({ key: `wf:${w.run_id}`, t: w.start ?? cur.start, members: 0, expanded: false })));
  const firsts = sourceFirsts(ix, cur);
  const restarts = restartCards([...firsts, ...groupFirsts(ix, cur)], held);
  held.forEach((c, i) => units.push({ key: `cut:${i}`, t: c.t, cut: true, cards: folded.has(i + 1) ? [] : restarts[i] }));
  for (const f of folds) if (folded.has(f.seg)) units.push({ key: f.key, t: f.seg ? cuts[f.seg - 1] : cur.start, t1: cuts[f.seg], fold: true });
  const scale = layoutTime(cur, tr.breaks, lengthFor(isRoot), units);
  const placedMap = new Map();
  for (const p of scale.placed) {
    const grp = groups.find(g => g.key === p.key);
    if (grp && grp.expanded) grp.members.forEach((m, i) => placedMap.set(m.id, p.slots[i]));
    placedMap.set(p.key, p);
  }
  const shownKids = drawnKids.filter(c => !groups.some(g => !g.expanded && g.members.includes(c)));
  const matchOf = c => (!focus || focus.had_by.includes(c.id));
  const sel = state.sel ? ix.nodes.get(state.sel) : null;
  const renderer = rendererFor(cur.kind);
  const hand = isRoot ? null : renderer.handback && renderer.handback(cur, env);
  const items = [...sourceItems(env, firsts.filter(f => shownSource(env, f.id) && !folded.has(f.seg)), scale), ...groupItems(env, cur, folded, scale)].sort((a, b) => a.y - b.y);
  const walls = [...scale.cuts.values()].map(c => ({ top: c.y - STRIPE_HALF, bottom: c.y + STRIPE_HALF }));
  const placedSources = new Map(placeSources(items.map(it => ({ key: it.key, y: it.y })), walls).map(p => [p.key, p]));
  const sourcesBottom = Math.max(0, ...[...placedSources.values()].map(p => p.top + SH));
  const botY = Math.max(scale.end + 14, scale.lowest + 10);
  const height = Math.max(isRoot ? Math.max(scale.end + 40, scale.lowest + 30) : botY + BOT_H + 40, sourcesBottom + 30);

  const cv = el('div', 'cv');
  cv.style.width = `${W}px`;
  cv.style.height = `${height}px`;
  const s = svg('svg', { width: W, height, class: 'cvg' });
  const shapes = spineShapes(cur, scale, cuts, ix.view.adapter.composition || []);
  s.append(svg('polygon', { points: shapes.outline, fill: typeOf(ix, cur).colour, 'fill-opacity': 0.1, class: 'band' }));
  for (const b of shapes.bands) s.append(svg('polygon', { points: b.points, fill: bandColour(b.index), 'fill-opacity': BAND_OPACITY, class: 'cband', 'data-category': b.key }));
  s.append(svg('line', { x1: SPX, x2: SPX, y1: Y0, y2: scale.end, class: 'spine' }));
  const drawn = arches(env, shownKids, placedMap, scale, matchOf, groups);
  s.append(sourceEdges(env, items, placedSources, scale), drawn.arches, drawn.marks);
  cv.append(s, ...ticks(cur, scale), ...stretches(scale), ...breaks(scale), ...sideTrack(env, cur, scale, sel, height, tracked), topNode(env, cur, focus));
  for (const grp of groups) {
    const p = placedMap.get(grp.key);
    if (grp.expanded) cv.append(...groupBox(grp, p));
    else cv.append(groupCard(env, grp, p, grp.members.some(matchOf)));
  }
  for (const w of runs) cv.append(workflowCard(env, w, placedMap.get(`wf:${w.run_id}`), abs));
  for (const c of shownKids) cv.append(childCard(env, c, placedMap.get(c.id), matchOf(c), state.sel === c.id));
  for (const it of items) cv.append(sourceNode(env, it, placedSources.get(it.key)));
  cv.append(...stations(env, cur, scale, held, folded), ...drawn.pills);
  for (const f of folds) cv.append(f.open ? foldClose(f, scale) : foldBand(env, cur, f, scale, held, kids));
  if (hand) {
    const b = abs('card bottom', SPX - BOT_W / 2, botY, hand.peek ? 'button' : 'div');
    b.style.width = `${BOT_W}px`;
    b.style.height = `${BOT_H}px`;
    b.textContent = hand.text;
    if (hand.peek) peekButton(b, hand.peek, hand.text, env.state.peek);
    cv.append(b);
  }
  if (!kids.length) {
    const none = abs('nokids nk', SPX + 40, Y0 + 20);
    none.textContent = 'No subagents.';
    cv.append(none);
  }
  const marks = railMarks(cur, tr, scale, groups, placedMap, sel, shownAgents);
  for (const m of marks) {
    const a = abs('jump-anchor', 0, m.y);
    a.id = m.id;
    cv.append(a);
  }
  sync(box, banner(env, cur, kids), cv);
  const live = box.querySelector(':scope > .cv');
  const rects = [{ left: SPX - TOP_W / 2, top: TOP_Y, width: TOP_W, height: CH }];
  for (const p of placedMap.values()) {
    for (const q of p.slots || [p]) if (q.left !== undefined && q.side !== undefined) rects.push({ left: q.left, top: q.top, width: CW, height: CH });
  }
  for (const p of placedSources.values()) rects.push({ left: p.left, top: p.top, width: SW, height: SH });
  if (hand) rects.push({ left: SPX - BOT_W / 2, top: botY, width: BOT_W, height: BOT_H });
  settleStations(live, rects);
  settleBreaks(live);
  const railBox = document.getElementById('rail');
  if (railBox) rail.render(railBox, { height, ys: tr.calls.map(c => scale.y(c.t)), marks });
}
