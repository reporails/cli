// Canvas geometry: where times, cards, ticks and breaks sit. Pure functions of the view's numbers.
export const Y0 = 130, CW = 132, CH = 76, TOP_W = 148, BOT_W = 180, BOT_H = 48;
// SW holds "↓ ~12.3k · 12:03:27" (19 mono characters at 10.5px) beside the letter chip, with the padding and border.
export const SW = 156, SH = 46, SOURCE_GAP = 6;
// The top card's y, and the most tiles a group card shows (more members show one fewer and "+N").
export const TOP_Y = 24, GROUP_TILES = 6;
export const TRACK_X0 = 52, TRACK_STEP = 15;
const TRACK_PAD = 4, TRACK_GAP = 12;
// The canvas grows wider with each tool track, so a card never covers a track or its label. Agent cards sit right of the
// spine and file cards left of it.
export let W = 0, SPX = 0;
export const COLX = { R1: 0, R2: 0 };
export const SCOLX = { L1: 0, L2: 0 };
// The right edge of the track area for `count` tracked categories.
export const trackRight = count => TRACK_X0 + Math.max(0, count) * TRACK_STEP + TRACK_PAD;
export function setTracks(count) {
  SPX = trackRight(count) + TRACK_GAP + 26 + SW + 8 + SW + 26;
  COLX.R1 = SPX + 26;
  COLX.R2 = SPX + 26 + CW + 8;
  SCOLX.L1 = SPX - 26 - SW;
  SCOLX.L2 = SPX - 26 - SW - 8 - SW;
  W = COLX.R2 + CW + 12;
}
setTracks(0);
// The graph shrinks to fit its column in these steps, no smaller than 0.72; below that it scrolls sideways.
const ZOOM_STEPS = [1, 0.9, 0.8, 0.72];
export const fitZoom = width => ZOOM_STEPS.find(z => W * z <= width) ?? ZOOM_STEPS[ZOOM_STEPS.length - 1];
const CAP_S = 6 * 3600, GAP_PX = 28, LANE_GAP = 8;

// Pixels the root's whole duration spans on the unstretched scale, and a subagent's.
export const BASE_PX_ROOT = 1100, BASE_PX_SUB = 900;
export const lengthFor = isRoot => (isRoot ? BASE_PX_ROOT : BASE_PX_SUB);
// A segment drawn longer than this many times its unstretched length is marked; ticks keep this many pixels apart.
export const STRETCH_MARK = 1.6, TICK_GAP = 18;
// Space an expanded fan-out group keeps above its first row of members for its header, and around its box.
export const GROUP_HEAD = 30, GROUP_PAD = 8;
// A compaction stripe reaches this far above and below its y.
export const STRIPE_HALF = 8;
// A folded segment draws as one band this tall, the time it spans squeezed into it.
export const FOLD_H = 64;
const CARD_RISE = 18, KNOT_STEP_S = 0.5, ROW_ORDER = ['R1', 'R2'];

// Time to y before any stretching. Idle breaks keep their linear length until the node is longer than the cap, then each
// shrinks to a fixed gap so the active stretches keep their scale.
function baseScale(node, breaks, len) {
  const span = Math.max(1, node.end - node.start);
  const inside = breaks
    .map(b => ({ start: Math.max(b.start, node.start), end: Math.min(b.end, node.end) }))
    .filter(b => b.end > b.start);
  const squeeze = span > CAP_S && inside.length > 0;
  const idle = squeeze ? inside.reduce((s, b) => s + (b.end - b.start), 0) : 0;
  const perSec = (len - (squeeze ? inside.length * GAP_PX : 0)) / Math.max(1, span - idle);
  const segs = [];
  let t = node.start, y = Y0;
  for (const b of squeeze ? inside : []) {
    segs.push({ t0: t, t1: b.start, y0: y, k: perSec });
    y += (b.start - t) * perSec;
    segs.push({ t0: b.start, t1: b.end, y0: y, k: GAP_PX / (b.end - b.start) });
    y += GAP_PX;
    t = b.end;
  }
  segs.push({ t0: t, t1: node.end, y0: y, k: squeeze ? perSec : len / span });
  const at = tt => {
    const c = Math.min(node.end, Math.max(node.start, tt));
    const s = segs.find(g => c <= g.t1) || segs[segs.length - 1];
    return s.y0 + (c - s.t0) * s.k;
  };
  const marks = inside.map(b => ({ start: b.start, end: b.end, squeezed: squeeze }));
  return { y: at, marks };
}

const cardSlot = (col, top) => ({ col, top, left: COLX[col], side: 1, inner: COLX[col] });

// The one time mapping of a node's canvas, and where its cards sit on it.
// `units` are the single child cards and the fan-out groups: { key, t, members, expanded } (members is the member count of
// a group, 0 for a single card). A unit's card top sits CARD_RISE above the y of its launch. When no column has room, that
// launch time is moved down to the earliest free slot; a knot (time, y) is recorded for every unit, so a card already
// placed never moves when a later one stretches the scale.
// A compaction restarts the agent's context, so it is a unit too: `{ key, t, cut: true, cards: [{ key, t }] }`. Its stripe
// is kept clear of the cards above it, the source cards that load again right after it each get a row below it, and every
// later unit is placed below them. `cuts` maps its key to the stripe's y and each card's y.
// A folded segment is a unit too: `{ key, t, t1, fold: true }`. Everything in [t, t1] is squeezed into one FOLD_H band that
// sits below whatever is above it; `folds` lists the bands and `inFold(t)` says whether a time lies inside one.
// Returns y(t), the y of the node's end, the idle breaks, the stretched segments, the placement of every unit, the
// compaction stripes and the lowest card bottom.
export function layoutTime(node, breaks, len, units) {
  const base = baseScale(node, breaks, len);
  const knots = [{ t: node.start, d: 0 }];
  const delta = t => {
    const last = knots[knots.length - 1];
    if (t >= last.t) return last.d;
    let i = 1;
    while (knots[i].t < t) i++;
    const a = knots[i - 1], b = knots[i];
    return a.d + (b.d - a.d) * (t - a.t) / (b.t - a.t);
  };
  const folds = [];
  const foldAt = c => folds.find(f => c > f.t0 && c < f.t1);
  const y = t => {
    const c = Math.min(node.end, Math.max(node.start, t));
    const f = foldAt(c);
    return f ? f.top + FOLD_H * (c - f.t0) / (f.t1 - f.t0) : base.y(c) + delta(c);
  };
  // The columns the top card spans start occupied down to its bottom, so a unit launched under it is pushed below it.
  const topSpans = c => COLX[c] < SPX + TOP_W / 2 && COLX[c] + CW > SPX - TOP_W / 2;
  const bottoms = Object.fromEntries(ROW_ORDER.map(c => [c, topSpans(c) ? TOP_Y + CH : -Infinity]));
  const placed = [];
  const cuts = new Map();
  let lowest = 0;
  [...units].sort((a, b) => a.t - b.t).forEach(u => {
    const te = Math.max(u.t, knots[knots.length - 1].t + KNOT_STEP_S);
    if (u.fold) {
      const t1 = Math.max(u.t1, te + 2 * KNOT_STEP_S);
      const top = Math.max(y(te), Math.max(...Object.values(bottoms)) + LANE_GAP);
      knots.push({ t: te, d: top - base.y(te) });
      knots.push({ t: t1, d: top + FOLD_H - base.y(t1) });
      folds.push({ key: u.key, t0: te, t1, top });
      for (const c of ROW_ORDER) bottoms[c] = Math.max(bottoms[c], top + FOLD_H);
      lowest = Math.max(lowest, top + FOLD_H);
      return;
    }
    if (u.cut) {
      const clear = Math.max(...Object.values(bottoms)) + LANE_GAP + STRIPE_HALF;
      const sy = Math.max(y(te), clear);
      knots.push({ t: te, d: sy - base.y(te) });
      const cards = new Map();
      let at = sy + STRIPE_HALF + SOURCE_GAP + SH / 2, tc = te;
      for (const c of [...u.cards].sort((a, b) => a.t - b.t)) {
        tc = Math.max(c.t, tc + KNOT_STEP_S);
        knots.push({ t: tc, d: at - base.y(tc) });
        cards.set(c.key, at);
        at += (SH + SOURCE_GAP) / 2;
      }
      for (const c of ROW_ORDER) bottoms[c] = Math.max(bottoms[c], sy + STRIPE_HALF);
      cuts.set(u.key, { y: sy, cards });
      return;
    }
    let top = y(te) - CARD_RISE;
    const pref = ROW_ORDER;
    let col = null;
    if (u.expanded) {
      top = Math.max(top, Math.max(...Object.values(bottoms)) + LANE_GAP + GROUP_HEAD);
    } else {
      col = pref.find(c => bottoms[c] + LANE_GAP <= top);
      if (!col) {
        col = [...pref].sort((a, b) => bottoms[a] - bottoms[b])[0];
        top = bottoms[col] + LANE_GAP;
      }
    }
    knots.push({ t: te, d: top + CARD_RISE - base.y(te) });
    const unit = { key: u.key, top, launchY: top + CARD_RISE, launchT: te };
    if (u.expanded) {
      const rows = Math.ceil(u.members / ROW_ORDER.length);
      unit.slots = Array.from({ length: u.members }, (_, i) => cardSlot(ROW_ORDER[i % ROW_ORDER.length], top + Math.floor(i / ROW_ORDER.length) * (CH + LANE_GAP)));
      const bottom = top + rows * (CH + LANE_GAP) - LANE_GAP + GROUP_PAD;
      unit.box = { left: COLX.R1 - GROUP_PAD, top: top - GROUP_HEAD, width: COLX.R2 + CW - COLX.R1 + 2 * GROUP_PAD, height: bottom - top + GROUP_HEAD };
      for (const c of ROW_ORDER) bottoms[c] = bottom;
      lowest = Math.max(lowest, bottom);
    } else {
      Object.assign(unit, cardSlot(col, top));
      bottoms[col] = top + CH;
      lowest = Math.max(lowest, top + CH);
    }
    placed.push(unit);
  });
  const stretches = [];
  for (let i = 1; i < knots.length; i++) {
    const a = knots[i - 1], b = knots[i];
    const plain = base.y(b.t) - base.y(a.t);
    const factor = plain > 0 ? 1 + (b.d - a.d) / plain : 1;
    if (factor > STRETCH_MARK) stretches.push({ t0: a.t, t1: b.t, y0: y(a.t), y1: y(b.t), factor });
  }
  const marks = base.marks.map(m => ({ ...m, y0: y(m.start), y1: y(m.end) }));
  const inFold = t => folds.some(f => t >= f.t0 && t <= f.t1);
  return { y, end: y(node.end), marks: marks.filter(m => !inFold((m.start + m.end) / 2)), stretches, placed, cuts, lowest, folds, inFold };
}

// Source nodes (each { key, y }, y the load time's y) stacked in the two left columns: a node is centred on its load and
// pushed down when no column has room or when it would sit on a compaction stripe (`walls`, each { top, bottom }). Returns { key, col, left, top, inner } per node, in load order.
export function placeSources(items, walls = []) {
  const last = { L1: -Infinity, L2: -Infinity };
  return [...items].sort((a, b) => a.y - b.y).map(it => {
    let top = it.y - SH / 2;
    const clear = () => { for (const w of walls) if (top < w.bottom && top + SH > w.top) top = w.bottom + SOURCE_GAP; };
    clear();
    let col = ['L1', 'L2'].find(c => last[c] + SOURCE_GAP <= top);
    if (!col) {
      col = last.L1 <= last.L2 ? 'L1' : 'L2';
      top = last[col] + SOURCE_GAP;
      clear();
    }
    last[col] = top + SH;
    return { key: it.key, col, left: SCOLX[col], top, inner: SCOLX[col] + SW };
  });
}

// Tick times with their y, leaving out any tick closer than TICK_GAP to the one drawn before it.
export function tickMarks(node, y) {
  const span = node.end - node.start;
  const step = span >= 7200 ? 1800 : span > 1200 ? 300 : 120;
  const out = [];
  for (let t = Math.ceil(node.start / step) * step; t <= node.end; t += step) {
    const at = y(t);
    if (!out.length || at - out[out.length - 1].y >= TICK_GAP) out.push({ t, y: at });
  }
  return out;
}

// The spine: half-width in pixels at zero context and at the agent's own peak, and the opacity of the composition bands.
export const SPINE_HALF_MIN = 2, SPINE_HALF_MAX = 18, BAND_OPACITY = 0.5;
// Band colours for the composition, taken in the view's category order (a longer list wraps); the inspector bar uses the same.
export const BAND_COLOURS = ['#8A8C92', '#A9C2FF', '#A594FF', '#6EA8FF', '#7FD4B4', '#F2A66E', '#E6C86E', '#C79BE0'];
export const bandColour = i => BAND_COLOURS[i % BAND_COLOURS.length];
// Stations whose drawn y lie this close together merge into one pill.
export const MERGE_GAP = 14;

// A station pill is this tall; beside the spine it starts this far from the spine's centre (the widest spine plus a gap),
// and when no side has room it shrinks to a dot this wide.
export const STATION_H = 18, STATION_EDGE = SPINE_HALF_MAX + 4, STATION_DOT = 10;
// A dot is this many screen pixels each way to click, whatever the zoom.
export const STATION_HIT = 24;

// Where a station pill of `width` at `y` can sit without touching a rectangle ({ left, top, width, height }): centred on the
// spine, else beside it on the right, else on the left, else squeezed to a dot. A card is never moved for it.
export function stationSide(y, width, rects) {
  const free = (x0, x1) => !rects.some(r => r.left < x1 && r.left + r.width > x0 && r.top < y + STATION_H / 2 && r.top + r.height > y - STATION_H / 2);
  if (free(SPX - width / 2, SPX + width / 2)) return 'center';
  if (free(SPX + STATION_EDGE, SPX + STATION_EDGE + width)) return 'right';
  if (free(SPX - STATION_EDGE - width, SPX - STATION_EDGE)) return 'left';
  return 'dot';
}

// Space a label keeps from the side track, the spine and whatever else is drawn in its row.
const BRK_GAP = 8;

// A label shows its whole text at the first spot in its row clear of cards, the spine and the track. With no such spot it
// shows a short form at the first spot that fits, else no text. It is never cut mid-text and never drawn over a card.
export function labelSlot(from, width, shortWidth, blocks) {
  const start = from + BRK_GAP;
  const starts = [start, ...blocks.map(b => b.right + BRK_GAP).filter(x => x > start)].sort((a, b) => a - b);
  const spot = w => starts.find(x => w + x <= W && !blocks.some(b => b.left < x + w + BRK_GAP && b.right + BRK_GAP > x));
  const whole = spot(width), short = spot(shortWidth);
  if (whole !== undefined) return { x: whole, form: 'full' };
  return short !== undefined ? { x: short, form: 'short' } : { x: start, form: 'none' };
}

// The reply row at t, numbers interpolated between the two replies around t and read inside the stretch between
// compactions, so the spine narrows at the compaction itself. A reply row is [t, total, ...].
export function replyAt(rows, cuts, t) {
  const lo = cuts.filter(c => c <= t).pop() ?? -Infinity;
  const hi = cuts.find(c => c > t) ?? Infinity;
  const pts = rows.filter(p => p[0] >= lo && p[0] < hi);
  if (!pts.length) return null;
  if (t <= pts[0][0]) return pts[0];
  for (let i = 1; i < pts.length; i++) {
    if (t <= pts[i][0]) {
      const a = pts[i - 1], b = pts[i], f = (t - a[0]) / Math.max(1e-9, b[0] - a[0]);
      return a.map((v, j) => (typeof v === 'number' ? v + (b[j] - v) * f : v));
    }
  }
  return pts[pts.length - 1];
}

// Stations merge into pills: items (each with a y) sorted down the spine, and every run whose neighbours lie within
// MERGE_GAP of one another becomes one cluster at the run's mean y.
export function mergeStations(items) {
  const clusters = [];
  for (const it of [...items].sort((a, b) => a.y - b.y)) {
    const last = clusters[clusters.length - 1];
    if (last && it.y - last.members[last.members.length - 1].y <= MERGE_GAP) last.members.push(it);
    else clusters.push({ members: [it] });
  }
  return clusters.map(c => ({ members: c.members, y: c.members.reduce((s, m) => s + m.y, 0) / c.members.length }));
}

// The Sources panel shows this many items of a group before "Show N more".
export const SOURCES_SHOWN = 4;
