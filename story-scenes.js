// Scene video for the Explain page. Drives a seven-scene animated walkthrough from the story's scenes[] and draws
// the attack from the story's diagram: a small graph {nodes, edges} of fixed, code-drawn icons that the steps reveal
// in sync with the grounded stages (entry -> flaw -> gain -> impact, then detection).
//
// The diagram is validated on the server (lib/explainer_diagram.php) and re-checked here: only the icon vocabulary,
// edge kinds and grid slots below are ever drawn, so a malformed diagram can never put anything else on screen.
// CSP-safe: external file, SVG presentation attributes via setAttribute, only the progress width set via CSSOM.
// Usage: window.twStoryScenes(container, story)  — falls back to twStoryAnim when a story has no scenes.
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const C = { line: '#2b3a4f', ink: '#e6ebf2', ink2: '#a9b4c4', ink3: '#7f8a9b', panel: '#19212c', bg: '#0c1320',
    red: '#ff6b76', redbg: '#3a1519', blue: '#6f9bff', good: '#5fd39a', amber: '#f0bd57' };
  const DUR = { overview: 5200, entry: 6200, flaw: 6400, exec: 5600, impact: 6400, detection: 8200, indicators: 7000 };
  // Which diagram step each scene reveals (-1: only the two anchors; 4: everything, for detection and wrap-up).
  const STEP = { overview: -1, entry: 0, flaw: 1, exec: 2, impact: 3, detection: 4, indicators: 4 };
  const XS = [120, 350, 590, 830], YS = [118, 218, 318];
  const clamp = (v) => Math.max(0, Math.min(1, v));
  const ease = (v) => (v < 0.5 ? 2 * v * v : 1 - Math.pow(-2 * v + 2, 2) / 2);
  const EDGE = {   // colour, dashed, wording on the line
    request: { col: C.blue, dash: false, word: 'request' },
    inject: { col: C.red, dash: false, word: 'crafted input' },
    read: { col: C.amber, dash: false, word: 'reads' },
    write: { col: C.red, dash: false, word: 'writes' },
    pivot: { col: C.red, dash: true, word: 'pivots' },
    'reverse-call': { col: C.amber, dash: true, word: 'server calls out' },
  };

  function s(tag, attrs, parent) {
    const n = document.createElementNS(NS, tag);
    for (const k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) n.setAttribute(k, attrs[k]);
    if (parent) parent.append(n);
    return n;
  }
  function h(tag, cls, parent) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (parent) parent.append(n);
    return n;
  }
  const fullName = (st) => (String(st.product || '').toLowerCase().startsWith(String(st.vendor || '').toLowerCase())
    ? st.product : `${st.vendor} ${st.product}`);

  // ---- Icon vocabulary: each draws into a group centred on (0,0), about 70 x 70. Returns optional hooks. ----
  const ICONS = {
    attacker(g) {
      const ring = s('circle', { r: 38, fill: C.redbg, stroke: C.red, 'stroke-width': 2 }, g);
      s('circle', { cy: -10, r: 11, fill: C.red }, g);
      s('path', { d: 'M-19 22c1.5-12 9-18 19-18s17.5 6 19 18', fill: C.red }, g);
      return { ring };
    },
    server(g) {
      const body = s('rect', { x: -46, y: -36, width: 92, height: 72, rx: 11, fill: C.panel, stroke: C.line, 'stroke-width': 2 }, g);
      [-20, 0, 20].forEach((y) => {
        s('rect', { x: -34, y: y - 6, width: 50, height: 12, rx: 3, fill: C.bg, stroke: C.line }, g);
        s('circle', { cx: 28, cy: y, r: 3.5, fill: C.good }, g);
      });
      return { body };
    },
    database(g) {
      const body = s('g', {}, g);
      s('path', { d: 'M-28 -22v44c0 8 12.5 14 28 14s28-6 28-14v-44', fill: C.panel, stroke: C.line, 'stroke-width': 2 }, body);
      s('ellipse', { cy: -22, rx: 28, ry: 10, fill: '#222d3b', stroke: C.line, 'stroke-width': 2 }, body);
      s('path', { d: 'M-28 -4c0 8 12.5 14 28 14s28-6 28-14M-28 14c0 8 12.5 14 28 14s28-6 28-14', fill: 'none', stroke: C.line, 'stroke-width': 2 }, body);
      return { body };
    },
    file(g) {
      const body = s('path', { d: 'M-22 -32h28l18 18v46h-46z', fill: C.panel, stroke: C.line, 'stroke-width': 2, 'stroke-linejoin': 'round' }, g);
      s('path', { d: 'M6 -32v18h18', fill: 'none', stroke: C.line, 'stroke-width': 2 }, g);
      [-4, 8, 20].forEach((y) => s('line', { x1: -13, y1: y, x2: 13, y2: y, stroke: C.ink3, 'stroke-width': 2.5, 'stroke-linecap': 'round' }, g));
      return { body };
    },
    folder(g) {   // a folder tree: the root folder with two children hanging off it
      const body = s('g', {}, g);
      s('path', { d: 'M-24 -34h16l5 6h27v18h-48z', fill: C.panel, stroke: C.line, 'stroke-width': 2, 'stroke-linejoin': 'round' }, body);
      s('path', { d: 'M-12 -10v16h-6M-12 6h22', fill: 'none', stroke: C.line, 'stroke-width': 2 }, body);
      s('rect', { x: -32, y: 0, width: 20, height: 14, rx: 3, fill: C.panel, stroke: C.line, 'stroke-width': 2 }, body);
      s('rect', { x: 10, y: -1, width: 20, height: 14, rx: 3, fill: C.panel, stroke: C.line, 'stroke-width': 2 }, body);
      s('path', { d: 'M-22 14v14h26M22 13v15', fill: 'none', stroke: C.line, 'stroke-width': 2 }, body);
      s('rect', { x: -2, y: 22, width: 20, height: 14, rx: 3, fill: C.panel, stroke: C.line, 'stroke-width': 2 }, body);
      return { body };
    },
    internal(g) {   // an internal-only service: a box with a small private network inside
      const body = s('rect', { x: -38, y: -34, width: 76, height: 68, rx: 10, fill: C.panel, stroke: C.line, 'stroke-width': 2, 'stroke-dasharray': '6 4' }, g);
      s('path', { d: 'M-16 12L0 -14L16 12Z', fill: 'none', stroke: C.ink3, 'stroke-width': 2 }, g);
      [[-16, 12], [0, -14], [16, 12]].forEach((p) => s('circle', { cx: p[0], cy: p[1], r: 6, fill: C.blue }, g));
      return { body };
    },
    metadata(g) {   // a cloud metadata endpoint: cloud with a tag
      const body = s('path', { d: 'M-26 20a15 15 0 0 1 3-29a19 19 0 0 1 36-5a14 14 0 0 1 11 34z', fill: C.panel, stroke: C.line, 'stroke-width': 2, 'stroke-linejoin': 'round' }, g);
      s('rect', { x: -14, y: -2, width: 28, height: 16, rx: 3, fill: C.bg, stroke: C.amber }, g);
      s('line', { x1: -8, y1: 6, x2: 8, y2: 6, stroke: C.amber, 'stroke-width': 2.5, 'stroke-linecap': 'round' }, g);
      return { body };
    },
    memory(g) {   // memory cells; the right-hand cells are the neighbours an overflow spills into
      const cells = [0, 1, 2, 3, 4].map((i) => s('rect', { x: -40 + i * 16.5, y: -14, width: 14, height: 28, rx: 3, fill: i < 2 ? '#2a3a55' : C.panel, stroke: C.line, 'stroke-width': 1.5 }, g));
      s('line', { x1: -40, y1: 26, x2: 42, y2: 26, stroke: C.line, 'stroke-width': 2 }, g);
      return { cells };
    },
    shell(g) {
      const body = s('rect', { x: -42, y: -30, width: 84, height: 60, rx: 8, fill: C.bg, stroke: C.line, 'stroke-width': 2 }, g);
      s('rect', { x: -42, y: -30, width: 84, height: 14, rx: 8, fill: '#222d3b' }, g);
      s('text', { x: -30, y: 14, 'font-family': 'Cascadia Mono, Consolas, monospace', 'font-size': 22, 'font-weight': 700, fill: C.good }, g).textContent = '>_';
      return { body };
    },
    lock(g) {
      const arc = s('path', { d: 'M-14 -4v-12a14 14 0 0 1 28 0v12', fill: 'none', stroke: C.good, 'stroke-width': 5, 'stroke-linecap': 'round' }, g);
      const body = s('rect', { x: -22, y: -6, width: 44, height: 34, rx: 7, fill: C.good }, g);
      s('circle', { cy: 10, r: 4.5, fill: C.bg }, g);
      return { arc, body };
    },
    store(g) {   // a data store: stacked slabs of records
      const body = s('g', {}, g);
      [-26, -6, 14].forEach((y, i) => {
        s('rect', { x: -34 + i * 2, y, width: 68, height: 16, rx: 4, fill: C.panel, stroke: C.line, 'stroke-width': 2 }, body);
        s('circle', { cx: -22 + i * 2, cy: y + 8, r: 2.5, fill: C.ink3 }, body);
      });
      return { body };
    },
    webshell(g) {
      const body = s('path', { d: 'M-22 -32h28l18 18v46h-46z', fill: C.redbg, stroke: C.red, 'stroke-width': 2, 'stroke-linejoin': 'round' }, g);
      s('text', { x: 0, y: 12, 'font-family': 'Cascadia Mono, Consolas, monospace', 'font-size': 17, 'font-weight': 700, fill: C.red, 'text-anchor': 'middle' }, g).textContent = '</>';
      return { body };
    },
  };
  const SLOTS = {};
  XS.forEach((x, c) => YS.forEach((y, r) => { SLOTS['c' + c + 'r' + r] = [x, y]; }));

  // The fallback if a story somehow carries no usable diagram: today's plain flow (attacker -> product -> check -> data).
  function genericDiagram(story) {
    return { v: 1, source: 'deterministic', class: 'generic',
      nodes: [{ id: 'a', kind: 'attacker', slot: 'c0r1', label: 'Attacker' },
        { id: 's', kind: 'server', slot: 'c1r1', label: fullName(story) || 'Affected product' },
        { id: 'l', kind: 'lock', slot: 'c2r0', label: 'Access check' },
        { id: 'st', kind: 'store', slot: 'c3r1', label: 'Data store' }],
      edges: [{ from: 'a', to: 's', kind: 'request', step: 0 }, { from: 'a', to: 's', kind: 'inject', step: 1 },
        { from: 's', to: 'l', kind: 'pivot', step: 2 }, { from: 's', to: 'st', kind: 'read', step: 3 }] };
  }
  // Defence in depth: the server already validated; anything outside the vocabulary means we draw the plain flow.
  function safeDiagram(d, story) {
    try {
      if (!d || !Array.isArray(d.nodes) || !Array.isArray(d.edges) || d.nodes.length > 8 || d.edges.length > 10) return genericDiagram(story);
      const ids = Object.create(null), used = Object.create(null);
      for (const n of d.nodes) {
        if (!n || !Object.hasOwn(ICONS, n.kind) || !Object.hasOwn(SLOTS, n.slot) || typeof n.id !== 'string' || ids[n.id] || used[n.slot]) return genericDiagram(story);
        ids[n.id] = n; used[n.slot] = 1;
      }
      for (const e of d.edges) {
        if (!e || typeof e.from !== 'string' || typeof e.to !== 'string' || !ids[e.from] || !ids[e.to] || e.from === e.to || !Object.hasOwn(EDGE, e.kind) || !Number.isInteger(e.step) || e.step < 0 || e.step > 3) return genericDiagram(story);
      }
      if (!d.nodes.some((n) => n.kind === 'attacker') || !d.nodes.some((n) => n.kind === 'server')) return genericDiagram(story);
      return d;
    } catch (e) { return genericDiagram(story); }
  }

  function wrap(text, max) {
    const words = String(text || '').split(/\s+/), lines = []; let cur = '';
    words.forEach((w) => { if (cur && (cur + ' ' + w).length > max) { lines.push(cur); cur = w; } else cur = cur ? cur + ' ' + w : w; });
    if (cur) lines.push(cur);
    return lines.slice(0, 2);
  }

  window.twStoryScenes = function (box, story) {
    const scenes = (story.scenes || []).map((x) => ({ id: x.id, title: x.title, text: x.text, dur: DUR[x.id] || 6000 }));
    if (!scenes.length) { if (window.twStoryAnim) return window.twStoryAnim(box, story); return null; }
    const dg = safeDiagram(story.diagram, story);

    // ---- Structure ----
    box.replaceChildren();
    const stage = h('div', 'sc-stage', box);
    const names = dg.nodes.map((n) => n.label).join(', ');
    const svg = s('svg', { viewBox: '0 0 960 540', class: 'sc-svg', role: 'img',
      'aria-label': `Animated diagram of how ${story.cve} is exploited, showing: ${names}`, 'font-family': 'Segoe UI, system-ui, sans-serif' }, stage);
    const cap = h('div', 'sc-cap', stage);
    const stepEl = h('div', 'sc-step', cap);
    const ttlEl = h('p', 'sc-ttl', cap);
    const narrEl = h('p', 'sc-narr', cap);

    const bar = h('div', 'sc-bar', box);
    const play = h('button', 'sc-btn', bar); play.type = 'button'; play.textContent = 'Play';
    const track = h('div', 'sc-track', bar);
    const fill = h('div', 'sc-fill', track);
    const dotsWrap = h('div', 'sc-dots', bar);
    const timeEl = h('span', 'sc-time', bar); timeEl.textContent = '0:00 / 0:00';

    // ---- The graph ----
    const edgeLayer = s('g', {}, svg), nodeLayer = s('g', {}, svg), fxLayer = s('g', {}, svg);
    const byId = Object.create(null);
    dg.nodes.forEach((n) => {
      const pos = SLOTS[n.slot];
      const g = s('g', { transform: `translate(${pos[0]} ${pos[1]})`, opacity: 0 }, nodeLayer);
      const hooks = ICONS[n.kind](s('g', {}, g)) || {};
      const lab = s('text', { x: 0, y: 56, 'font-size': 13.5, 'font-weight': 600, fill: C.ink, 'text-anchor': 'middle' }, g);
      wrap(n.label, 22).forEach((l, i) => { s('tspan', { x: 0, dy: i ? 16 : 0 }, lab).textContent = l; });
      byId[n.id] = { n, g, hooks, x: pos[0], y: pos[1], in: [], out: [] };
    });
    // Edges between the same pair are fanned out so they never sit on top of each other.
    const pairs = Object.create(null);
    dg.edges.forEach((e) => { const k = [e.from, e.to].sort().join('|'); (pairs[k] = pairs[k] || []).push(e); });
    const edges = dg.edges.map((e) => {
      const A = byId[e.from], B = byId[e.to], grp = pairs[[e.from, e.to].sort().join('|')];
      const idx = grp.indexOf(e), off = (idx - (grp.length - 1) / 2) * 26 * (e.from < e.to ? 1 : -1);
      const dx = B.x - A.x, dy = B.y - A.y, dist = Math.hypot(dx, dy) || 1, ux = dx / dist, uy = dy / dist;
      const r0 = 44, r1 = 46;
      const x0 = A.x + ux * r0, y0 = A.y + uy * r0, x1 = B.x - ux * r1, y1 = B.y - uy * r1;
      const mx = (x0 + x1) / 2 - uy * off * 2, my = (y0 + y1) / 2 + ux * off * 2;
      const meta = EDGE[e.kind];
      const d = `M${x0.toFixed(1)} ${y0.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${x1.toFixed(1)} ${y1.toFixed(1)}`;
      const path = s('path', { d, fill: 'none', stroke: meta.col, 'stroke-width': 3, 'stroke-linecap': 'round', opacity: 0 }, edgeLayer);
      const len = path.getTotalLength();
      const arrow = s('path', { d: 'M-9 -6L2 0L-9 6z', fill: meta.col, opacity: 0 }, edgeLayer);
      const label = s('text', { x: mx * 0.5 + (x0 + x1) / 4, y: my * 0.5 + (y0 + y1) / 4 - 7, 'font-size': 11.5, fill: C.ink2,
        'text-anchor': 'middle', stroke: C.bg, 'stroke-width': 4, 'paint-order': 'stroke', opacity: 0 }, edgeLayer);
      label.textContent = meta.word;
      const packets = [0, 1].map(() => s('circle', { r: 6, fill: meta.col, opacity: 0 }, fxLayer));
      A.out.push(e); B.in.push(e);
      const end = path.getPointAtLength(len), pre = path.getPointAtLength(Math.max(0, len - 2));
      arrow.setAttribute('transform', `translate(${end.x.toFixed(1)} ${end.y.toFixed(1)}) rotate(${(Math.atan2(end.y - pre.y, end.x - pre.x) * 180 / Math.PI).toFixed(1)})`);
      return { e, meta, path, len, arrow, label, packets };
    });

    // detection: a scanner sweeping the product node
    const srv = dg.nodes.find((n) => n.kind === 'server');
    const sp = SLOTS[srv.slot];
    const scan = s('g', { opacity: 0 }, fxLayer);
    const scanLine = s('line', { x1: sp[0] - 52, y1: sp[1] - 50, x2: sp[0] - 52, y2: sp[1] + 50, stroke: C.blue, 'stroke-width': 2, opacity: 0.85 }, scan);
    s('circle', { cx: sp[0], cy: sp[1] - 66, r: 13, fill: 'none', stroke: C.blue, 'stroke-width': 2 }, scan);
    s('circle', { cx: sp[0], cy: sp[1] - 66, r: 4.5, fill: C.blue }, scan);

    // ---- Timeline ----
    const total = scenes.reduce((a, x) => a + x.dur, 0);
    const before = []; (() => { let a = 0; scenes.forEach((x, i) => { before[i] = a; a += x.dur; }); })();
    const dots = scenes.map((sc, i) => {
      const b = h('button', 'sc-dot', dotsWrap); b.type = 'button'; b.title = sc.title;
      b.setAttribute('aria-label', `Scene ${i + 1}: ${sc.title}`);
      b.addEventListener('click', () => { seek(before[i] + 1); if (!reduce) startPlay(); });
      return b;
    });
    const fmt = (ms) => '0:' + String(Math.round(ms / 1000)).padStart(2, '0');

    const HOT = { inject: C.red, write: C.red, pivot: C.red, 'reverse-call': C.amber, read: C.amber };
    let t = 0, playing = false, raf = 0, last = 0;
    function render() {
      let idx = 0; while (idx < scenes.length - 1 && before[idx + 1] <= t) idx++;
      const sc = scenes[idx];
      const local = clamp((t - before[idx]) / sc.dur);
      const cur = STEP[sc.id] === undefined ? 4 : STEP[sc.id];
      stepEl.textContent = `Scene ${idx + 1} of ${scenes.length}`;
      ttlEl.textContent = sc.title;
      narrEl.textContent = sc.text;
      dots.forEach((d, i) => d.classList.toggle('on', i === idx));
      fill.style.width = (clamp(t / total) * 100).toFixed(2) + '%';
      timeEl.textContent = `${fmt(t)} / ${fmt(total)}`;
      play.textContent = playing ? 'Pause' : (t >= total ? 'Replay' : 'Play');

      // Edges: hidden until their step, drawn in during it, then left in place (dimmer once the story has moved on).
      const seen = Object.create(null), hot = Object.create(null);
      edges.forEach((E) => {
        const e = E.e;
        if (e.step > cur) {
          [E.path, E.arrow, E.label].forEach((n) => n.setAttribute('opacity', 0));
          E.packets.forEach((p) => p.setAttribute('opacity', 0));
          return;
        }
        const now = e.step === cur;
        const p = now ? ease(clamp((local - 0.06) / 0.5)) : 1;
        seen[e.from] = Math.max(seen[e.from] || 0, 1); seen[e.to] = Math.max(seen[e.to] || 0, p);
        if (!hot[e.to] || e.kind !== 'request') hot[e.to] = e.kind;
        const base = now ? 1 : (cur >= 4 ? 0.8 : 0.5);
        if (E.meta.dash) { E.path.setAttribute('stroke-dasharray', '9 7'); E.path.setAttribute('opacity', (base * p).toFixed(2)); }
        else { E.path.setAttribute('stroke-dasharray', `${(E.len * p).toFixed(1)} ${E.len.toFixed(1)}`); E.path.setAttribute('opacity', base); }
        E.arrow.setAttribute('opacity', p > 0.97 ? base : 0);
        E.label.setAttribute('opacity', p > 0.3 ? (base * (now ? 1 : 0.7)).toFixed(2) : 0);
        E.packets.forEach((pk, i) => {
          pk.setAttribute('opacity', 0);
          if (!now) return;
          const k = clamp((local - 0.08 - i * 0.16) / 0.5);
          if (k <= 0 || k >= 1) return;
          let f = ease(k);
          if (e.kind === 'read') f = 1 - f;                       // data comes back from what is read
          else if (e.kind === 'reverse-call') f = k < 0.5 ? ease(k * 2) : ease((1 - k) * 2);   // the call goes out, the answer returns
          const pt = E.path.getPointAtLength(f * E.len);
          pk.setAttribute('cx', pt.x.toFixed(1)); pk.setAttribute('cy', pt.y.toFixed(1)); pk.setAttribute('opacity', 1);
        });
      });

      // Nodes: the attacker and the product are always there; the rest appear with their first edge.
      dg.nodes.forEach((n) => {
        const N = byId[n.id];
        const anchor = n.kind === 'attacker' || n.kind === 'server';
        const vis = anchor ? 1 : (seen[n.id] || 0);
        N.g.setAttribute('opacity', vis.toFixed(2));
        const kind = hot[n.id], col = kind ? (HOT[kind] || null) : null;
        const hk = N.hooks;
        if (n.kind === 'attacker') hk.ring.setAttribute('opacity', cur === 0 ? (0.6 + 0.4 * Math.abs(Math.sin(local * Math.PI * 3))).toFixed(2) : 0.9);
        if (hk.body && n.kind !== 'webshell') {
          const stroke = col && cur >= 1 ? col : C.line;
          (hk.body.tagName === 'g' ? hk.body.querySelectorAll('path,rect,ellipse') : [hk.body]).forEach((b) => b.setAttribute('stroke', stroke));
        }
        if (n.kind === 'lock') {   // opens when the check is defeated or passed through without a key
          const open = (kind === 'inject' || kind === 'pivot' || N.out.some((x) => x.step <= cur)) ? 1 : 0;
          const c2 = open ? C.red : C.good;
          hk.arc.setAttribute('stroke', c2); hk.body.setAttribute('fill', c2);
          hk.arc.setAttribute('transform', open ? 'translate(10 -7) rotate(24)' : '');
        }
        if (n.kind === 'memory') {   // an overflow spills into the neighbouring cells
          const spill = kind === 'inject' && cur >= 1;
          hk.cells.forEach((c, i) => c.setAttribute('fill', i < 2 ? '#2a3a55' : (spill ? C.redbg : C.panel)));
          hk.cells.forEach((c, i) => c.setAttribute('stroke', spill && i >= 2 ? C.red : C.line));
        }
      });

      scan.setAttribute('opacity', sc.id === 'detection' ? 1 : 0);
      if (sc.id === 'detection') {
        const x = sp[0] - 52 + 104 * (0.5 + 0.5 * Math.sin(local * Math.PI * 4));
        scanLine.setAttribute('x1', x); scanLine.setAttribute('x2', x);
      }
    }

    function tick(now) {
      if (!playing) return;
      t = Math.min(total, t + (now - last)); last = now;
      if (t >= total) playing = false;
      render();
      if (playing) raf = requestAnimationFrame(tick);
    }
    function startPlay() { if (t >= total) t = 0; playing = true; last = performance.now(); cancelAnimationFrame(raf); raf = requestAnimationFrame(tick); render(); }
    function pause() { playing = false; cancelAnimationFrame(raf); render(); }
    function seek(ms) { playing = false; cancelAnimationFrame(raf); t = Math.max(0, Math.min(total, ms)); render(); }

    play.addEventListener('click', () => { playing ? pause() : startPlay(); });
    track.addEventListener('click', (e) => { const r = track.getBoundingClientRect(); seek(((e.clientX - r.left) / r.width) * total); if (!reduce) startPlay(); });

    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    render();
    if (!reduce) startPlay();
    return { seek, total };
  };
})();
