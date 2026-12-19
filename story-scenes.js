// Scene video for the Explain page. Drives a seven-scene animated walkthrough from the story's scenes[] (written by
// the grounding-first pipeline). Self-building: it creates its own stage, caption and controls inside the container.
// CSP-safe: external file, SVG presentation attributes via setAttribute, only the progress width set via CSSOM.
// Usage: window.twStoryScenes(container, story)  — falls back to twStoryAnim when a story has no scenes.
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const C = { line: '#2b3a4f', ink: '#e6ebf2', ink2: '#a9b4c4', ink3: '#7f8a9b',
    red: '#ff6b76', redbg: '#3a1519', blue: '#6f9bff', good: '#5fd39a', amber: '#f0bd57' };
  const DUR = { overview: 5200, entry: 6200, flaw: 6400, exec: 5600, impact: 6400, detection: 8200, indicators: 7000 };
  const clamp = (v) => Math.max(0, Math.min(1, v));
  const ease = (v) => (v < 0.5 ? 2 * v * v : 1 - Math.pow(-2 * v + 2, 2) / 2);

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

  window.twStoryScenes = function (box, story) {
    const scenes = (story.scenes || []).map((x) => ({ id: x.id, title: x.title, text: x.text, dur: DUR[x.id] || 6000 }));
    if (!scenes.length) { if (window.twStoryAnim) return window.twStoryAnim(box, story); return null; }

    // ---- Structure ----
    box.replaceChildren();
    const stage = h('div', 'sc-stage', box);
    const svg = s('svg', { viewBox: '0 0 960 540', class: 'sc-svg', role: 'img',
      'aria-label': `Animated walkthrough of ${story.cve}`, 'font-family': 'Segoe UI, system-ui, sans-serif' }, stage);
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

    // ---- Map ----
    const atk = s('g', { transform: 'translate(118 250)' }, svg);
    const atkRing = s('circle', { r: 46, fill: C.redbg, stroke: C.red, 'stroke-width': 2 }, atk);
    s('circle', { cy: -12, r: 12, fill: C.red }, atk);
    s('path', { d: 'M-20 22c1.5-13 10-20 20-20s18.5 7 20 20', fill: C.red }, atk);
    s('text', { y: 74, 'font-size': 15, 'font-weight': 600, fill: C.ink, 'text-anchor': 'middle' }, atk).textContent = 'Attacker';

    const pathD = 'M168 250 C 300 196, 388 300, 520 250';
    s('path', { d: pathD, fill: 'none', stroke: C.line, 'stroke-width': 3, 'stroke-dasharray': '7 9' }, svg);
    s('text', { x: 344, y: 320, 'font-size': 12.5, fill: C.ink3, 'text-anchor': 'middle' }, svg).textContent = 'Internet';
    const geom = s('path', { d: pathD, fill: 'none', stroke: 'none' }, svg);
    const packets = [0, 1, 2].map(() => s('rect', { width: 15, height: 11, rx: 3, fill: C.red, opacity: 0 }, svg));

    const boxEl = s('rect', { x: 528, y: 132, width: 306, height: 236, rx: 16, fill: '#19212c', stroke: C.line, 'stroke-width': 2 }, svg);
    const pname = s('text', { x: 681, y: 170, 'font-size': 15, 'font-weight': 600, fill: C.ink, 'text-anchor': 'middle' }, svg);
    (() => {
      const words = String(fullName(story) || 'Affected product').split(/\s+/), lines = []; let cur = '';
      words.forEach((w) => { if (cur && (cur + ' ' + w).length > 26) { lines.push(cur); cur = w; } else cur = cur ? cur + ' ' + w : w; });
      if (cur) lines.push(cur);
      lines.slice(0, 2).forEach((l, i) => { s('tspan', { x: 681, dy: i ? 18 : 0 }, pname).textContent = l; });
    })();

    const code = s('g', { transform: 'translate(681 258)', opacity: 0.25 }, svg);
    s('rect', { x: -70, y: -22, width: 140, height: 56, rx: 9, fill: '#0c1320', stroke: C.line }, code);
    const codeInk = s('text', { x: 0, y: 6, 'font-family': 'Cascadia Mono, Consolas, monospace', 'font-size': 15,
      'font-weight': 700, fill: C.ink3, 'text-anchor': 'middle' }, code);
    codeInk.textContent = '{ } → exec';

    const lock = s('g', { transform: 'translate(681 330)' }, svg);
    const lockArc = s('path', { d: 'M-13 -5v-9a13 13 0 0 1 26 0v9', fill: 'none', stroke: C.good, 'stroke-width': 4, 'stroke-linecap': 'round' }, lock);
    const lockBody = s('rect', { x: -20, y: -6, width: 40, height: 30, rx: 6, fill: C.good }, lock);
    const lockLabel = s('text', { x: 0, y: 46, 'font-size': 12, fill: C.ink2, 'text-anchor': 'middle' }, lock);
    lockLabel.textContent = 'Protected';

    const chips = [['Web shell', 150], ['Data', 230], ['Network', 310]].map((c) => {
      const g = s('g', { transform: `translate(884 ${c[1]})`, opacity: 0 }, svg);
      s('rect', { x: -4, y: -15, width: 8, height: 30, rx: 3, fill: C.red }, g);
      s('text', { x: -14, y: 5, 'font-size': 12.5, fill: C.ink2, 'text-anchor': 'end' }, g).textContent = c[0];
      return g;
    });

    const scan = s('g', { opacity: 0 }, svg);
    const scanLine = s('line', { x1: 528, y1: 132, x2: 528, y2: 368, stroke: C.blue, 'stroke-width': 2, opacity: 0.8 }, scan);
    s('circle', { cx: 760, cy: 112, r: 15, fill: 'none', stroke: C.blue, 'stroke-width': 2 }, scan);
    s('circle', { cx: 760, cy: 112, r: 5, fill: C.blue }, scan);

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

    let t = 0, playing = false, raf = 0, last = 0;
    function render() {
      let idx = 0; while (idx < scenes.length - 1 && before[idx + 1] <= t) idx++;
      const sc = scenes[idx];
      const local = clamp((t - before[idx]) / sc.dur);
      stepEl.textContent = `Scene ${idx + 1} of ${scenes.length}`;
      ttlEl.textContent = sc.title;
      narrEl.textContent = sc.text;
      dots.forEach((d, i) => d.classList.toggle('on', i === idx));
      fill.style.width = (clamp(t / total) * 100).toFixed(2) + '%';
      timeEl.textContent = `${fmt(t)} / ${fmt(total)}`;
      play.textContent = playing ? 'Pause' : (t >= total ? 'Replay' : 'Play');

      packets.forEach((p) => p.setAttribute('opacity', 0));
      chips.forEach((c) => c.setAttribute('opacity', 0));
      scan.setAttribute('opacity', 0);
      atkRing.setAttribute('opacity', 0.9);

      const id = sc.id;
      const breached = (id === 'exec' || id === 'impact') ? 1 : (id === 'flaw' ? ease(clamp((local - 0.3) / 0.5)) : 0);
      if (id === 'entry') {
        atkRing.setAttribute('opacity', 0.6 + 0.4 * Math.abs(Math.sin(local * Math.PI * 3)));
        const len = geom.getTotalLength();
        packets.forEach((p, i) => {
          const k = clamp((local - i * 0.16) / 0.62);
          if (k > 0 && k < 1) { const pt = geom.getPointAtLength(ease(k) * len); p.setAttribute('x', pt.x - 7); p.setAttribute('y', pt.y - 5); p.setAttribute('opacity', 1); }
        });
      }
      code.setAttribute('opacity', id === 'flaw' ? (0.25 + 0.6 * ease(local)) : (id === 'exec' || id === 'impact') ? 1 : 0.25);
      codeInk.setAttribute('fill', (id === 'exec' || id === 'impact') ? C.red : (id === 'flaw' ? C.amber : C.ink3));
      const col = breached > 0.5 ? C.red : C.good;
      lockArc.setAttribute('stroke', col); lockBody.setAttribute('fill', col);
      lockArc.setAttribute('transform', `translate(${breached * 9} ${-breached * 6}) rotate(${breached * 22})`);
      lockLabel.textContent = breached > 0.5 ? 'Check fails' : 'Protected';
      boxEl.setAttribute('stroke', id === 'impact' ? C.red : (breached > 0.5 ? '#5a2026' : C.line));
      if (id === 'impact') chips.forEach((c, i) => c.setAttribute('opacity', ease(clamp((local - i * 0.18) / 0.5))));
      if (id === 'detection') {
        scan.setAttribute('opacity', 1);
        const x = 528 + 306 * (0.5 + 0.5 * Math.sin(local * Math.PI * 4));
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
