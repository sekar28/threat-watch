// Animated walkthrough of an attack explainer (prototype). Drawn by code from the checked story: the captions are the
// story's own statements, so the animation shows nothing the sources don't support. No exploit detail.
// Usage: window.twStoryAnim(container, story)
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  const C = { bg: '#0f1520', card: '#19212c', line: '#253041', ink: '#e6ebf2', ink2: '#a9b4c4', ink3: '#7f8a9b',
    red: '#ff6b76', redBg: '#3a1519', blue: '#6f9bff', green: '#5fd39a' };
  const LABEL = { entry: 'Way in', flaw: 'The flaw', gain: 'Attacker gains', impact: 'Impact' };
  const POS = { unauthenticated_remote: 'No login needed', authenticated_remote: 'Needs an account', local: 'Needs local access',
    user_interaction: 'Needs a user to click', unknown: 'Position not stated' };
  const INTRO = 3, STEP = 5, OUTRO = 4;

  function s(tag, attrs, parent) {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    if (parent) parent.append(n);
    return n;
  }
  function wrap(text, width) {
    const out = [];
    let cur = '';
    for (const w of String(text || '').split(/\s+/).filter(Boolean)) {
      if (cur && (cur + ' ' + w).length > width) { out.push(cur); cur = w; } else cur = cur ? cur + ' ' + w : w;
    }
    if (cur) out.push(cur);
    return out;
  }
  function setLines(textEl, lines, x, lh) {
    textEl.replaceChildren();
    lines.forEach((l, i) => s('tspan', { x, dy: i ? lh : 0 }, textEl).textContent = l);
  }
  const clamp = (v) => Math.max(0, Math.min(1, v));
  const ease = (v) => (v < 0.5 ? 2 * v * v : 1 - Math.pow(-2 * v + 2, 2) / 2);

  window.twStoryAnim = function (box, story) {
    const stages = story.stages;
    const total = INTRO + STEP * stages.length + OUTRO;
    const svg = s('svg', { viewBox: '0 0 960 540', class: 'st-anim-svg', role: 'img',
      'aria-label': `Animated walkthrough of ${story.cve}`, 'font-family': 'Segoe UI, system-ui, sans-serif' });
    s('rect', { width: 960, height: 540, rx: 14, fill: C.bg }, svg);

    // Header: step label + progress dots.
    const step = s('text', { x: 32, y: 44, 'font-size': 16, 'font-weight': 600, fill: C.ink2 }, svg);
    const dots = stages.map((_, i) => s('circle', { cx: 860 + i * 22, cy: 38, r: 6, fill: C.line }, svg));

    // Attacker (left).
    const atk = s('g', { transform: 'translate(150 230)' }, svg);
    const atkRing = s('circle', { r: 54, fill: C.redBg, stroke: C.red, 'stroke-width': 2, opacity: 0.9 }, atk);
    s('circle', { cy: -14, r: 14, fill: C.red }, atk);
    s('path', { d: 'M-24 26c2-16 12-24 24-24s22 8 24 24', fill: C.red }, atk);
    s('text', { y: 84, 'font-size': 16, 'font-weight': 600, fill: C.ink, 'text-anchor': 'middle' }, atk).textContent = 'Attacker';
    s('text', { y: 106, 'font-size': 13, fill: C.ink2, 'text-anchor': 'middle' }, atk).textContent = POS[story.position] || POS.unknown;

    // Network path (middle).
    const path = 'M214 230 C 330 170, 450 290, 572 230';
    s('path', { d: path, fill: 'none', stroke: C.line, 'stroke-width': 3, 'stroke-dasharray': '8 8' }, svg);
    s('text', { x: 393, y: 300, 'font-size': 13, fill: C.ink3, 'text-anchor': 'middle' }, svg).textContent = 'Network';
    const pathEl = s('path', { d: path, fill: 'none', stroke: 'none' }, svg);
    const packets = [0, 1, 2].map(() => s('rect', { width: 16, height: 12, rx: 3, fill: C.red, opacity: 0 }, svg));

    // Product (right).
    const prod = s('g', {}, svg);
    const prodBox = s('rect', { x: 580, y: 120, width: 300, height: 220, rx: 16, fill: C.card, stroke: C.line, 'stroke-width': 2 }, prod);
    const pname = s('text', { x: 730, y: 158, 'font-size': 16, 'font-weight': 600, fill: C.ink, 'text-anchor': 'middle' }, prod);
    setLines(pname, wrap(String(story.product || '').toLowerCase().startsWith(String(story.vendor || '').toLowerCase()) ? story.product : `${story.vendor} ${story.product}`, 30).slice(0, 2), 730, 20);
    const lock = s('g', { transform: 'translate(730 250)' }, prod);
    const lockArc = s('path', { d: 'M-16 -6v-12a16 16 0 0 1 32 0v12', fill: 'none', stroke: C.green, 'stroke-width': 5, 'stroke-linecap': 'round' }, lock);
    const lockBody = s('rect', { x: -26, y: -8, width: 52, height: 42, rx: 8, fill: C.green }, lock);
    const cross = s('path', { d: 'M-10 4l20 20M10 4l-20 20', stroke: C.bg, 'stroke-width': 5, 'stroke-linecap': 'round', opacity: 0 }, lock);
    const lockLabel = s('text', { x: 730, y: 318, 'font-size': 13, fill: C.ink2, 'text-anchor': 'middle' }, prod);

    // What the attacker gets: a key that travels back.
    const key = s('g', { opacity: 0 }, svg);
    s('circle', { r: 11, fill: 'none', stroke: '#f0bd57', 'stroke-width': 4 }, key);
    s('path', { d: 'M10 0h26M28 0v8M34 0v6', stroke: '#f0bd57', 'stroke-width': 4, 'stroke-linecap': 'round' }, key);

    // Impact: missing = dashed note.
    const impactNote = s('text', { x: 730, y: 372, 'font-size': 14, fill: C.ink3, 'text-anchor': 'middle', opacity: 0 }, svg);

    // Caption (the story's statements).
    s('rect', { x: 24, y: 410, width: 912, height: 108, rx: 12, fill: C.card, stroke: C.line }, svg);
    const capTitle = s('text', { x: 48, y: 444, 'font-size': 17, 'font-weight': 700, fill: C.ink }, svg);
    const capText = s('text', { x: 48, y: 474, 'font-size': 16, fill: C.ink2 }, svg);

    // Controls.
    const bar = document.createElement('div');
    bar.className = 'st-anim-bar';
    const play = document.createElement('button');
    play.type = 'button';
    play.className = 'nav';
    const scrub = document.createElement('input');
    Object.assign(scrub, { type: 'range', min: 0, max: total * 10, value: 0, step: 1 });
    scrub.setAttribute('aria-label', 'Position in the walkthrough');
    const time = document.createElement('span');
    time.className = 'st-anim-time';
    bar.append(play, scrub, time);
    box.replaceChildren(svg, bar);

    let t = 0, playing = false, last = 0, raf = 0;
    function caption(title, text, warn) {
      capTitle.textContent = title;
      capTitle.setAttribute('fill', warn ? C.ink3 : C.ink);
      setLines(capText, wrap(text, 96).slice(0, 2), 48, 24);
    }

    function frame() {
      // Defaults (scene at rest).
      atkRing.setAttribute('opacity', 0.9);
      packets.forEach((p) => p.setAttribute('opacity', 0));
      key.setAttribute('opacity', 0);
      impactNote.setAttribute('opacity', 0);
      let broken = 0;
      let impact = 0;
      const idx = t < INTRO ? -1 : Math.min(stages.length, Math.floor((t - INTRO) / STEP));
      const local = idx >= 0 && idx < stages.length ? clamp((t - INTRO - idx * STEP) / STEP) : 0;
      dots.forEach((d, i) => d.setAttribute('fill', i < idx || idx >= stages.length ? C.red : i === idx ? C.blue : C.line));

      if (idx === -1) {
        step.textContent = `${story.cve} · exploited in the wild`;
        caption(story.headline || story.name, story.summary || '');
      } else if (idx >= stages.length) {
        step.textContent = 'What to do';
        const fix = story.fix[0];
        caption(fix ? fix.title : 'What to do', fix ? fix.text : 'Not stated in the sources. Check the vendor advisory.', !fix);
        broken = 1; impact = stages[3] && stages[3].text ? 1 : 0;
      } else {
        const st = stages[idx];
        step.textContent = `Step ${idx + 1} of ${stages.length} · ${LABEL[st.stage]}`;
        caption(LABEL[st.stage], st.text || 'Not stated in the sources.', !st.text);
        if (idx > 1 || (idx === 1 && local > 0.3)) broken = idx === 1 ? ease(clamp((local - 0.3) / 0.4)) : 1;
        if (st.stage === 'entry' && st.text) {
          atkRing.setAttribute('opacity', 0.6 + 0.4 * Math.abs(Math.sin(local * Math.PI * 3)));
          const len = pathEl.getTotalLength();
          packets.forEach((p, i) => {
            const k = clamp((local - i * 0.18) / 0.6);
            if (k > 0 && k < 1) {
              const pt = pathEl.getPointAtLength(ease(k) * len);
              p.setAttribute('x', pt.x - 8); p.setAttribute('y', pt.y - 6); p.setAttribute('opacity', 1);
            }
          });
        }
        if (st.stage === 'gain' && st.text) {
          const k = ease(clamp((local - 0.15) / 0.7));
          key.setAttribute('opacity', 1);
          key.setAttribute('transform', `translate(${710 - k * 520} ${250 - Math.sin(k * Math.PI) * 90 - k * 20})`);
        }
        if (st.stage === 'impact') {
          if (st.text) impact = 0.5 + 0.5 * Math.abs(Math.sin(local * Math.PI * 2));
          else { impactNote.textContent = 'Impact: not stated in the sources'; impactNote.setAttribute('opacity', clamp(local * 3)); }
        }
      }
      // Lock: green and closed → red, open, crossed.
      const col = broken > 0.5 ? C.red : C.green;
      lockArc.setAttribute('stroke', col);
      lockBody.setAttribute('fill', col);
      lockArc.setAttribute('transform', `translate(${broken * 10} ${-broken * 8}) rotate(${broken * 25})`);
      cross.setAttribute('opacity', broken);
      lockLabel.textContent = broken > 0.5 ? 'Check fails' : 'Protected';
      prodBox.setAttribute('stroke', impact > 0 ? C.red : C.line);
      prodBox.setAttribute('stroke-width', 2 + impact * 3);

      scrub.value = Math.round(t * 10);
      const fmt = (x) => `0:${String(Math.floor(x)).padStart(2, '0')}`;
      time.textContent = `${fmt(t)} / ${fmt(total)}`;
      play.textContent = playing ? 'Pause' : t >= total ? 'Replay' : 'Play';
    }

    function tick(now) {
      if (!playing) return;
      t = Math.min(total, t + (now - last) / 1000);
      last = now;
      if (t >= total) playing = false;
      frame();
      if (playing) raf = requestAnimationFrame(tick);
    }
    function start() {
      if (t >= total) t = 0;
      playing = true;
      last = performance.now();
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(tick);
      frame();
    }
    play.addEventListener('click', () => { if (playing) { playing = false; frame(); } else start(); });
    scrub.addEventListener('input', () => { playing = false; t = scrub.value / 10; frame(); });

    frame();
    // Autoplay unless the reader asked for less motion.
    if (!matchMedia('(prefers-reduced-motion: reduce)').matches) start();
    return { seek(x) { playing = false; t = Math.max(0, Math.min(total, x)); frame(); }, total };
  };
})();
