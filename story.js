// Attack explainer page (prototype): renders one entry of the "stories" snapshot as an infographic. Read-only.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k);
    return n;
  }
  // "Acronis" + "Acronis Backup" reads as "Acronis Backup", not "Acronis Acronis Backup".
  const fullName = (s) => (String(s.product || '').toLowerCase().startsWith(String(s.vendor || '').toLowerCase()) ? s.product : `${s.vendor} ${s.product}`);
  // Where data comes from: the live API (this PC) or published JSON files (the static copy on GitHub Pages).
  const CFG = window.TW_CONFIG || {};
  const dataUrl = (route, cve) => (CFG.static
    ? `${CFG.data || 'data/'}${route === 'story' ? 'stories/' + cve : route}.json`
    : `${CFG.api || 'api/'}?r=${route}${cve ? '&cve=' + encodeURIComponent(cve) : ''}`);
  const FILES = CFG.files || '';   // where posters live, if not next to the page
  const safeUrl = (u) => (typeof u === 'string' && /^https:\/\//i.test(u) ? u : null);
  const fmtDate = (d) => (d ? new Date(d + 'T00:00:00Z').toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '–');

  const STAGE = {
    entry:  { n: 1, label: 'Way in',         icon: 'M3 12h12M11 6l6 6-6 6M19 4v16' },
    flaw:   { n: 2, label: 'The flaw',       icon: 'M12 3 2 20h20L12 3Zm0 6v5m0 3v.5' },
    gain:   { n: 3, label: 'Attacker gains', icon: 'M7 11V8a5 5 0 0 1 10 0M5 11h14v10H5zM12 15v2' },
    impact: { n: 4, label: 'Impact',         icon: 'M12 2v4M12 18v4M4.9 4.9l2.8 2.8M16.3 16.3l2.8 2.8M2 12h4M18 12h4M4.9 19.1l2.8-2.8M16.3 7.7l2.8-2.8' },
  };
  const POSITION = {
    unauthenticated_remote: ['No login needed, over the network', 'danger'],
    authenticated_remote: ['Needs a valid account, over the network', 'warn'],
    local: ['Needs access to the machine', 'warn'],
    user_interaction: ['Needs a user to open or click something', 'warn'],
    unknown: ['Attacker position not stated', 'muted'],
  };

  function icon(path) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'st-icon');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', path);
    svg.append(p);
    return svg;
  }

  // The phrase from the CISA text that backs a statement, shown under it.
  const quote = (q) => (q ? el('blockquote', { class: 'st-quote', title: 'From the CISA KEV entry' }, '“' + q + '”') : null);

  function render(s) {
    document.title = `${s.cve}: how this exploit works · Threat Watch`;
    $('st-title').textContent = fullName(s);
    $('st-sub').textContent = `${s.cve} · ${s.name}`;

    const [posText, posTone] = POSITION[s.position] || POSITION.unknown;
    $('st-tags').replaceChildren(...[
      el('span', { class: 'badge confirmed' }, 'Exploited in the wild (CISA)'),
      el('span', { class: 'badge st-' + posTone }, posText),
      s.cwe ? el('span', { class: 'badge muted' }, s.cwe) : null,
      s.ransomware ? el('span', { class: 'badge st-danger' }, 'Used in ransomware') : null,
      el('span', { class: 'st-dates' }, `Added ${fmtDate(s.date_added)} · CISA due date ${fmtDate(s.due_date)}`),
    ].filter(Boolean));
    $('st-headline').textContent = s.headline || s.name;
    $('st-summary').textContent = s.summary || '';

    $('st-flow').replaceChildren(...s.stages.map((st) => {
      const meta = STAGE[st.stage];
      const missing = !st.text;
      return el('li', { class: 'st-step' + (missing ? ' missing' : '') },
        el('div', { class: 'st-step-top' }, el('span', { class: 'st-num' }, String(meta.n)), icon(meta.icon), el('span', { class: 'st-label' }, meta.label)),
        el('p', { class: 'st-text' }, missing ? 'Not stated in the sources.' : st.text),
        quote(st.quote));
    }));

    // ---- "What to watch" table: behavioural detection from the weakness class + product, plus any advisory points.
    const tok = (t) => el('code', { class: 'st-tok' }, t);
    const detailCell = (detail, tokens) => {
      const td = el('td', {});
      if (detail) td.append(detail + ((tokens && tokens.length) ? ' ' : ''));
      (tokens || []).forEach((t, i) => { td.append(tok(t)); if (i < tokens.length - 1) td.append(' '); });
      return td;
    };
    const watch = (window.twWatchRows ? window.twWatchRows(s) : { rows: [] });
    const advRows = (s.detect || []).filter((x) => x.text).map((x) =>
      el('tr', { class: 'st-advrow' }, el('td', { class: 'st-sig' }, x.title), el('td', { class: 'st-where' }, 'Vendor advisory / CISA'),
        el('td', {}, x.text, x.quote ? quote(x.quote) : null)));
    $('st-watch').replaceChildren(
      ...watch.rows.map((r) => el('tr', {}, el('td', { class: 'st-sig' }, r.signal), el('td', { class: 'st-where' }, r.where), detailCell(r.detail, r.tokens))),
      ...advRows);
    $('st-watch-cap').textContent = `Behavioural signs to review — from the weakness class (${s.cwe || 'unclassified'}) and the affected product. These need no indicators to hunt for.`;

    const fixes = (s.fix || []).filter((x) => x.text);
    if (fixes.length) {
      $('st-fix').replaceChildren(...fixes.map((x) => el('li', {}, el('b', {}, x.title), el('span', {}, ' ' + x.text), quote(x.quote))));
      $('st-do').hidden = false;
    }

    // ---- Sources & indicators ------------------------------------------------
    const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch (e) { return 'link'; } };
    const iocs = Array.isArray(s.iocs) ? s.iocs : [];
    if (iocs.length) {
      $('st-ioc').replaceChildren(...iocs.map((i) => el('tr', {},
        el('td', {}, el('code', { class: 'st-tok st-ioc-val' }, String(i.value || ''))),
        el('td', {}, i.type || '–'),
        el('td', {}, i.seen ? fmtDate(i.seen) : '–'),
        el('td', {}, safeUrl(i.ref) ? el('a', { href: i.ref, target: '_blank', rel: 'noopener noreferrer' }, i.source || host(i.ref)) : (i.source || '–')))));
      $('st-ioc-table').hidden = false;
      $('st-ioc-note').textContent = `${iocs.length} indicator${iocs.length === 1 ? '' : 's'} from threat-intel feeds. Third-party data — verify before blocking.`;
    } else {
      $('st-ioc-note').textContent = 'No public indicators (file hashes, IPs, domains) have been reported for this CVE yet — detection stays behavioural, using the table above. Indicators appear here as the threat-intel feeds pick them up.';
    }

    $('st-links').replaceChildren(...s.links.map((l) => {
      const u = safeUrl(l.url);
      return el('tr', {}, el('td', {}, l.label), el('td', {}, u ? el('a', { href: u, target: '_blank', rel: 'noopener noreferrer' }, host(u)) : '–'));
    }));
    $('st-note').textContent = `The attack walkthrough and advisory points are written by an AI model (${s.model}) from the CISA KEV entry only, not reviewed by a person` +
      (s.reviewed ? '' : ' yet') + '. The "What to watch" rows are derived from the weakness class, not the model. No exploit detail — follow the vendor advisory before acting.';

    if (typeof s.poster === 'string' && /^stories\/CVE-\d{4}-\d{4,}\.svg$/.test(s.poster)) {
      const v = encodeURIComponent(s.poster_at || s.built_at || '');
      $('st-poster').src = `${FILES}${s.poster}?v=${v}`;
      $('st-poster').alt = `Infographic: how ${s.cve} is exploited`;
      $('st-poster-link').href = `${FILES}${s.poster}?v=${v}`;
      $('st-poster-dl').href = FILES + s.poster;
      $('st-poster-dl').setAttribute('download', `${s.cve}-explainer.svg`);
      $('st-poster-panel').hidden = false;
    }
    for (const id of ['st-head', 'st-anim-panel', 'st-flow-panel', 'st-watch-panel', 'st-src-panel']) $(id).hidden = false;
    // New grounding-first stories carry scenes[] → the scene video; older ones fall back to the generic walkthrough.
    if (Array.isArray(s.scenes) && s.scenes.length && window.twStoryScenes) window.twAnim = window.twStoryScenes($('st-anim'), s);
    else if (window.twStoryAnim) window.twAnim = window.twStoryAnim($('st-anim'), s);
  }

  async function load() {
    const cve = (new URLSearchParams(location.search).get('cve') || '').toUpperCase();
    try {
      if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) throw new Error('Add ?cve=CVE-YYYY-NNNN to the address.');
      const r = await fetch(dataUrl('story', cve), { headers: { Accept: 'application/json' }, cache: 'no-cache' });
      if (r.status === 404) throw new Error(`No explainer for ${cve} yet. ${CFG.static ? 'Older entries are being added in batches.' : 'On the dashboard, open its row in the vulnerability table and press Build explainer.'}`);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      render(await r.json());
    } catch (e) {
      $('load-error').textContent = e.message;
      $('load-error').hidden = false;
    }
  }
  load();
})();
