// Threat Watch dashboard. Reads pre-built JSON only (the PC's API, or published files on GitHub Pages).
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const CFG = window.TW_CONFIG || {};
  const dataUrl = (route, cve) => (CFG.static
    ? `${CFG.data || 'data/'}${route === 'story' ? 'stories/' + cve : route}.json`
    : `${CFG.api || 'api/'}?r=${route}${cve ? '&cve=' + encodeURIComponent(cve) : ''}`);
  const API = CFG.api || 'api/';
  const STEP = 10;                 // rows per list page
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const WIN_LABEL = { 1: 'last 24 hours', 7: 'last 7 days', 30: 'last 30 days' };
  const winLabel = (d) => WIN_LABEL[d] || `last ${d} days`;
  const WIN_SHORT = { 1: '24H', 7: '7D', 30: '30D' };
  const winShort = (d) => WIN_SHORT[d] || `${d}D`;

  const state = {
    dash: null, recent: [], all: null, allLoading: null, win: 7,
    day: null, industry: null, country: null, astatus: '',
    kevShown: STEP, atkShown: STEP, open: new Set(),
    view: 'threats', ckind: '', cgroup: '', coShown: STEP,
    cves: [], cvesAll: null, cvesLoading: null, cveShown: STEP, csev: 'high', csort: 'new', cve: null,
    stories: { on_demand: false, stories: {}, queue: {} }, storyMsg: {},
    watch: [], picked: false,
  };

  // Small things remembered in this browser only (convenience, never sent anywhere).
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
  };

  let regionNames = null;
  try { regionNames = new Intl.DisplayNames(['en'], { type: 'region' }); } catch { /* older browser */ }
  const countryName = (cc) => { if (!cc) return ''; try { return (regionNames && regionNames.of(cc)) || cc; } catch { return cc; } };

  // ---- helpers -------------------------------------------------------------
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v; else n.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids) if (k != null && k !== '') n.append(k instanceof Node ? k : String(k));
    return n;
  }
  // Dates arrive as YYYY-MM-DD (UTC). Format without the browser's time zone shifting them.
  function fmtDate(d, withYear = true) {
    if (!d) return '';
    const [y, m, day] = d.split('-').map(Number);
    return withYear ? `${day} ${MONTHS[m - 1]} ${y}` : `${day} ${MONTHS[m - 1]}`;
  }
  function addDays(iso, n) {
    const t = new Date(iso + 'T00:00:00Z');
    t.setUTCDate(t.getUTCDate() + n);
    return t.toISOString().slice(0, 10);
  }
  function safeUrl(u) {
    try { const x = new URL(u); return x.protocol === 'https:' ? x.href : null; } catch { return null; }
  }
  const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return u; } };
  const ext = (href, text, cls) => el('a', { href, target: '_blank', rel: 'noopener noreferrer', class: cls }, text);
  function badge(status) {
    const label = { confirmed: 'Confirmed', reported: 'Reported', unverified: 'Claimed only' }[status] || 'Claimed only';
    return el('span', { class: 'badge ' + (status || 'unverified') }, label);
  }
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const nowMs = () => (state.dash ? Date.parse(state.dash.generated_at) : Date.now());
  const inWindowTime = (iso) => !!iso && Date.parse(iso) >= nowMs() - state.win * 86400000;
  const inWindowDate = (d) => !!d && !!state.dash && d > addDays(state.dash.today, -state.win);

  async function getJSON(route) {
    // no-cache = revalidate with the ETag: unchanged data costs a tiny 304.
    const r = await fetch(dataUrl(route), { headers: { Accept: 'application/json' }, cache: 'no-cache' });
    if (!r.ok) {
      let msg = `HTTP ${r.status}`;
      try { const j = await r.json(); if (j.error) msg = j.error; } catch { /* not JSON */ }
      throw new Error(msg);
    }
    return r.json();
  }

  // ---- watchlist -----------------------------------------------------------
  function loadWatch() {
    state.watch = (store.get('tw.watch') || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).slice(0, 40);
    $('watch-in').value = state.watch.join(', ');
    $('watch-btn').textContent = state.watch.length ? `Watchlist (${state.watch.length})` : 'Watchlist';
    $('watch-only-l').hidden = !state.watch.length;
    if (!state.watch.length) $('watch-only').checked = false;
  }
  const watched = (...texts) => state.watch.length > 0 &&
    texts.some((t) => t && state.watch.some((w) => String(t).toLowerCase().includes(w)));

  // ---- status bar + 14-day sparkline (the live readout) --------------------
  function renderLede() {
    const d = state.dash;
    const today = d.today;
    const inWin = (r) => inWindowDate(r.added);
    const kevWin = state.recent.filter(inWin).length;
    const ransomWin = state.recent.filter((r) => inWin(r) && r.ransomware).length;
    const overdue = state.recent.filter((r) => r.due && today && r.due < today).length;
    const total = d.kev_total || state.recent.length;
    const elevated = overdue > 0 || ransomWin > 0;

    const cell = (label, value, cls) => el('div', { class: 'sb-cell' },
      el('div', { class: 'sb-k' }, label),
      el('div', { class: 'sb-v' + (cls ? ' ' + cls : '') }, value));
    $('sb-grid').replaceChildren(
      el('div', { class: 'sb-cell sb-status', title: elevated
        ? 'At least one tracked vulnerability is past its fix-by date or newly used in ransomware.'
        : 'No overdue fixes or new ransomware use in this window.' },
        el('span', { class: 'sb-dot' + (elevated ? ' hot' : '') }),
        el('span', { class: 'sb-word' }, elevated ? 'ELEVATED' : 'NOMINAL')),
      cell('CATALOGUE', total.toLocaleString()),
      cell('NEW · ' + winShort(state.win), String(kevWin), 'signal'),
      cell('RANSOMWARE · ' + winShort(state.win), String(ransomWin), ransomWin ? 'warn' : ''),
      cell('PAST FIX-BY', String(overdue), overdue ? 'danger' : ''));

    drawSpark(today);

    // Honest coverage note: news collection began recently, so long windows are incomplete for a while.
    const note = $('coverage-note');
    const since = d.news_since ? Date.parse(d.news_since) : null;
    const haveDays = since ? (nowMs() - since) / 86400000 : 0;
    if (since && haveDays < state.win) {
      note.textContent = `News collection started ${fmtDate(new Date(since).toISOString().slice(0, 10))}, so attacks, industries and countries ` +
        `cover only about ${plural(Math.max(1, Math.round(haveDays)), 'day', 'days')} of the ${winLabel(state.win)}. Coverage grows with each run.`;
      note.hidden = false;
    } else {
      note.hidden = true;
    }
  }

  // 14-day trend of newly exploited vulnerabilities, drawn with SVG attributes (CSP-safe).
  function drawSpark(today) {
    const box = $('sb-spark');
    const svg = $('spark-svg');
    const days = 14;
    const counts = [];
    for (let i = days - 1; i >= 0; i--) counts.push(state.recent.filter((r) => r.added === addDays(today, -i)).length);
    const sum = counts.reduce((a, b) => a + b, 0);
    if (!sum) { box.hidden = true; return; }
    box.hidden = false;
    const max = Math.max(1, ...counts);
    const W = 240, H = 40, pad = 4, step = W / (days - 1);
    const pts = counts.map((c, i) => `${(i * step).toFixed(1)},${(H - pad - (c / max) * (H - 2 * pad)).toFixed(1)}`);
    const line = document.createElementNS(SVGNS, 'polyline');
    line.setAttribute('points', pts.join(' '));
    line.setAttribute('class', 'spark-line');
    const [lx, ly] = pts[days - 1].split(',');
    const dot = document.createElementNS(SVGNS, 'circle');
    dot.setAttribute('cx', lx); dot.setAttribute('cy', ly); dot.setAttribute('r', '2.6');
    dot.setAttribute('class', 'spark-dot');
    svg.replaceChildren(line, dot);
    const recent = counts.slice(7).reduce((a, b) => a + b, 0), prior = counts.slice(0, 7).reduce((a, b) => a + b, 0);
    const arrow = recent > prior ? '▲' : recent < prior ? '▼' : '■';
    $('spark-v').textContent = `${sum} in 14d ${arrow}`;
  }

  // ---- active filters (day, industry, country) shown as removable chips ----
  function renderFilters() {
    const bar = $('filter-bar');
    const chips = [];
    const chip = (text, clear) => {
      const b = el('button', { type: 'button', 'aria-label': `Remove filter: ${text}` }, '×');
      b.addEventListener('click', clear);
      return el('span', { class: 'chip' }, text, b);
    };
    if (state.industry) chips.push(chip(`Industry: ${state.industry}`, () => { state.industry = null; renderRankings(); renderFilters(); renderAttacks(); }));
    if (state.cve) chips.push(chip(`Attacks naming ${state.cve}`, () => { state.cve = null; renderFilters(); renderAttacks(); }));
    if (state.country) chips.push(chip(`Country: ${countryName(state.country)}`, () => { state.country = null; renderRankings(); renderFilters(); renderAttacks(); }));
    bar.replaceChildren(...(chips.length ? ['Showing', ...chips] : []));
    bar.hidden = !chips.length;
  }

  // ---- shared bits for vulnerability rows ------------------------------------
  // EPSS (FIRST.org): chance of exploitation in the next 30 days. Shown in plain words, the detail in the tooltip.
  function epssTag(r) {
    if (r.epss == null) {
      return el('span', {
        class: 'epss none',
        title: 'No EPSS score yet. FIRST.org scores new CVEs in its daily file, usually a day after NVD publishes them; '
          + 'this page checks for a new file every 12 hours.',
      }, 'Not scored yet');
    }
    const pct = r.epss * 100;
    const txt = pct >= 10 ? `${Math.round(pct)}%` : pct >= 1 ? `${pct.toFixed(1)}%` : 'under 1%';
    return el('span', {
      class: 'epss' + (r.epss >= 0.1 ? ' hot' : ''),
      title: `EPSS ${pct.toFixed(2)}%: estimated chance this is exploited in the next 30 days. ` +
        `Higher than ${Math.round((r.epss_pct || 0) * 100)}% of all scored CVEs. Source: FIRST.org, updated daily.`,
    }, `Exploit chance ${txt}`);
  }
  // "Named in 2 attack reports": shows only those attacks in the attack list.
  function attacksButton(r) {
    const n = (r.attacks || []).length;
    if (!n) return null;
    const b = el('button', { type: 'button', class: 'linkish', title: `Show the attack reports that name ${r.cve}` },
      `Named in ${plural(n, 'attack report', 'attack reports')}`);
    b.addEventListener('click', () => showCveAttacks(r.cve));
    return b;
  }
  // "In the news": headlines that name this CVE (by number, or found in the story by the AI step), newest first.
  // A flaw's nickname ("NemesIIS") is only in these headlines, so they are searched too.
  function newsLine(r) {
    const items = (r.news || []).filter((n) => safeUrl(n.u));
    if (!items.length) return null;
    return el('div', { class: 'news' }, el('b', {}, 'In the news'),
      el('ul', {}, ...items.slice(0, 3).map((n) => el('li', {}, ext(safeUrl(n.u), n.t), el('span', { class: 'meta' }, ` ${n.s}`)))));
  }
  const newsHas = (r, q) => (r.news || []).some((n) => (n.t || '').toLowerCase().includes(q));

  function showCveAttacks(cve) {
    state.cve = cve;
    state.atkShown = STEP;
    renderFilters();
    renderAttacks();
    $('attack-panel').scrollIntoView({ block: 'start' });
  }

  // ---- exploited vulnerabilities -------------------------------------------
  function kevFiltersOn() { return $('q').value.trim() !== '' || $('ransom').checked || $('watch-only').checked; }

  // The full catalogue (~1.4 MB) is loaded only when the reader searches or filters.
  function ensureAll() {
    if (state.all || state.allLoading) return state.allLoading;
    state.allLoading = getJSON('kev').then((k) => { state.all = k.rows || []; }).catch(() => { state.all = null; })
      .finally(() => { state.allLoading = null; renderKev(); });
    return state.allLoading;
  }

  function kevRows() {
    const q = $('q').value.trim().toLowerCase();
    let rows = state.recent;
    if (kevFiltersOn()) {
      if (!state.all) { ensureAll(); }
      rows = state.all || state.recent;
    }
    return rows.filter((r) =>
      (!state.day || r.added === state.day) &&
      (!$('ransom').checked || r.ransomware) &&
      (!$('watch-only').checked || watched(r.vendor, r.product)) &&
      (!q || r.cve.toLowerCase().includes(q) || r.vendor.toLowerCase().includes(q) ||
        r.product.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || newsHas(r, q)));
  }

  function renderKev() {
    if (!state.dash) return;
    const rows = kevRows();
    const today = state.dash.today;
    const list = $('kev-list');
    list.replaceChildren();
    for (const r of rows.slice(0, state.kevShown)) list.append(kevItem(r, today));
    if (!rows.length) {
      list.append(el('li', { class: 'empty' }, state.allLoading ? 'Searching all entries…'
        : state.day ? `CISA added none on ${fmtDate(state.day)}.` : 'No matching vulnerabilities.'));
    }
    const total = kevFiltersOn() && state.all ? state.all.length : (state.dash.kev_total || state.recent.length);
    $('kev-count').textContent = rows.length
      ? `${Math.min(state.kevShown, rows.length)} of ${rows.length}${kevFiltersOn() ? ' matching' : ' recent'} shown. ${total.toLocaleString()} entries in the catalogue.`
      : '';
    $('more').hidden = rows.length <= state.kevShown;
  }

  function kevItem(r, today) {
    const late = r.due && today && r.due < today;
    const isWatched = watched(r.vendor, r.product);
    const advisory = (r.refs || []).map(safeUrl).find(Boolean);
    const nvd = safeUrl(r.url);
    const open = state.open.has(r.cve);
    const tags = el('span', { class: 'tags' },
      r.ransomware ? el('span', { class: 'badge ransom' }, 'Ransomware') : null,
      isWatched ? el('span', { class: 'badge watch' }, 'Watched') : null,
      state.stories.stories[r.cve] ? el('a', { class: 'badge explain', href: storyUrl(r.cve), title: 'How this attack works (AI-written, not reviewed)' }, 'Explainer') : null);
    const rail = late ? ' rail-danger' : r.ransomware ? ' rail-warn' : '';
    const head = el('div', { class: 'item toggle' + (isWatched ? ' watched' : '') + rail, tabindex: '0', role: 'button', 'aria-expanded': open ? 'true' : 'false' },
      el('div', { class: 'when' }, el('b', {}, fmtDate(r.added, false)), r.added.slice(0, 4)),
      el('div', { class: 'item-main' },
        el('div', { class: 'item-top' }, el('span', { class: 'cve' }, r.cve), tags),
        el('div', { class: 'who' }, `${r.vendor} ${r.product}`),
        el('div', { class: 'what' }, r.name),
        el('div', { class: 'links' },
          advisory ? ext(advisory, `Vendor advisory (${host(advisory)})`) : null,
          nvd ? ext(nvd, 'NVD') : null,
          epssTag(r),
          attacksButton(r),
          el('span', { class: 'meta' + (late ? ' late' : '') }, r.due ? `${late ? 'Past fix-by date' : 'Fix by'} ${fmtDate(r.due)}` : '')),
        newsLine(r)));
    const detail = el('div', { class: 'detail', hidden: !open },
      r.desc ? el('p', {}, el('b', {}, 'What it is: '), r.desc) : null,
      r.action ? el('p', {}, el('b', {}, 'Required action: '), r.action) : null,
      refLinks(r.refs),
      storyLine(r.cve));
    const toggle = (e) => {
      if (e.target.closest('a, button')) return;
      const now = !state.open.has(r.cve);
      if (now) state.open.add(r.cve); else state.open.delete(r.cve);
      head.setAttribute('aria-expanded', now ? 'true' : 'false');
      detail.hidden = !now;
    };
    head.addEventListener('click', toggle);
    head.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === head) { e.preventDefault(); toggle(e); } });
    return el('li', {}, head, detail);
  }

  function refLinks(refs) {
    const urls = (refs || []).map(safeUrl).filter(Boolean);
    if (!urls.length) return null;
    const p = el('p', { class: 'links' }, el('b', {}, 'Advisories and references:'));
    for (const u of urls) p.append(ext(u, host(u)));
    return p;
  }

  // ---- newly published CVEs (NVD) -------------------------------------------
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, none: 0 };
  // dashboard.json has the newest 200 of every severity; cves.json (every High and Critical CVE in the last
  // 30 days) is loaded only when the reader searches, picks a day or pages past what the first file holds.
  function ensureCves() {
    if (state.cvesAll || state.cvesLoading) return state.cvesLoading;
    state.cvesLoading = getJSON('cves').then((j) => { state.cvesAll = (j.rows || []).map(cveFill); }).catch(() => { state.cvesAll = []; })
      .finally(() => { state.cvesLoading = null; renderCves(); });
    return state.cvesLoading;
  }
  // Rows in cves.json leave out what can be rebuilt from the CVE ID and time.
  const cveFill = (r) => Object.assign(r, { date: r.date || r.at.slice(0, 10), url: r.url || `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(r.cve)}` });
  function cveRows() {
    const q = $('cq').value.trim().toLowerCase();
    const min = SEV_RANK[state.csev] || 0;
    const pick = (rows) => rows.filter((r) =>
      (!min || (SEV_RANK[r.sev] || 0) >= min) &&
      (!state.day || r.date === state.day) &&
      (!q || r.cve.toLowerCase().includes(q) || (r.vendor || '').toLowerCase().includes(q) ||
        (r.product || '').toLowerCase().includes(q) || (r.desc || '').toLowerCase().includes(q) || newsHas(r, q)));
    let rows = pick(state.cves);
    if (q || state.day || state.csort === 'epss' || rows.length < state.cveShown) {
      if (!state.cvesAll) ensureCves();
      else {
        const seen = new Map(state.cves.map((r) => [r.cve, r]));
        for (const r of state.cvesAll) if (!seen.has(r.cve)) seen.set(r.cve, r);
        rows = pick([...seen.values()]).sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0));
      }
    }
    // Highest exploit chance first; newest first among equals (and for CVEs not scored yet, which go last).
    if (state.csort === 'epss') rows = [...rows].sort((a, b) => (b.epss ?? -1) - (a.epss ?? -1) || (a.at < b.at ? 1 : -1));
    return rows;
  }
  function cveItem(r) {
    const isWatched = watched(r.vendor, r.product, r.desc);
    const advisory = safeUrl(r.ref);
    const nvd = safeUrl(r.url);
    const sev = r.sev ? r.sev.charAt(0).toUpperCase() + r.sev.slice(1) : null;
    const rail = r.sev === 'critical' ? ' rail-danger' : r.sev === 'high' ? ' rail-warn' : '';
    return el('li', {}, el('div', { class: 'item' + (isWatched ? ' watched' : '') + rail },
      el('div', { class: 'when' }, el('b', {}, fmtDate(r.date, false)), r.at.slice(11, 16) + ' UTC'),
      el('div', { class: 'item-main' },
        el('div', { class: 'item-top' }, nvd ? ext(nvd, r.cve, 'cve') : el('span', { class: 'cve' }, r.cve),
          el('span', { class: 'tags' },
            sev ? el('span', { class: 'badge sev ' + r.sev, title: 'CVSS base score' }, `${sev} ${r.score != null ? r.score.toFixed(1) : ''}`.trim())
              : el('span', { class: 'badge sev low', title: 'NVD has not scored it yet' }, 'Not scored yet'),
            r.kev ? el('span', { class: 'badge kev', title: 'Also in the CISA list of exploited vulnerabilities' }, 'Exploited') : null,
            isWatched ? el('span', { class: 'badge watch' }, 'Watched') : null)),
        (r.vendor || r.product) ? el('div', { class: 'who' }, [r.vendor, r.product].filter(Boolean).join(' ')) : null,
        el('div', { class: 'what clamp' }, r.desc || 'No description yet.'),
        el('div', { class: 'links' },
          advisory ? ext(advisory, `Advisory (${host(advisory)})`) : null,
          nvd ? ext(nvd, 'NVD') : null,
          epssTag(r),
          attacksButton(r),
          r.cwe ? el('span', { class: 'meta' }, r.cwe) : null),
        newsLine(r))));
  }
  function renderCves() {
    const d = state.dash;
    if (!d) return;
    const list = $('cve-list');
    list.replaceChildren();
    if (!d.sections || !d.sections.cves) {
      list.append(el('li', { class: 'empty' }, 'No CVEs imported from NVD yet. The collector loads them on its next run.'));
      $('cve-count').textContent = '';
      $('cmore').hidden = true;
      return;
    }
    const rows = cveRows();
    for (const r of rows.slice(0, state.cveShown)) list.append(cveItem(r));
    if (!rows.length) {
      list.append(el('li', { class: 'empty' }, state.cvesLoading ? 'Searching the last 30 days…'
        : state.day ? `None published on ${fmtDate(state.day)} at this severity.` : 'No matching CVEs.'));
    }
    // Until the 30-day file is loaded, the list holds only the newest 200; say so, and let "more" load the rest.
    const partial = !state.cvesAll;
    const scope = state.cvesAll && state.csev === '' ? ' Older Medium and Low CVEs are not kept for search; the newest 200 of every severity are.' : '';
    $('cve-count').textContent = rows.length
      ? `${Math.min(state.cveShown, rows.length)} of ${rows.length.toLocaleString()} shown${partial ? ' from the newest 200 published' : ''}.${scope}`
      : scope.trim();
    $('cmore').hidden = !partial && rows.length <= state.cveShown;
    const c = (d.cve_counts || {})[String(state.win)];
    $('cve-hint').textContent = c
      ? `NVD published ${c.total.toLocaleString()} in the ${winLabel(state.win)}: ${c.critical.toLocaleString()} critical, ${c.high.toLocaleString()} high. ${state.csort === 'epss' ? 'Highest exploit chance (EPSS) first.' : 'Newest first.'}`
      : 'Newest first, from the National Vulnerability Database (NVD).';
  }

  // ---- company news (layoffs, mergers, leadership) ----------------------------
  const KIND_LABEL = { layoffs: 'Layoffs', merger: 'Merger or acquisition', leadership: 'Leadership change' };
  const GROUP_LABEL = { security: 'Security vendor', big_tech: 'Big tech', it_services: 'IT services', india: 'Indian company' };
  const groupText = (e) => (GROUP_LABEL[e.group] || '') + (e.country === 'IN' && e.group !== 'india' ? ', India' : '');
  function companyRows() {
    const q = $('coq').value.trim().toLowerCase();
    return ((state.dash && state.dash.company_events) || []).filter((e) =>
      (!state.ckind || e.kind === state.ckind) && (!state.cgroup || (state.cgroup === 'india' ? e.country === 'IN' : e.group === state.cgroup)) &&
      (!q || e.company.toLowerCase().includes(q) || (e.summary || '').toLowerCase().includes(q)));
  }
  function renderCompany() {
    const d = state.dash;
    if (!d) return;
    const all = d.company_events || [];
    const rows = companyRows();
    const list = $('company-list');
    list.replaceChildren();
    for (const e of rows.slice(0, state.coShown)) {
      const links = (e.sources || []).map((s) => { const u = safeUrl(s.url); return u ? ext(u, s.name) : null; });
      list.append(el('li', {}, el('div', { class: 'item' + (watched(e.company) ? ' watched' : '') },
        el('div', { class: 'when' }, el('b', {}, fmtDate(e.date, false)), e.date.slice(0, 4)),
        el('div', { class: 'item-main' },
          el('div', { class: 'item-top' }, el('span', { class: 'who' }, e.company),
            el('span', { class: 'badge kind-' + e.kind }, KIND_LABEL[e.kind] || e.kind),
            e.official ? el('span', { class: 'badge confirmed', title: 'The company filed this with the US SEC' }, 'Official filing') : null),
          el('div', { class: 'meta' }, groupText(e)),
          el('div', { class: 'what' }, e.summary),
          el('div', { class: 'links' }, ...links),
          el('div', { class: 'why' }, e.ai
            ? `Written by an AI model from ${e.official ? 'the news story; the SEC filing is linked too' : 'the news story; not reviewed by a person'}.`
            : 'From the SEC filing list only (form and item number). Open the filing for names and details.')))));
    }
    if (!rows.length) {
      list.append(el('li', { class: 'empty' }, all.length ? 'Nothing matches these filters.'
        : 'No company news collected yet. SEC filings and matching news are checked on each collector run.'));
    }
    const n = (k) => all.filter((e) => e.kind === k).length;
    $('company-hint').textContent = `Last 90 days: ${plural(n('layoffs'), 'layoff report', 'layoff reports')}, ` +
      `${plural(n('merger'), 'merger or acquisition', 'mergers and acquisitions')}, ${plural(n('leadership'), 'leadership change', 'leadership changes')}. ` +
      'Security vendors, big tech, IT services firms and major Indian companies. Newest first.';
    $('company-count').textContent = rows.length ? `${Math.min(state.coShown, rows.length)} of ${rows.length} shown` : '';
    $('comore').hidden = rows.length <= state.coShown;
  }
  // ---- highlights: the last 24 hours -----------------------------------------------
  // Three kinds, each already in the owner's priority order (Accenture first; company news then security vendors,
  // IT services, big tech, Indian companies). "Hide" folds the band until something new arrives.
  const HL_SHOW = 3;
  function agoText(iso) {
    const mins = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
    if (mins < 60) return `${mins || 1} min ago`;
    const h = Math.round(mins / 60);
    return `${h} h ago`;
  }
  const isNew = (iso) => Date.now() - new Date(iso).getTime() < 2 * 3600000;
  function hlItem(e, title, extra, links) {
    return el('li', { class: 'hl-item' + (e.first ? ' first' : '') },
      el('div', { class: 'hl-top' },
        isNew(e.at) ? el('span', { class: 'badge hl-new' }, 'New') : null,
        el('b', { class: 'hl-what' }, title),
        ...extra,
        el('span', { class: 'hl-age', title: new Date(e.at).toLocaleString() }, agoText(e.at))),
      e.text ? el('p', { class: 'hl-text' }, e.text) : null,
      el('div', { class: 'hl-links' }, ...links));
  }
  function hlMore(n, label, go) {
    if (n <= HL_SHOW) return null;
    const b = el('button', { type: 'button', class: 'linkish' }, `${n - HL_SHOW} more ${label}`);
    b.addEventListener('click', go);
    return el('li', { class: 'hl-more' }, b);
  }
  // The newest news story naming the CVE, so the nickname in the title has its source one click away.
  const hlStory = (e) => (e.story && safeUrl(e.story.u) ? ext(safeUrl(e.story.u), e.story.s) : null);
  const goPanel = (id) => () => { setView('threats'); $(id).scrollIntoView({ behavior: 'smooth', block: 'start' }); };
  function renderHighlights() {
    const h = state.dash && state.dash.highlights;
    const box = $('highlights');
    if (!h) { box.hidden = true; return; }
    const c = h.counts || {};
    const total = (c.exploited || 0) + (c.cves || 0) + (c.company || 0);
    box.hidden = total === 0;
    if (!total) return;
    const fill = (id, rows, make, more) => {
      const list = $(id);
      list.replaceChildren(...(rows.length ? rows.slice(0, HL_SHOW).map(make) : [el('li', { class: 'empty' }, 'Nothing new.')]));
      const m = more();
      if (m) list.append(m);
    };
    fill('hl-exploited', h.exploited || [], (e) => hlItem(e, e.title,
      e.ransomware ? [el('span', { class: 'badge ransom', title: 'CISA: known to be used in ransomware campaigns' }, 'Ransomware')] : [],
      [ext(e.url, e.cve), hlStory(e)]), () => hlMore(c.exploited, 'newly exploited', goPanel('kev-panel')));
    fill('hl-cves', h.cves || [], (e) => hlItem(e, e.title,
      [el('span', { class: 'badge sev critical', title: 'CVSS base score' }, `Critical ${Number(e.score).toFixed(1)}`)],
      [ext(e.url, e.cve), hlStory(e), safeUrl(e.fix_url) ? ext(e.fix_url, e.fix === 'patch' ? 'Patch' : 'Vendor advisory') : null, e.epss != null ? epssTag(e) : null]),
      () => hlMore(c.cves, 'critical CVEs', goPanel('cve-panel')));
    fill('hl-company', h.company || [], (e) => hlItem(e, e.company,
      [el('span', { class: 'badge kind-' + e.kind }, KIND_LABEL[e.kind] || e.kind)],
      [safeUrl(e.url) ? ext(e.url, e.source) : null]),
      () => hlMore(c.company, 'company stories', () => setView('company', true)));
    $('hl-hint').textContent = [
      `${c.exploited || 0} newly exploited`, `${c.cves || 0} critical with a vendor fix`,
      plural(c.company || 0, 'company story', 'company stories'),
    ].join(', ') + '.';
    // Folded by the reader? Stay folded only while the items are the same ones they folded.
    const sig = [...(h.exploited || []).map((e) => e.cve), ...(h.cves || []).map((e) => e.cve), ...(h.company || []).map((e) => e.company + e.at)].join('|');
    const folded = store.get('tw.hl.folded') === sig;
    box.classList.toggle('folded', folded);
    $('hl-toggle').textContent = folded ? 'Show' : 'Hide';
    $('hl-toggle').setAttribute('aria-expanded', folded ? 'false' : 'true');
    box.dataset.sig = sig;
  }

  // ---- attack-chain map ---------------------------------------------------------
  // The lanes and tags are server-derived facts (placement from CWE class + platform; tags from the KEV entry).
  // Only the numbered example path is AI-written, and it is fenced with a label. Everything here is CSP-safe: no
  // inline styles, classes only.
  function renderChain() {
    const c = state.dash && state.dash.chain;
    const panel = $('chain-panel');
    if (!c || !c.lanes || !Array.isArray(c.layers)) { panel.hidden = true; return; }
    panel.hidden = false;

    const steps = (c.path && Array.isArray(c.path.steps)) ? c.path.steps : [];
    const pos = new Map(steps.map((s, i) => [s.cve, i]));
    const layerLabel = (id) => (c.layers.find((l) => l.id === id) || {}).label || id;

    const box = $('chain-lanes');
    box.replaceChildren();
    for (const layer of c.layers) {
      const nodes = c.lanes[layer.id] || [];
      const body = el('div', { class: 'cl-body' });
      if (!nodes.length) {
        body.append(el('p', { class: 'cl-empty' }, 'None right now.'));
      } else {
        for (const n of nodes) {
          const onPath = pos.has(n.cve);
          const hasStory = !!state.stories.stories[n.cve];
          const href = hasStory ? storyUrl(n.cve) : (safeUrl(n.url) || n.url);
          body.append(el('a', {
            class: 'cl-node' + (onPath ? ' on-path' : ''), href,
            target: hasStory ? null : '_blank', rel: hasStory ? null : 'noopener noreferrer',
          },
            onPath ? el('span', { class: 'cl-badge' }, String(pos.get(n.cve) + 1)) : null,
            el('span', { class: 'cl-cve' }, n.cve),
            el('span', { class: 'cl-name' }, n.name),
            el('span', { class: 'cl-cls' }, n.cls),
            el('div', { class: 'cl-tags' }, ...(n.tags || []).map((t) => el('span', { class: 'ctag ctag-' + t.kind }, t.label)))));
        }
      }
      box.append(el('div', { class: 'cl-lane' },
        el('div', { class: 'cl-head' }, el('h3', {}, layer.label), el('p', {}, layer.blurb)),
        body));
    }

    const pathBox = $('chain-path');
    if (steps.length) {
      const hops = el('div', { class: 'cp-hops' });
      steps.forEach((s, i) => {
        if (i) hops.append(el('span', { class: 'cp-arrow', 'aria-hidden': 'true' }, '→'));
        hops.append(el('div', { class: 'cp-hop' },
          el('div', { class: 'cp-top' }, el('span', { class: 'cp-n' }, String(i + 1)), el('span', { class: 'cp-layer' }, layerLabel(s.layer))),
          el('div', { class: 'cp-cve' }, s.cve),
          el('div', { class: 'cp-name' }, s.full_name),
          el('p', { class: 'cp-why' }, s.why)));
      });
      pathBox.replaceChildren(
        el('div', { class: 'cp-banner' },
          el('b', {}, 'AI-suggested · illustrative'),
          ` — built by ${c.path.model || 'a local model'} from the real CVEs above. Not an observed attack, and not a claim that these CVEs were chained together or that any organisation was breached.`),
        el('h3', { class: 'cp-title' }, c.path.title || 'Example path across the layers'),
        c.path.summary ? el('p', { class: 'cp-summary' }, c.path.summary) : null,
        hops);
      pathBox.hidden = false;
    } else {
      pathBox.replaceChildren();
      pathBox.hidden = true;
    }

    $('chain-hint').textContent = `Exploited vulnerabilities from the last ${c.window_days} days, placed by where each one bites in the attack chain. Click a CVE for its explainer or NVD entry.`;
    $('chain-foot').textContent = "Placement and tags are derived in code from each CVE's weakness type (CWE) and the CISA KEV entry — no model. Only the numbered example path is AI-written.";
  }

  // ---- detail columns -----------------------------------------------------------
  // The three big lists keep their own column; the smaller panels go under whichever column is shortest, so no
  // column ends far above the others. Column count follows the CSS breakpoints (3 / 2 / 1).
  const COL_FIXED = ['kev-panel', 'attack-panel', 'cve-panel'];
  const COL_FLOAT = ['certin-panel', 'gov-panel'];
  const mqTwo = window.matchMedia('(max-width: 1280px)');
  const mqOne = window.matchMedia('(max-width: 980px)');
  function layoutColumns() {
    if (state.view !== 'threats') return;                      // hidden panels have no height to compare
    const cols = [...document.querySelectorAll('.columns > .col')];
    const n = mqOne.matches ? 1 : mqTwo.matches ? 2 : 3;
    cols.forEach((c, i) => { c.hidden = i >= n; });
    if (n === 1) {
      for (const id of [...COL_FIXED, ...COL_FLOAT]) cols[0].append($(id));
      return;
    }
    const all = n === 3 ? COL_FIXED : COL_FIXED.slice(0, 2);
    all.forEach((id, i) => cols[i].append($(id)));
    const rest = n === 3 ? COL_FLOAT : [COL_FIXED[2], ...COL_FLOAT];
    const parked = rest.map((id) => $(id));
    const box = document.createDocumentFragment();
    for (const p of parked) box.append(p);                     // out of the columns while their heights are measured
    for (const p of parked) {
      const shortest = cols.slice(0, n).reduce((a, c) => (c.offsetHeight < a.offsetHeight ? c : a));
      shortest.append(p);
    }
  }
  let colTimer = 0;
  window.addEventListener('resize', () => { clearTimeout(colTimer); colTimer = setTimeout(layoutColumns, 150); });
  $('hl-toggle').addEventListener('click', () => {
    const box = $('highlights');
    store.set('tw.hl.folded', box.classList.contains('folded') ? '' : box.dataset.sig || '');
    renderHighlights();
  });

  function setView(v, focus) {
    state.view = v === 'company' ? 'company' : 'threats';
    for (const b of document.querySelectorAll('.tabs [role="tab"]')) {
      const on = b.dataset.view === state.view;
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    }
    $('view-threats').hidden = state.view !== 'threats';
    $('view-company').hidden = state.view !== 'company';
    $('window').hidden = state.view !== 'threats';            // the time window applies to the threats view only
    // The address says which tab is open, so a link to "#company" opens Company news.
    if (state.view === 'company' && location.hash !== '#company') history.replaceState(null, '', '#company');
    if (state.view === 'threats' && location.hash === '#company') history.replaceState(null, '', location.pathname + location.search);
    layoutColumns();
    if (world) sizeMapLabels();   // the map had no width while its tab was hidden
  }

  // ---- attack explainers ----------------------------------------------------
  const storyUrl = (cve) => `story.html?cve=${encodeURIComponent(cve)}`;
  const NOTE = ' The AI writes it from this CISA entry only, then code draws the poster and animation. Not reviewed by a person.';

  function storyLine(cve) {
    const ix = state.stories;
    const p = el('p', { class: 'st-line' }, el('b', {}, 'Attack explainer: '));
    if (ix.stories[cve]) {
      p.append(el('a', { href: storyUrl(cve) }, 'Open the explainer'), ' (AI-written from this CISA entry, not reviewed yet)');
      return p;
    }
    const q = ix.queue[cve];
    const msg = state.storyMsg[cve];
    if (q && q.status === 'running') {
      p.append(el('span', { class: 'st-busy' }, 'Building now. Usually under a minute; this page updates by itself.'));
    } else if (q && q.status === 'queued') {
      p.append(el('span', { class: 'st-busy' }, q.note === 'ai_unavailable'
        ? 'Queued. The AI model is not running right now, so it will be built at the next hourly collection.'
        : `Queued${q.ahead ? `, ${q.ahead} ahead of it` : ', next in line'}. This page updates by itself.`));
    } else if (!ix.on_demand) {
      p.append(CFG.static ? 'not built yet. New entries get one automatically; older ones are added in batches.' : 'none yet.');
    } else if (q && q.status === 'failed' && !q.retry) {
      p.append('the AI model could not build one for this entry.');
    } else {
      const btn = el('button', { type: 'button', class: 'ghost st-build' }, q && q.status === 'failed' ? 'Try again' : 'Build explainer');
      btn.addEventListener('click', () => requestStory(cve, btn));
      p.append(btn, el('span', { class: 'hint' }, q && q.status === 'failed' ? ' The last try failed.' : NOTE));
    }
    if (msg) p.append(el('span', { class: 'st-err', role: 'status' }, ' ' + msg));
    return p;
  }

  async function requestStory(cve, btn) {
    btn.disabled = true;
    btn.textContent = 'Sending…';
    delete state.storyMsg[cve];
    try {
      const r = await fetch(`${API}?r=story-build`, { method: 'POST', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ cve }) });
      let j = {};
      try { j = await r.json(); } catch { /* not JSON */ }
      if (!r.ok) state.storyMsg[cve] = j.error || `HTTP ${r.status}`;
    } catch {
      state.storyMsg[cve] = 'Could not reach the server.';
    }
    await refreshStories(true);
  }

  // Which CVEs have an explainer or are waiting. Polled only while something is waiting.
  let storyTimer = 0, storySeen = '';
  async function refreshStories(force) {
    clearTimeout(storyTimer);
    let changed = !!force;
    try {
      const r = await fetch(dataUrl('story-index'), { headers: { Accept: 'application/json' }, cache: 'no-cache' });
      if (r.ok) {
        const text = await r.text();
        if (text !== storySeen) {
          storySeen = text;
          state.stories = JSON.parse(text);
          changed = true;
        }
      }
    } catch { /* keep the last list */ }
    if (changed) renderKev();
    const waiting = Object.values(state.stories.queue || {}).some((q) => q.status === 'queued' || q.status === 'running');
    if (waiting) storyTimer = setTimeout(refreshStories, document.hidden ? 30000 : 5000);
  }

  // ---- attacks ---------------------------------------------------------------
  function attackRows() {
    const q = $('aq').value.trim().toLowerCase();
    return ((state.dash && state.dash.attacks) || []).filter((a) =>
      (state.cve ? (a.cves || []).includes(state.cve) : state.day ? a.date === state.day : inWindowTime(a.at)) &&
      (!state.astatus || a.status === state.astatus) &&
      (!state.industry || a.industry === state.industry) &&
      (!state.country || a.country === state.country) &&
      (!q || [a.victim, a.actor, a.type, a.industry, a.country, countryName(a.country), a.title, a.summary, ...(a.cves || [])]
        .some((v) => v && String(v).toLowerCase().includes(q))));
  }

  // A CVE links to its explainer when there is one, else to NVD.
  function cveLink(c) {
    return state.stories.stories[c] ? el('a', { class: 'cve', href: storyUrl(c) }, c)
      : ext(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c)}`, c, 'cve');
  }

  // Why the item has its label, in plain words: which outlet carried whose statement.
  function whyLabel(a, hasPage) {
    const src = a.sources || [];
    const by = (kind) => src.filter((x) => x.evidence === kind).map((x) => x.name);
    const list = (names) => [...new Set(names)].join(' and ');
    const who = a.victim || 'The victim';
    if (a.status === 'confirmed') {
      const v = by('victim_statement'), o = by('official_statement');
      const said = v.length ? `${who} itself stated it, as quoted by ${list(v)}` : o.length ? `an official body stated it, as quoted by ${list(o)}` : 'a statement by the victim or an official body was found in the source';
      return `Why confirmed: ${said}.` + (hasPage ? '' : ' The article did not link to the victim’s own notice, so there is no direct link.');
    }
    if (a.status === 'reported') return 'Why reported: news or researchers describe it, but no statement by the victim or an official body was found.';
    return 'Claimed only: so far only the attackers say it happened.';
  }

  function renderAttacks() {
    if (!state.dash) return;
    const rows = attackRows();
    const list = $('attack-list');
    list.replaceChildren();
    for (const a of rows.slice(0, state.atkShown)) {
      const where = [a.type, countryName(a.country), a.industry !== 'Unknown' ? a.industry : null].filter(Boolean).join(', ');
      const victimUrl = a.status === 'confirmed' && safeUrl(a.victim_url);
      const links = el('div', { class: 'links' },
        victimUrl ? ext(victimUrl, `${a.victim || 'Victim'}'s own page`, 'victim-link') : null,
        ...(a.sources || []).map((s) => { const u = safeUrl(s.url); return u ? ext(u, s.name) : el('span', { class: 'meta' }, s.name); }));
      list.append(el('li', {}, el('div', { class: 'item' },
        el('div', { class: 'when' }, el('b', {}, fmtDate(a.date, false)), a.date ? a.date.slice(0, 4) : ''),
        el('div', { class: 'item-main' },
          el('div', { class: 'item-top' }, el('span', { class: 'who' }, a.victim || 'Unnamed victim'), badge(a.status),
            a.outlets > 1 ? el('span', { class: 'meta' }, `${a.outlets} outlets`) : null),
          el('div', { class: 'meta' }, where + (a.actor ? `. Attributed to ${a.actor}` : '')),
          el('div', { class: 'what clamp' }, a.summary || a.title),
          a.cves && a.cves.length ? el('div', { class: 'links' }, ...a.cves.slice(0, 6).map((c) => ((a.kev_cves || []).includes(c)
            ? el('span', { class: 'cve-k' }, cveLink(c), el('span', { class: 'badge kev', title: 'CISA lists this as exploited' }, 'Exploited'))
            : cveLink(c)))) : null,
          el('div', { class: 'why' }, whyLabel(a, !!victimUrl)),
          links))));
    }
    if (!rows.length) {
      const any = (state.dash.attacks || []).length;
      list.append(el('li', { class: 'empty' }, !any ? 'No tagged attacks yet.'
        : state.day ? `No attacks reported on ${fmtDate(state.day)} match.` : `No matching attacks in the ${winLabel(state.win)}.`));
    }
    $('attacks-count').textContent = rows.length ? `${Math.min(state.atkShown, rows.length)} of ${rows.length} shown` : '';
    $('amore').hidden = rows.length <= state.atkShown;
  }

  // ---- rankings: click one to filter the attack list ------------------------
  function rankItem(dim, key, label, count, summary, max) {
    const fill = el('i', {});
    fill.style.width = (100 * count / max) + '%';
    const on = state[dim] === key;
    const b = el('button', { type: 'button', class: 'rank', 'aria-pressed': on ? 'true' : 'false', title: on ? 'Show all attacks again' : `Show only attacks on ${label}` },
      el('span', { class: 'k' }, label),
      el('span', { class: 'n' }, String(count), el('small', {}, count === 1 ? ' attack' : ' attacks')),
      el('span', { class: 'bar' }, fill),
      summary ? el('span', { class: 's' }, summary) : null);
    b.addEventListener('click', () => {
      state[dim] = on ? null : key;
      state.day = null;
      state.atkShown = STEP;
      renderRankings();
      renderFilters();
      renderAttacks();
      if (!on) $('attack-panel').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
    });
    return el('li', {}, b);
  }

  // ---- country map: attacked countries shaded by count; hover or focus shows the summary, click filters ----
  const SVGNS = 'http://www.w3.org/2000/svg';
  let world = null;                     // {w, h, d: {CC: path}} from world.json, loaded once
  let worldLoading = null;
  function loadWorld() {
    worldLoading ??= fetch('world.json')
      .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
      .then((j) => { world = j; renderRankings(); })
      .catch(() => { $('country-map').replaceChildren(el('p', { class: 'empty' }, 'The map could not be loaded.')); });
    return worldLoading;
  }
  function pickCountry(cc) {
    const on = state.country === cc;
    state.country = on ? null : cc;
    state.day = null;
    state.atkShown = STEP;
    renderRankings();
    renderFilters();
    renderAttacks();
    if (!on) $('attack-panel').scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  }
  function mapTip(r, x, y) {
    const tip = $('map-tip');
    const box = tip.parentElement.getBoundingClientRect();
    tip.replaceChildren(
      el('div', { class: 'mt-head' }, el('strong', {}, countryName(r.key)), el('span', {}, `${r.count} ${r.count === 1 ? 'attack' : 'attacks'}`)),
      r.summary ? el('p', {}, r.summary) : null,
      el('p', { class: 'mt-hint' }, state.country === r.key ? 'Click to show all attacks again' : 'Click to show only these attacks'));
    tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    let left = x - box.left - w / 2, top = y - box.top - h - 14;
    left = Math.max(8, Math.min(left, box.width - w - 8));
    if (top < 8) top = y - box.top + 18;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }
  const hideMapTip = () => { $('map-tip').hidden = true; };

  // Label spot: the centre of the country's largest outline (mainland US, not Alaska; mainland France, not Guiana).
  const labelSpots = new Map();
  function labelPoint(cc) {
    if (labelSpots.has(cc)) return labelSpots.get(cc);
    let best = null, bestArea = 0;
    for (const part of world.d[cc].split('M').filter(Boolean)) {
      const pts = part.replace(/Z/g, '').split('L').map((p) => p.split(',').map(Number));
      let a = 0, cx = 0, cy = 0;
      for (let i = 0; i < pts.length; i++) {
        const [x1, y1] = pts[i], [x2, y2] = pts[(i + 1) % pts.length];
        const f = x1 * y2 - x2 * y1;
        a += f; cx += (x1 + x2) * f; cy += (y1 + y2) * f;
      }
      if (Math.abs(a) > bestArea) {
        bestArea = Math.abs(a);
        best = [Math.round(cx / (3 * a)), Math.round(cy / (3 * a))];
      }
    }
    // Keep the label on the visible map (Russia's outline runs past the right edge).
    if (best) best = [Math.min(world.w - 12, Math.max(12, best[0])), Math.min(world.h - 8, Math.max(8, best[1]))];
    labelSpots.set(cc, best);
    return best;
  }
  // Same on-screen text size (about 12 px) whatever the map's width.
  function sizeMapLabels() {
    const svgEl = $('country-map').querySelector('svg');
    const g = svgEl && svgEl.querySelector('.map-n');
    if (!g || !svgEl.clientWidth) return;
    const fs = 12.5 * world.w / svgEl.clientWidth;          // font size in map units
    g.style.fontSize = fs.toFixed(1) + 'px';                // CSSOM, allowed by the CSP
    // Close neighbours (France, Switzerland, Germany...) would print on top of each other. Labels are placed
    // busiest first; one that would overlap moves down, then up, a line at a time. Still no room: it shows a dot,
    // and the number stays in the country's hover details.
    const placed = [];
    const hits = (x, y, w) => placed.some((b) => Math.abs(b.x - x) < (b.w + w) / 2 + fs * 0.15 && Math.abs(b.y - y) < fs * 1.05);
    for (const t of g.children) {
      const x = Number(t.dataset.x), y0 = Number(t.dataset.y);
      const w = fs * 0.62 * t.dataset.n.length;
      let y = null;
      for (const dy of [0, 1, -1, 2, -2]) {
        const yy = y0 + dy * fs * 1.1;
        if (yy > fs * 0.6 && yy < world.h - fs * 0.6 && !hits(x, yy, w)) { y = yy; break; }
      }
      t.textContent = y === null ? '·' : t.dataset.n;
      if (y === null) y = y0;
      t.setAttribute('y', y.toFixed(1));
      placed.push({ x, y, w: t.textContent === '·' ? fs * 0.4 : w });
    }
  }
  addEventListener('resize', () => { if (world) sizeMapLabels(); }, { passive: true });

  function renderMap(list) {
    const box = $('country-map');
    const extra = $('country-extra');
    if (!world) { loadWorld(); return; }
    const byCc = new Map(list.map((r) => [r.key, r]));
    const max = Math.max(1, ...list.map((r) => r.count));
    const s = document.createElementNS(SVGNS, 'svg');
    s.setAttribute('viewBox', `0 0 ${world.w} ${world.h}`);
    s.setAttribute('role', 'group');
    s.setAttribute('aria-label', list.length
      ? 'World map of attacks by victim country: ' + list.map((r) => `${countryName(r.key)} ${r.count}`).join(', ')
      : 'World map, no attacks by country in this window');
    const hot = [];
    for (const [cc, d] of Object.entries(world.d)) {
      const p = document.createElementNS(SVGNS, 'path');
      p.setAttribute('d', d);
      const r = byCc.get(cc);
      if (!r) { p.setAttribute('class', 'land'); s.append(p); continue; }
      // Log scale so one very busy country does not wash out the rest.
      const level = 0.28 + 0.72 * Math.log(1 + r.count) / Math.log(1 + max);
      p.setAttribute('class', 'land hit' + (state.country === cc ? ' picked' : ''));
      p.style.setProperty('--lv', level.toFixed(2));
      p.setAttribute('tabindex', '0');
      p.setAttribute('role', 'button');
      p.setAttribute('aria-pressed', state.country === cc ? 'true' : 'false');
      p.setAttribute('aria-label', `${countryName(cc)}: ${r.count} ${r.count === 1 ? 'attack' : 'attacks'}`);
      p.addEventListener('mousemove', (e) => mapTip(r, e.clientX, e.clientY));
      p.addEventListener('mouseleave', hideMapTip);
      p.addEventListener('focus', () => { const b = p.getBoundingClientRect(); mapTip(r, b.left + b.width / 2, b.top); });
      p.addEventListener('blur', hideMapTip);
      p.addEventListener('click', () => pickCountry(cc));
      p.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickCountry(cc); } });
      hot.push(p);
    }
    s.append(...hot);                   // attacked countries drawn last, so their outline sits on top
    // The count, written on each attacked country (on its largest piece of land). Labels never take the pointer,
    // so hovering a number still shows that country's details.
    const labels = document.createElementNS(SVGNS, 'g');
    labels.setAttribute('class', 'map-n');
    labels.setAttribute('aria-hidden', 'true');
    for (const r of list) {
      const at = world.d[r.key] && labelPoint(r.key);
      if (!at) continue;
      const t = document.createElementNS(SVGNS, 'text');
      t.setAttribute('x', at[0]);
      t.setAttribute('y', at[1]);
      t.dataset.x = at[0];
      t.dataset.y = at[1];
      t.dataset.n = String(r.count);
      t.textContent = String(r.count);
      labels.append(t);
    }
    s.append(labels);
    box.replaceChildren(s);
    sizeMapLabels();
    hideMapTip();

    // Countries too small for this map (Singapore, Hong Kong, ...) and attacks with no country, as buttons underneath.
    const off = list.filter((r) => !world.d[r.key]);
    extra.replaceChildren();
    if (off.length) {
      extra.append('Not on the map: ');
      off.forEach((r, i) => {
        const b = el('button', { type: 'button', class: 'linkish', 'aria-pressed': state.country === r.key ? 'true' : 'false' },
          `${countryName(r.key) || 'Unknown'} (${r.count})`);
        b.addEventListener('click', () => pickCountry(r.key));
        extra.append(i ? ', ' : '', b);
      });
    }
    extra.hidden = !off.length;
    if (!list.length) {
      extra.replaceChildren(`No attacks by country in the ${winLabel(state.win)}.`);
      extra.hidden = false;
    }
  }

  function renderRankings() {
    const d = state.dash;
    const rk = (d.rankings && d.rankings[String(state.win)]) || { industry: [], country: [] };
    const fill = (id, dim, list, label) => {
      const ol = $(id);
      ol.replaceChildren();
      for (const r of list.slice(0, 6)) ol.append(rankItem(dim, r.key, label(r.key), r.count, r.summary, list[0].count));
      if (!list.length) ol.append(el('li', { class: 'empty' }, `No ranked attacks in the ${winLabel(state.win)}.`));
    };
    fill('industry-list', 'industry', rk.industry || [], (k) => k);
    renderMap(rk.country || []);
    const when = rk.day ? `, ranked ${fmtDate(rk.day)}` : '';
    $('industry-hint').textContent = `Cyberattacks in the ${winLabel(state.win)}${when}. Click one to filter the attacks.`;
    $('country-hint').textContent = `By victim country, ${winLabel(state.win)}. Stronger colour means more attacks. Point at a country for details; click it to filter the attacks.`;

    for (const [id, list] of [['announce-list', d.announcements || []], ['physical-list', d.physical || []]]) {
      const ul = $(id);
      ul.replaceChildren();
      for (const e of list.filter((x) => inWindowTime(x.at)).slice(0, 8)) {
        const first = (e.sources || [])[0];
        const u = first && safeUrl(first.url);
        ul.append(el('li', {},
          el('div', { class: 'line' }, el('span', { class: 'when' }, fmtDate(e.date)), badge(e.status),
            el('strong', {}, countryName(e.country) || 'International'), u ? ext(u, first.name) : null),
          el('div', { class: 'what' }, e.summary || e.title)));
      }
      if (!ul.children.length) ul.append(el('li', { class: 'empty' }, `None in the ${winLabel(state.win)}.`));
    }
  }

  // ---- CERT-In ------------------------------------------------------------
  function renderCertIn() {
    const all = (state.dash && state.dash.cert_in) || [];
    const notes = all.filter((n) => inWindowDate(n.issued));
    const list = $('certin-list');
    list.replaceChildren();
    for (const n of notes.slice(0, 8)) {
      const u = safeUrl(n.url);
      const sev = (n.severity || '').toLowerCase();
      const cves = n.cves || [];
      list.append(el('li', {}, el('div', { class: 'item' + (watched(n.product, n.title) ? ' watched' : '') },
        el('div', { class: 'when' }, el('b', {}, fmtDate(n.issued, false))),
        el('div', { class: 'item-main' },
          el('div', { class: 'item-top' }, u ? ext(u, n.id, 'cve') : el('span', { class: 'cve' }, n.id),
            n.severity ? el('span', { class: 'badge sev ' + sev }, n.severity.charAt(0) + n.severity.slice(1).toLowerCase()) : null),
          el('div', { class: 'what' }, n.title),
          cves.length ? el('div', { class: 'links' }, ...cves.slice(0, 3).map(cveLink),
            cves.length > 3 ? el('span', { class: 'meta' }, `and ${cves.length - 3} more`) : null) : null))));
    }
    if (!notes.length) list.append(el('li', { class: 'empty' }, all.length ? `No CERT-In notes in the ${winLabel(state.win)}.` : 'No CERT-In notes imported yet.'));
    $('certin-count').textContent = `${plural(notes.length, 'note', 'notes')} from cert-in.org.in, ${winLabel(state.win)}` +
      (notes.length > 8 ? '. Newest 8 shown.' : '');
  }

  // ---- vendor strip: one bar per vendor, count on top, drifting left to right; hover or focus stops it ----
  function renderVendors(list) {
    const box = $('vendor-strip');
    const track = $('vendor-track');
    track.replaceChildren();
    box.hidden = !list.length;
    if (!list.length) return;
    const max = list[0].count;
    const item = (v, copy) => {
      const bar = el('span', { class: 'vm-bar' });
      bar.style.height = Math.round(10 + 62 * v.count / max) + 'px';
      const b = el('button', { type: 'button', class: 'vm-item', title: `${v.vendor}: ${v.count} exploited. Search the vulnerability list` },
        el('span', { class: 'vm-n' }, String(v.count)), bar, el('span', { class: 'vm-name' }, v.vendor));
      if (copy) b.tabIndex = -1;
      b.addEventListener('click', () => {
        setView('threats');
        $('q').value = v.vendor;
        state.kevShown = STEP;
        renderKev();
        $('kev-panel').scrollIntoView({ block: 'start' });
        $('q').focus({ preventScroll: true });
      });
      return el('li', copy ? { 'aria-hidden': 'true' } : {}, b);
    };
    // Two copies side by side so the loop has no seam; the second is hidden from screen readers and the Tab key.
    track.append(...list.map((v) => item(v, false)), ...list.map((v) => item(v, true)));
    track.style.setProperty('--dur', `${Math.max(20, list.length * 3)}s`);
  }

  // ---- CSV export (what the list currently shows, all pages) ---------------
  function csvCell(v) {
    let s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;          // spreadsheet formula injection
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }
  function download(name, header, rows) {
    const text = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob(['﻿' + text], { type: 'text/csv;charset=utf-8' }));
    const a = el('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
  const stamp = () => (state.dash ? state.dash.today : new Date().toISOString().slice(0, 10));

  // ---- window, theme, boot -----------------------------------------------------
  function setWindow(w) {
    state.win = w;
    store.set('tw.window', String(w));
    for (const b of $('window').querySelectorAll('button')) b.setAttribute('aria-checked', Number(b.dataset.win) === w ? 'true' : 'false');
    state.atkShown = STEP;
    renderLede();
    renderAttacks();
    renderRankings();
    renderCertIn();
    renderCves();
    renderCompany();
    layoutColumns();
  }

  function setTheme(t) {
    document.documentElement.dataset.theme = t;
    store.set('tw.theme', t);
    $('theme').setAttribute('aria-label', t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  }

  // Arrow keys move between options in a segmented control, like native radio buttons.
  function segKeys(group, pick) {
    group.addEventListener('keydown', (e) => {
      const btns = [...group.querySelectorAll('button')];
      const i = btns.indexOf(document.activeElement);
      const d = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[e.key];
      if (i < 0 || !d) return;
      e.preventDefault();
      const n = btns[(i + d + btns.length) % btns.length];
      n.focus();
      pick(n);
    });
  }

  function wire() {
    const wb = (b) => setWindow(Number(b.dataset.win));
    $('window').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) wb(b); });
    segKeys($('window'), wb);
    const sb = (b) => {
      state.astatus = b.dataset.v;
      for (const x of $('astatus').querySelectorAll('button')) x.setAttribute('aria-checked', x === b ? 'true' : 'false');
      state.atkShown = STEP;
      renderAttacks();
    };
    $('astatus').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) sb(b); });
    segKeys($('astatus'), sb);
    const cb = (b) => {
      state.csev = b.dataset.v;
      store.set('tw.csev', state.csev);
      for (const x of $('csev').querySelectorAll('button')) x.setAttribute('aria-checked', x === b ? 'true' : 'false');
      state.cveShown = STEP;
      renderCves();
    };
    $('csev').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) cb(b); });
    segKeys($('csev'), cb);
    const savedSev = store.get('tw.csev');
    if (savedSev != null) {
      const b = $('csev').querySelector(`button[data-v="${['critical', 'high', ''].includes(savedSev) ? savedSev : 'high'}"]`);
      state.csev = b.dataset.v;
      for (const x of $('csev').querySelectorAll('button')) x.setAttribute('aria-checked', x === b ? 'true' : 'false');
    }
    const tabs = document.querySelector('.tabs');
    tabs.addEventListener('click', (e) => { const b = e.target.closest('[role="tab"]'); if (b) setView(b.dataset.view); });
    tabs.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      setView(state.view === 'threats' ? 'company' : 'threats', true);
    });
    addEventListener('hashchange', () => setView(location.hash === '#company' ? 'company' : 'threats'));
    for (const [id, key] of [['ckind', 'ckind'], ['cgroup', 'cgroup']]) {
      const pick = (b) => {
        state[key] = b.dataset.v;
        for (const x of $(id).querySelectorAll('button')) x.setAttribute('aria-checked', x === b ? 'true' : 'false');
        state.coShown = STEP;
        renderCompany();
      };
      $(id).addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) pick(b); });
      segKeys($(id), pick);
    }
    let cot;
    $('coq').addEventListener('input', () => { clearTimeout(cot); cot = setTimeout(() => { state.coShown = STEP; renderCompany(); }, 150); });
    $('comore').addEventListener('click', () => { state.coShown += STEP; renderCompany(); });
    $('company-csv').addEventListener('click', () => {
      download(`threat-watch-company-news-${stamp()}.csv`, ['Date', 'Company', 'Kind', 'Company type', 'Summary', 'Official filing', 'Sources'],
        companyRows().map((e) => [e.date, e.company, KIND_LABEL[e.kind] || e.kind, groupText(e) || e.group, e.summary,
          e.official ? 'yes' : '', (e.sources || []).map((s) => s.url).join(' ')]));
    });
    const sortB = (b) => {
      state.csort = b.dataset.v;
      for (const x of $('csort').querySelectorAll('button')) x.setAttribute('aria-checked', x === b ? 'true' : 'false');
      state.cveShown = STEP;
      renderCves();
    };
    $('csort').addEventListener('click', (e) => { const b = e.target.closest('button'); if (b) sortB(b); });
    segKeys($('csort'), sortB);
    let ct;
    $('cq').addEventListener('input', () => { clearTimeout(ct); ct = setTimeout(() => { state.cveShown = STEP; renderCves(); }, 150); });
    $('cmore').addEventListener('click', () => { state.cveShown += STEP; renderCves(); });
    $('cve-csv').addEventListener('click', async () => {
      if (!state.cvesAll) await ensureCves();
      download(`threat-watch-cves-${stamp()}.csv`, ['Published (UTC)', 'CVE', 'Severity', 'CVSS', 'Vendor', 'Product', 'CWE', 'Exploited (KEV)', 'EPSS', 'Description', 'Advisory', 'NVD'],
        cveRows().map((r) => [r.at.slice(0, 16).replace('T', ' '), r.cve, r.sev, r.score, r.vendor, r.product, r.cwe, r.kev ? 'yes' : '', r.epss ?? '', r.desc, r.ref, r.url]));
    });
    $('theme').addEventListener('click', () => setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

    let t, at;
    $('q').addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { state.kevShown = STEP; renderKev(); }, 150); });
    $('ransom').addEventListener('change', () => { state.kevShown = STEP; renderKev(); });
    $('watch-only').addEventListener('change', () => { state.kevShown = STEP; renderKev(); });
    $('more').addEventListener('click', () => { state.kevShown += STEP; renderKev(); });
    $('aq').addEventListener('input', () => { clearTimeout(at); at = setTimeout(() => { state.atkShown = STEP; renderAttacks(); }, 150); });
    $('amore').addEventListener('click', () => { state.atkShown += STEP; renderAttacks(); });

    $('watch-btn').addEventListener('click', () => {
      const open = $('watch-row').hidden;
      $('watch-row').hidden = !open;
      $('watch-btn').setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) $('watch-in').focus();
    });
    const saveWatch = () => { store.set('tw.watch', $('watch-in').value); loadWatch(); renderKev(); renderCertIn(); renderCves(); };
    $('watch-save').addEventListener('click', saveWatch);
    $('watch-in').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveWatch(); });

    $('kev-csv').addEventListener('click', async () => {
      if (kevFiltersOn()) await ensureAll();
      download(`threat-watch-kev-${stamp()}.csv`, ['Added', 'CVE', 'Vendor', 'Product', 'Vulnerability', 'Fix by', 'Ransomware', 'EPSS', 'Vendor advisory', 'NVD'],
        kevRows().map((r) => [r.added, r.cve, r.vendor, r.product, r.name, r.due, r.ransomware ? 'yes' : '', r.epss ?? '', (r.refs || [])[0] || '', r.url]));
    });
    $('attack-csv').addEventListener('click', () => {
      download(`threat-watch-attacks-${stamp()}.csv`, ['Date', 'Victim', 'Label', 'Type', 'Country', 'Industry', 'Actor', 'Summary', 'Victim page', 'Sources'],
        attackRows().map((a) => [a.date, a.victim, a.status, a.type, countryName(a.country), a.industry, a.actor, a.summary || a.title,
          a.status === 'confirmed' ? a.victim_url || '' : '', (a.sources || []).map((s) => s.url).join(' ')]));
    });

  }

  let lastBuilt = null;
  async function refresh(first) {
    const dash = await getJSON('dashboard');
    if (dash.generated_at === lastBuilt) return;            // nothing new since the last check
    lastBuilt = dash.generated_at;
    state.dash = dash;
    state.recent = dash.latest_kev || [];
    state.all = null;                                        // reload the catalogue on the next search
    state.cves = dash.latest_cves || [];
    state.cvesAll = null;
    if (!state.picked) {
      const saved = Number(store.get('tw.window'));
      state.win = (dash.windows || [1, 7, 30]).includes(saved) ? saved : (dash.default_window || 7);
      state.picked = true;
    }
    const k = dash.kev_catalog || {};
    const built = new Date(dash.generated_at);
    $('freshness').textContent = `Updated ${built.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}` +
      (k.version ? `. CISA catalogue ${k.version}` : '');
    const ai = dash.ai || {};
    $('attacks-hint').textContent = `Newest first. Tagged by ${ai.model || 'an AI model'}; the label is set by rules from what each source states` +
      (ai.status === 'unavailable' ? `. ${ai.provider && ai.provider !== 'ollama' ? 'The AI service' : 'The AI model'} was not available at the last check` : '') + '.';
    $('vendors-hint').textContent = `Exploited vulnerabilities per vendor since ${fmtDate(dash.reference_date)}. Point at the strip to stop it; click a vendor to search.`;
    setWindow(state.win);
    renderFilters();
    renderKev();
    renderVendors(dash.top_vendors || []);
    renderHighlights();
    renderChain();
    refreshStories();
    $('load-error').hidden = true;
  }

  async function load() {
    $('theme').setAttribute('aria-label', document.documentElement.dataset.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    loadWatch();
    wire();
    setView(location.hash === '#company' ? 'company' : 'threats');
    try {
      await refresh(true);
      layoutColumns();
    } catch (e) {
      const box = $('load-error');
      box.textContent = `Could not load the data (${e.message}). The page tries again every hour; reload to try now.`;
      box.hidden = false;
      $('freshness').textContent = 'No data loaded';
    }
    // Re-check on the collector's schedule. Unchanged data costs a 304; the reader's place is kept.
    const mins = (state.dash && state.dash.refresh_minutes) || 60;
    setInterval(() => { refresh(false).catch(() => { /* keep showing the last good data */ }); }, mins * 60000);
  }
  load();
})();
