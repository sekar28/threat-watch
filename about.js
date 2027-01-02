// About page: renders the "about" snapshot (live settings + database counts). Read-only.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k);
    return n;
  }
  const safeUrl = (u) => (typeof u === 'string' && /^https:\/\//i.test(u) ? u : null);
  const link = (u, text) => { const s = safeUrl(u); return s ? el('a', { href: s, target: '_blank', rel: 'noopener noreferrer' }, text || s) : (text || ''); };
  const when = (r) => {
    if (!r) return 'not run yet';
    const t = new Date(r.at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    return r.ok ? t : `${t} (failed)`;
  };
  const n = (x) => Number(x || 0).toLocaleString();
  const dl = (box, pairs) => { box.replaceChildren(); for (const [k, v] of pairs) box.append(el('dt', {}, k), el('dd', {}, v)); };
  const row = (...cells) => el('tr', {}, cells.map((c) => el('td', {}, c)));

  function render(a) {
    const hrs = a.refresh_minutes % 60 === 0 ? `${a.refresh_minutes / 60} hour${a.refresh_minutes === 60 ? '' : 's'}` : `${a.refresh_minutes} minutes`;
    dl($('summary'), [
      ['Collector runs', `every ${hrs}`],
      ['Page re-checks', `every ${hrs}; unchanged data is not downloaded again`],
      ['AI model', `${a.ai.model}, ${a.ai.endpoint}`],
      ...(a.ai.provider && a.ai.provider !== 'ollama' ? [['Older attack explainers', 'built by a local model (Ollama, qwen3:8b) on the owner’s PC; each page names its model']] : []),
      ['Items tagged so far', n(a.ai.items)],
      ['Last AI run', when(a.ai.last)],
    ]);

    const body = $('sources');
    body.replaceChildren();
    body.append(row(
      el('div', {}, el('b', {}, 'CISA KEV'), el('div', { class: 'meta' }, link(a.kev.url, 'GitHub mirror of the catalogue'))),
      el('span', { class: 'badge confirmed' }, 'Official'),
      'Every entry: CVE, vendor, product, name, date added, CISA due date, known ransomware use, short description, required action and reference links. Shown in full. US government work, public domain.',
      `${n(a.kev.entries)} entries${a.kev.version ? `, catalogue ${a.kev.version}` : ''}`,
      when(a.kev.last)));
    body.append(row(
      el('div', {}, el('b', {}, 'CERT-In'), el('div', { class: 'meta' }, link(a.certin.list, 'vulnerability notes list'))),
      el('span', { class: 'badge confirmed' }, 'Official'),
      `Notes from the last ${a.certin.days} days: note ID, issue date, title, severity, software affected and CVE IDs. Each row links to the official note, which opens on CERT-In's site.`,
      `${n(a.certin.notes)} notes`,
      when(a.certin.last)));
    for (const f of a.news.feeds) {
      body.append(row(
        el('div', {}, el('b', {}, f.name), el('div', { class: 'meta' }, link(f.site, f.site.replace(/^https:\/\/|\/$/g, '')), ' · ', link(f.feed, 'feed'))),
        el('span', { class: 'badge reported' }, 'News'),
        `Headline, link and publish time from the feed (last ${a.news.max_age} days).` +
          (f.articles
            ? " Where the site's robots.txt allows it, the article page is read by the AI model, never stored or shown."
            : ' Article pages are not read: the model sees only the headline and teaser from the feed.') +
          ' Summaries shown are our own.',
        `${n(f.entries)} headlines, ${n(f.items)} in attack items`,
        when(a.news.last)));
    }
    body.append(row(
      el('div', {}, el('b', {}, 'NVD'), el('div', { class: 'meta' }, link('https://nvd.nist.gov/', 'nvd.nist.gov'))),
      el('span', { class: 'badge confirmed' }, 'Official'),
      a.nvd
        ? `Newly published CVEs from the NVD CVE API, last ${a.nvd.days} days, checked at most every ${Math.round(a.nvd.every / 60)} hours as NVD asks: ` +
          'CVE, publish time, CVSS score and severity, vendor and product, weakness (CWE), a shortened description and the vendor advisory link. ' +
          'Every CVE links to its NVD page. This product uses the NVD API but is not endorsed or certified by the NVD.'
        : 'Each CVE links to its NVD page.',
      a.nvd ? `${n(a.nvd.entries)} CVEs` : '–',
      a.nvd ? when(a.nvd.last) : '–'));

    if (a.epss) {
      body.append(row(
        el('div', {}, el('b', {}, 'EPSS'), el('div', { class: 'meta' }, link('https://www.first.org/epss/', 'FIRST.org'))),
        el('span', { class: 'badge reported' }, 'Estimate'),
        'Exploit Prediction Scoring System: the estimated chance that a CVE is exploited in the next 30 days, and how it ranks among all scored CVEs. ' +
          'Downloaded once a day; scores kept only for the CVEs shown here. It is a statistical estimate, not proof of attacks.' +
          (a.epss.date ? ` Scores dated ${a.epss.date}.` : ''),
        `${n(a.epss.entries)} scores`,
        when(a.epss.last)));
    }

    if (a.company) {
      body.append(row(
        el('div', {}, el('b', {}, 'SEC EDGAR'), el('div', { class: 'meta' }, link('https://www.sec.gov/edgar/search/', 'sec.gov'))),
        el('span', { class: 'badge confirmed' }, 'Official'),
        `Company news tab: the filing lists of ${a.company.sec_companies} US-listed companies (security vendors, big tech, IT services), read every ` +
          `${Math.round(a.company.every / 60)} hours. Only the form and item numbers are used (8-K item 5.02 leadership, 2.05 restructuring, ` +
          '2.01 completed deal, form 425 merger announcement); each event links to the filing on sec.gov. Headlines from the news feeds above ' +
          'that name one of these companies are read by the AI model, which writes one sentence; its quote must be found in the story.',
        `${n(a.company.events)} events`,
        when(a.company.last)));
      for (const f of a.company.feeds || []) {
        body.append(row(
          el('div', {}, el('b', {}, f.name), el('div', { class: 'meta' }, link(f.site, f.site.replace(/^https:\/\/|\/$/g, '')), ' · ', link(f.feed, 'feed'))),
          el('span', { class: 'badge reported' }, 'Business news'),
          'Company news tab only, never used for attacks. Headline, teaser, link and publish time from the feed; the article page is not read. ' +
            `Headlines naming one of the ${a.company.india || ''} Indian companies or another listed company, with a word like layoffs, merger or CEO, ` +
            'go to the AI model, which writes one sentence; its quote must be found in the headline or teaser. Each event links to the story.',
          `${n(f.entries)} headlines, ${n(f.events)} events`,
          when(a.company.last)));
      }
    }

    dl($('schedule'), [
      ['Windows', a.windows.map((w) => (w === 1 ? '24 hours' : `${w} days`)).join(', ') + ` (default ${a.default_window} days, your choice is remembered in this browser)`],
      ['Refresh', `every ${hrs}. A new story can take up to that long to appear, plus any delay in the outlet's feed.`],
      ['News kept', `${a.news.max_age} days, so the 30-day view always has data to draw on`],
      ['Not attacks', `${n(a.news.skipped)} headlines were read and set aside (advice, product news, opinion)`],
    ]);

    for (const [id, list] of [['industries', a.taxonomy.industries], ['types', a.taxonomy.attack_types]]) {
      $(id).replaceChildren(...list.map((t) => el('li', {}, t.replace(/_/g, ' '))));
    }

    const refs = [
      ['CISA Known Exploited Vulnerabilities catalogue', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],
      ['CISA KEV data on GitHub', 'https://github.com/cisagov/kev-data'],
      ['CERT-In vulnerability notes', 'https://www.cert-in.org.in/'],
      ['National Vulnerability Database (NVD)', 'https://nvd.nist.gov/'],
      ['EPSS, Exploit Prediction Scoring System (FIRST.org)', 'https://www.first.org/epss/'],
      ['Natural Earth (world map outlines, public domain)', 'https://www.naturalearthdata.com/'],
      ...a.news.feeds.map((f) => [f.name, f.site]),
      ...((a.company && a.company.feeds) || []).map((f) => [f.name, f.site]),
      ...(a.ai.provider === 'gemini'
        ? [['Google Gemini API', 'https://ai.google.dev/gemini-api/docs'], ['Gemini API terms (paid services)', 'https://ai.google.dev/gemini-api/terms'],
           ['Ollama (runs the local model for older explainers)', 'https://ollama.com/']]
        : a.ai.provider === 'anthropic'
        ? [['Anthropic Claude API', 'https://docs.anthropic.com/'], ['Ollama (runs the local model for older explainers)', 'https://ollama.com/']]
        : a.ai.provider === 'openai'
        ? [['OpenAI API', 'https://platform.openai.com/docs'], ['Ollama (runs the local model for older explainers)', 'https://ollama.com/']]
        : [['Ollama (local model runner)', 'https://ollama.com/'],
           [`${a.ai.model} model card`, 'https://ollama.com/library/' + encodeURIComponent(a.ai.model.split(':')[0])]]),
    ];
    $('refs').replaceChildren(...refs.map(([t, u]) => el('li', {}, link(u, t))));

    $('ver').textContent = a.version ? `v${a.version}` : '';
    $('about-fresh').textContent = 'Sources, what is used from each, and how labels are set · built ' +
      new Date(a.generated_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }

  const CFG = window.TW_CONFIG || {};
  fetch(CFG.static ? `${CFG.data || 'data/'}about.json` : `${CFG.api || 'api/'}?r=about`, { headers: { Accept: 'application/json' }, cache: 'no-cache' })
    .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
    .then(render)
    .catch((e) => { const b = $('load-error'); b.textContent = 'Could not load source details: ' + e.message + '. Run the collector once.'; b.hidden = false; });
})();
