// The Detections page's Sigma library tab: imported SigmaHQ rules with filters, one rule with
// its source, compiled form, tuning and hit test, and the import page with the last report.
import { api, qs } from './api.js';
import { esc, sevBadge, fmtTime, fmtNum, buildHash, searchHref, SEVERITIES } from './util.js';
import { card, tableHTML, errorBanner, on, $, toast, attempt } from './ui.js';
import { roleAtLeast } from './intel-lib.js';

export const FILTERS = ['q', 'status', 'level', 'tactic', 'logsource', 'enabled', 'state'];
const PAGE = 100;
const LEVELS = ['critical', 'high', 'medium', 'low', 'informational'];

export const sigmaHref = (extra = {}) => buildHash(['detections'], { tab: 'sigma', ...extra });

// The list request for a route query: only the known filters, plus the page offset.
export function listQuery(query = {}) {
  const out = {};
  for (const k of FILTERS) if (query[k]) out[k] = query[k];
  const off = Number(query.offset) || 0;
  if (off > 0) out.offset = off;
  out.limit = PAGE;
  return out;
}

const STATE_CLASS = { ok: 'ok', unmapped: 'unk', unsupported: 'warn' };
export const stateBadge = (s) => `<span class="badge ${STATE_CLASS[s] || 'unk'}">${esc(s)}</span>`;

// One exclusion per line: "<field> equals <value>" or "<field> contains <value>".
export function parseExclusions(text) {
  const out = [];
  for (const [i, raw] of String(text || '').split(/\r?\n/).entries()) {
    const line = raw.trim();
    if (!line) continue;
    const m = /^(\S+)\s+(equals|contains)\s+(.+)$/.exec(line);
    if (!m) throw new Error(`Exclusion line ${i + 1} is not "<field> equals|contains <value>"`);
    out.push({ field: m[1], op: m[2], value: m[3].trim() });
  }
  return out;
}

export const exclusionsText = (list) => (list || []).map((e) => `${e.field} ${e.op} ${e.value}`).join('\n');

// The tuning a form describes: "" is the default for enabled and severity.
export function tuningFrom({ enabled, severity, exclusions }) {
  return {
    enabled: enabled === 'on' ? true : enabled === 'off' ? false : null,
    severity: severity || null,
    exclusions: parseExclusions(exclusions),
  };
}

// The headline of an import report, in words.
export function reportText(r) {
  if (!r) return 'Nothing imported yet.';
  const parts = [`${fmtNum(r.rules)} rules from ${r.source}`, `${fmtNum(r.added)} added`, `${fmtNum(r.updated)} updated`, `${fmtNum(r.unchanged)} unchanged`,
    `${fmtNum(r.compiled)} compile`, `${fmtNum(r.mapped)} mapped`, `${fmtNum(r.enabled)} enabled`];
  if (r.failed && r.failed.length) parts.push(`${fmtNum(r.failed.length)} unreadable`);
  return parts.join(', ') + '.';
}

const options = (values, current, all = 'all') => `<option value="">${esc(all)}</option>`
  + values.map((v) => `<option value="${esc(v)}"${v === current ? ' selected' : ''}>${esc(v)}</option>`).join('');
const facetValues = (facets, name) => Object.keys((facets && facets[name]) || {}).sort();
const tabs = (view) => `<div class="btns">${[['list', 'Library', sigmaHref()], ['import', 'Import', sigmaHref({ view: 'import' })]]
  .map(([v, label, href]) => `<a class="btn${v === view ? ' primary' : ''}" href="${href}"${v === view ? ' aria-current="page"' : ''}>${label}</a>`).join('')}</div>`;

async function list(el, ctx) {
  const admin = roleAtLeast(ctx.me.role, 'admin');
  const q = ctx.route.query;
  const page = await api.get('/api/sigma/rules' + qs(listQuery(q)));
  const f = page.facets || {};
  const s = page.stats || {};
  const sel = (name, label, values) => `<label class="field">${label}<select data-f="${name}">${options(values, q[name] || '')}</select></label>`;
  const off = Number(q.offset) || 0;
  const pager = page.total > PAGE ? `<div class="btns" style="margin-top:var(--sp-3)">
      ${off > 0 ? `<a class="btn" href="${sigmaHref({ ...listQuery(q), limit: undefined, offset: Math.max(0, off - PAGE) || undefined })}">Previous</a>` : ''}
      <span class="faint small">${fmtNum(off + 1)} to ${fmtNum(Math.min(off + PAGE, page.total))} of ${fmtNum(page.total)}</span>
      ${off + PAGE < page.total ? `<a class="btn" href="${sigmaHref({ ...listQuery(q), limit: undefined, offset: off + PAGE })}">Next</a>` : ''}</div>` : '';
  el.insertAdjacentHTML('beforeend', card('Sigma library', `
    <p class="faint small">${fmtNum(s.total || 0)} rules imported, ${fmtNum(s.compiled || 0)} compile, ${fmtNum(s.mapped || 0)} map onto this platform's events, ${fmtNum(s.enabled || 0)} enabled (${fmtNum(s.default_enabled || 0)} by default), ${fmtNum(s.tuned || 0)} tuned.</p>
    <div class="toolbar">
      <label class="field grow">Search<input data-f="q" placeholder="title, id, author, tag or technique" value="${esc(q.q || '')}"></label>
      ${sel('status', 'Status', facetValues(f, 'status'))}
      ${sel('level', 'Level', LEVELS.filter((l) => f.level && f.level[l]))}
      ${sel('tactic', 'Tactic', facetValues(f, 'tactic'))}
      ${sel('logsource', 'Log source', facetValues(f, 'logsource'))}
      ${sel('enabled', 'Enabled', ['true', 'false'])}
      ${sel('state', 'State', ['ok', 'unmapped', 'unsupported'])}
    </div>
    ${admin && page.total ? `<div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-bulk="on">Enable all ${fmtNum(page.total)} shown</button><button class="ghost" data-bulk="off">Disable all shown</button><button class="ghost" data-bulk="default">Reset shown to defaults</button></div>` : ''}
    <div style="margin-top:var(--sp-3)">${tableHTML({
    head: ['On', 'Rule', 'Level', 'Status', 'Log source', 'Tactics', 'State', 'Hits 24h'],
    empty: s.total ? 'No rule matches these filters.' : 'No Sigma rules imported. Drop a SigmaHQ release archive in the inbox or upload one on the Import page.',
    rows: page.rules.map((r) => [
      `<label class="check"><input type="checkbox" data-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''}${!admin || r.state === 'unsupported' ? ' disabled' : ''} aria-label="Enable ${esc(r.title)}"></label>`,
      `<a href="${sigmaHref({ rule: r.id })}">${esc(r.title)}</a><div class="faint small mono">${esc(r.id)}${r.tuned ? ' <span class="badge violet">tuned</span>' : ''}</div>`,
      sevBadge(r.severity) + (r.severity !== r.level ? `<div class="faint small">level ${esc(r.level)}</div>` : ''),
      esc(r.status), { h: esc(r.logsource), c: 'm' },
      (r.tactics || []).map((t) => `<span class="badge unk">${esc(t)}</span>`).join(' '),
      stateBadge(r.state),
      { h: r.hits_24h ? `<a href="${searchHref('rule_id=' + r.rule_id, '-24h')}">${r.hits_24h}</a>` : '0', c: 'n' },
    ]),
  })}</div>${pager}`, { right: `${fmtNum(page.total)} shown` }));
  const go = (name, value) => { location.hash = sigmaHref({ ...listQuery({ ...q, [name]: value, offset: 0 }), limit: undefined }); };
  on(el, 'change', 'select[data-f]', (e, s2) => go(s2.dataset.f, s2.value));
  on(el, 'keydown', 'input[data-f]', (e, inp) => { if (e.key === 'Enter') go('q', inp.value.trim()); });
  on(el, 'change', '[data-toggle]', async (e, cb) => {
    const ok = await attempt(() => api.patch('/api/sigma/rules/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Rule enabled' : 'Rule disabled');
    if (!ok) cb.checked = !cb.checked;
  });
  on(el, 'click', '[data-bulk]', async (e, b) => {
    const enabled = { on: true, off: false, default: null }[b.dataset.bulk];
    const filter = listQuery(q);
    delete filter.offset;
    delete filter.limit;
    const r = await attempt(() => api.post('/api/sigma/bulk', { filter, enabled }));
    if (r) { toast(`${fmtNum(r.changed)} rules changed`); location.hash = sigmaHref({ ...filter, n: Date.now() }); }
  });
}

const kv = (pairs) => `<div class="kv">${pairs.map(([k, v]) => `<span>${esc(k)}</span><b>${v}</b>`).join('')}</div>`;
const listOr = (items, none = 'none') => ((items && items.length) ? items.map((x) => `<div class="wrap-any">${esc(x)}</div>`).join('') : `<span class="faint">${esc(none)}</span>`);

function testHTML(r) {
  const days = (r.by_day || []).map((d) => `<tr><td class="m">${esc(d.day)}</td><td class="n">${fmtNum(d.hits)}</td></tr>`).join('');
  return `<p>${r.hits ? `<b>${fmtNum(r.hits)}</b> hit${r.hits === 1 ? '' : 's'}` : 'No hits'} in ${fmtNum(r.scanned)} stored events of the last ${r.days} day${r.days === 1 ? '' : 's'}${r.truncated ? ' (the scan stopped at its limit)' : ''}. Nothing was raised.</p>
    ${days ? `<div class="tw"><table class="stack-sm"><thead><tr><th>Day</th><th>Hits</th></tr></thead><tbody>${days}</tbody></table></div>` : ''}
    ${(r.sample || []).length ? tableHTML({ head: ['Time', 'Host', 'Message'], rows: r.sample.map((ev) => [{ h: esc(fmtTime(ev.time)), c: 'm' }, esc(ev.host), { h: esc(ev.message), c: 'wrap-any' }]) }) : ''}`;
}

async function rule(el, ctx, id) {
  const admin = roleAtLeast(ctx.me.role, 'admin');
  const analyst = roleAtLeast(ctx.me.role, 'analyst');
  const d = await api.get('/api/sigma/rules/' + encodeURIComponent(id));
  const t = d.tuning || {};
  const enabledSel = t.enabled === true ? 'on' : t.enabled === false ? 'off' : '';
  el.insertAdjacentHTML('beforeend', `<div class="grid">
    ${card(d.title, `${kv([
    ['Sigma id', `<span class="mono">${esc(d.id)}</span>`], ['Alert rule id', `<span class="mono">${esc(d.rule_id)}</span>`],
    ['State', stateBadge(d.state) + (d.enabled ? ' <span class="badge ok">enabled</span>' : ' <span class="badge unk">disabled</span>') + (d.default_enabled ? '' : ' <span class="faint small">off by default</span>')],
    ['Level', `${esc(d.level)}, alerts at ${sevBadge(d.severity)}`], ['Status', esc(d.status)], ['Log source', `<span class="mono">${esc(d.logsource)}</span>${d.mapped_to ? ` mapped as ${esc(d.mapped_to)}` : ''}`],
    ['Event kinds', d.kinds && d.kinds.length ? d.kinds.map((k) => `<span class="badge unk">${esc(k)}</span>`).join(' ') : '<span class="faint">every kind</span>'],
    ['Techniques', (d.techniques || []).map((x) => `<span class="badge violet">${esc(x)}</span>`).join(' ') || '<span class="faint">none</span>'],
    ['Author', esc(d.author || '-')], ['Date', esc([d.date, d.modified && `modified ${d.modified}`].filter(Boolean).join(', ') || '-')],
    ['Imported', esc(fmtTime(d.imported))], ['File', `<span class="mono wrap-any">${esc(d.path)}</span>`],
  ])}
    <h4 class="sub">Description</h4><p class="wrap-any">${esc(d.description || '-')}</p>
    <h4 class="sub">False positives</h4>${listOr(d.falsepositives)}
    <h4 class="sub">References</h4>${listOr(d.references)}
    ${d.problems && d.problems.length ? `<h4 class="sub">Does not compile</h4>${listOr(d.problems)}` : ''}
    ${d.unmapped && d.unmapped.length ? `<h4 class="sub">Not mapped onto this platform</h4>${listOr(d.unmapped)}<p class="faint small">Extend the mapping with sigma.mapping_file to map these.</p>` : ''}
    <p class="faint small">${esc(d.attribution)}</p>`, { cls: 's7', right: `<a href="${sigmaHref()}">Sigma library</a>` })}
    ${card('Tuning and hit test', `<form id="tune" class="stack">
      <div class="inline-form">
        <label class="field">Enabled<select name="enabled"${admin ? '' : ' disabled'}><option value=""${enabledSel === '' ? ' selected' : ''}>default (${d.default_enabled ? 'on' : 'off'})</option><option value="on"${enabledSel === 'on' ? ' selected' : ''}>on</option><option value="off"${enabledSel === 'off' ? ' selected' : ''}>off</option></select></label>
        <label class="field">Severity<select name="severity"${admin ? '' : ' disabled'}><option value="">from the level</option>${SEVERITIES.slice(0, 5).map((s) => `<option${t.severity === s ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
        <label class="field">Days to test<input name="days" type="number" min="1" max="30" value="7"></label>
      </div>
      <label class="field">Exclusions, one per line: field equals|contains value<textarea name="exclusions" rows="4" spellcheck="false"${admin ? '' : ' readonly'} placeholder="host equals build01">${esc(exclusionsText(t.exclusions))}</textarea></label>
      <div class="btns">${analyst ? '<button type="button" id="test">Test these settings</button>' : ''}${admin ? '<button class="primary" type="submit">Save tuning</button>' : ''}</div>
      <p class="faint small">The test runs the rule with the settings above over stored events of its kinds and raises nothing. Saving changes detection at once.</p>
    </form><div id="testout" style="margin-top:var(--sp-3)"></div>`, { cls: 's5' })}
    ${card('Sigma source', `<pre class="json">${esc(d.yaml)}</pre>`, { cls: 's6' })}
    ${card('Compiled engine rule', d.compiled ? `<pre class="json">${esc(d.compiled)}</pre>` : '<p class="empty">This rule does not compile; see above.</p>', { cls: 's6' })}
  </div>`);
  const form = $('#tune', el);
  const read = () => Object.fromEntries(new FormData(form));
  const testBtn = $('#test', el);
  if (testBtn) testBtn.onclick = async () => {
    const v = read();
    let tuning;
    try { tuning = tuningFrom({ enabled: enabledSel, severity: v.severity ?? t.severity ?? '', exclusions: v.exclusions }); } catch (e) { toast(e.message, 'bad'); return; }
    testBtn.disabled = true;
    $('#testout', el).innerHTML = '<p class="empty">Testing...</p>';
    try {
      const r = await api.post(`/api/sigma/rules/${encodeURIComponent(id)}/test`, { days: Number(v.days) || 7, tuning });
      $('#testout', el).innerHTML = testHTML(r);
    } catch (e) { $('#testout', el).innerHTML = errorBanner(e.message); }
    testBtn.disabled = false;
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    let body;
    try { body = tuningFrom(read()); } catch (err) { toast(err.message, 'bad'); return; }
    if (await attempt(() => api.patch('/api/sigma/rules/' + encodeURIComponent(id), body), 'Tuning saved')) location.hash = sigmaHref({ rule: id, n: Date.now() });
  };
}

function reportHTML(r) {
  if (!r) return '<p class="empty">Nothing imported yet.</p>';
  const counts = (list) => tableHTML({ head: ['Name', 'Rules'], rows: list.slice(0, 15).map((c) => [{ h: esc(c.name), c: 'm' }, { h: fmtNum(c.count), c: 'n' }]), empty: 'None.' });
  return `<p>${esc(reportText(r))}</p><p class="faint small">${esc(fmtTime(r.time))} by ${esc(r.author)}; ${fmtNum(r.enabled_by_default)} of them on by default.</p>
    <h4 class="sub">Rules that do not compile (${fmtNum(r.unsupported.length)})</h4>
    ${tableHTML({ head: ['Rule', 'Why'], rows: r.unsupported.slice(0, 50).map((u) => [`<a href="${sigmaHref({ rule: u.id })}">${esc(u.title)}</a>`, { h: esc(u.problems.join('; ')), c: 'wrap-any' }]), empty: 'Every rule compiles.' })}
    <h4 class="sub">Log sources without a mapping</h4>${counts(r.unmapped_logsources)}
    <h4 class="sub">Fields without a mapping</h4>${counts(r.unmapped_fields)}
    ${r.failed.length ? `<h4 class="sub">Unreadable files (${fmtNum(r.failed.length)})</h4>${tableHTML({ head: ['File', 'Error'], rows: r.failed.slice(0, 50).map((x) => [{ h: esc(x.path), c: 'm wrap-any' }, { h: esc(x.error), c: 'wrap-any' }]) })}` : ''}`;
}

async function importPage(el, ctx) {
  const admin = roleAtLeast(ctx.me.role, 'admin');
  const [imports, mapping] = await Promise.all([api.get('/api/sigma/imports' + qs({ limit: 10 })), api.get('/api/sigma/mapping')]);
  el.insertAdjacentHTML('beforeend', `<div class="grid">
    ${card('Import a release', `${admin ? `<form id="imp" class="stack">
      <label class="field">SigmaHQ release archive (sigma_all_rules.zip or a tar.gz of the rules tree) or one rule file, up to 64 MiB<input type="file" name="file" accept=".zip,.gz,.tgz,.tar,.yml,.yaml" required></label>
      <div class="btns"><button class="primary" type="submit">Import</button></div>
      <div id="impres" class="small" role="status"></div></form>` : '<p class="empty">Importing needs the admin role.</p>'}
      <p class="faint small">Archives dropped in <span class="mono">${esc(mapping.inbox)}</span> are imported too. A re-import updates rules by Sigma id and keeps every tuning; rules are never deleted. New rules start enabled when they compile, map onto this platform's events, have status stable or test, and level medium or above. Sigma rules are under the Detection Rule License 1.1: each rule keeps its authors and references.</p>`, { cls: 's5' })}
    ${card('Last import', `<div id="last">${reportHTML(imports[0])}</div>`, { cls: 's7' })}
    ${card('Earlier imports', tableHTML({ head: ['Time', 'Source', 'By', 'Result'], rows: imports.slice(1).map((r) => [{ h: esc(fmtTime(r.time)), c: 'm' }, esc(r.source), esc(r.author), { h: esc(reportText(r)), c: 'wrap-any' }]), empty: 'No earlier imports.' }), { cls: 's12' })}
    ${card('Log source mapping', tableHTML({ head: ['Name', 'Sigma log source', 'Event kinds', 'Fields'], rows: mapping.logsources.map((l) => [esc(l.name), { h: esc([l.product, l.category, l.service].map((x) => x || '-').join(' / ')), c: 'm' }, (l.kinds || []).map((k) => `<span class="badge unk">${esc(k)}</span>`).join(' ') || '<span class="faint">any</span>', { h: esc(Object.keys(l.fields || {}).join(', ')), c: 'wrap-any small' }]) }), { cls: 's12', right: mapping.mapping_file ? `extended by <span class="mono">${esc(mapping.mapping_file)}</span>` : 'built in' })}
  </div>`);
  const f = $('#imp', el);
  if (f) f.onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('button[type="submit"]', f);
    const res = $('#impres', el);
    btn.disabled = true;
    res.textContent = 'Importing...';
    try {
      const r = await api.post('/api/sigma/import', new FormData(f));
      res.innerHTML = `<span class="t-ok">${esc(reportText(r))}</span>`;
      $('#last', el).innerHTML = reportHTML(r);
    } catch (err) { res.innerHTML = errorBanner(err.message); }
    btn.disabled = false;
  };
}

// Draws the tab into `el` below the page's tab bar.
export async function sigmaTab(el, ctx) {
  const q = ctx.route.query;
  const view = q.view === 'import' ? 'import' : 'list';
  const box = document.createElement('div');
  box.className = 'stack';
  el.appendChild(box);
  box.innerHTML = tabs(q.rule ? '' : view);
  try {
    if (q.rule) await rule(box, ctx, q.rule);
    else if (view === 'import') await importPage(box, ctx);
    else await list(box, ctx);
  } catch (e) { box.insertAdjacentHTML('beforeend', errorBanner(e.message)); }
}
