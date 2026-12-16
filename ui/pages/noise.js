// Noise: what fills storage and the alert queue, and the tools that cut it:
// ingest filters, suppressions and throttles, known-good lists, edge filters
// for agents and sensors, and who changed which. Every new filter or
// suppression is dry-run before it can be saved.
import { api, qs } from '../api.js';
import { esc, fmtNum, fmtBytes, fmtTime, ago, buildHash, searchHref, sevBadge, quoteValue } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, loadingHTML, on, $, modal, toast, attempt, confirmDialog } from '../ui.js';
import {
  VIEWS, OPS, ACTIONS, LIST_KINDS, formatConditions, actionText, fmtSecs, pct,
  filterDryText, suppressionDryText, edgeFrom, filterBody, suppressionBody, contentKey,
  scopeText, progressText, modeText, guardText, eligibilityLabel,
} from '../noise-lib.js';

const tabs = (active) => `<nav class="tabs" aria-label="Noise views">${VIEWS.map(([id, label]) => `<a href="${buildHash(id === 'insight' ? ['noise'] : ['noise', id])}"${id === active ? ' class="on" aria-current="page"' : ''}>${esc(label)}</a>`).join('')}</nav>`;
const when = (iso) => (iso ? `<span title="${esc(fmtTime(iso))}">${esc(ago(iso))}</span>` : '<span class="faint">never</span>');
const shareBar = (share, cls = 'f-warn') => `<span class="score">${esc(pct(share))}</span><div class="bar thin" style="min-width:80px"><b class="${cls}" style="width:${Math.min(100, (Number(share) || 0) * 100)}%"></b></div>`;
const onOff = (on) => `<span class="badge ${on ? 'ok' : 'unk'}">${on ? 'on' : 'off'}</span>`;
const isAdmin = (me) => me.role === 'admin';
const canWork = (me) => me.role === 'admin' || me.role === 'analyst';

// ---------- editors: dry run first, then save ----------

function filterEditor(prefill, existing, done) {
  const p = prefill || {};
  const a = p.action || { type: 'aggregate', by: ['host', 'message'], window_secs: 900 };
  modal(`<h3>${existing ? 'Edit' : 'New'} ingest filter</h3>
    <div class="stack" style="min-width:min(520px,86vw)">
      <label class="field">Name<input id="f-name" value="${esc(p.name || '')}"></label>
      <label class="field">Reason (why these events are noise)<input id="f-reason" value="${esc(p.reason || '')}"></label>
      <label class="field">Query (search syntax, optional)<input id="f-query" value="${esc((p.match && p.match.query) || '')}" placeholder="kind=ndr.arp host=sensor*"></label>
      <label class="field">Conditions, one per line: field op value (${OPS.join(', ')})<textarea id="f-conds" rows="3">${esc(formatConditions(p.match && p.match.conditions))}</textarea></label>
      <label class="field">Action<select id="f-type">${ACTIONS.map((t) => `<option${t === a.type ? ' selected' : ''}>${t}</option>`).join('')}</select></label>
      <label class="field">Aggregate by (fields)<input id="f-by" value="${esc((a.by || ['host', 'message']).join(' '))}"></label>
      <label class="field">Aggregate window (seconds)<input id="f-window" type="number" min="10" value="${esc(a.window_secs || 900)}"></label>
      <label class="field">Sample: keep 1 in<input id="f-every" type="number" min="2" value="${esc(a.every || 10)}"></label>
      <label class="field">Fields to keep or strip (prefix.* allowed)<input id="f-fields" value="${esc((a.fields || []).join(' '))}"></label>
      <label class="field">Expires (optional)<input id="f-expires" type="datetime-local"></label>
      <p class="faint small">Alerts, audit, deception, agent and sensor health, detections and intel matches are never dropped or changed.</p>
      <div id="f-dry" class="faint small">Run a dry run over the last 24 hours before saving.</div>
    </div>
    <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button data-dry>Dry run</button><button class="primary" data-save disabled>Save</button></div>`, (m) => {
    let tested = '';
    const read = () => filterBody({
      name: $('#f-name', m).value, reason: $('#f-reason', m).value, query: $('#f-query', m).value, conditions: $('#f-conds', m).value,
      type: $('#f-type', m).value, by: $('#f-by', m).value, window_secs: $('#f-window', m).value, every: $('#f-every', m).value,
      fields: $('#f-fields', m).value, expires: $('#f-expires', m).value,
    });
    m.addEventListener('input', () => { $('[data-save]', m).disabled = contentKey(read().body) !== tested; });
    $('[data-no]', m).onclick = () => m.close();
    $('[data-dry]', m).onclick = async () => {
      const { body, error } = read();
      if (error) { toast(error, 'bad'); return; }
      $('#f-dry', m).innerHTML = loadingHTML;
      const d = await attempt(() => api.post('/api/noise/filters/dry-run', { ...body, hours: 24 }));
      if (!d) { $('#f-dry', m).textContent = 'The dry run failed.'; return; }
      $('#f-dry', m).innerHTML = `<b>${esc(filterDryText(d))}</b> About ${esc(fmtBytes(d.bytes_saved))} less stored.`
        + (d.by_kind.length ? `<br>Kinds: ${d.by_kind.map((k) => `${esc(k.value)} ${esc(fmtNum(k.count))}`).join(', ')}` : '')
        + (d.by_host.length ? `<br>Hosts: ${d.by_host.map((k) => `${esc(k.value)} ${esc(fmtNum(k.count))}`).join(', ')}` : '');
      tested = contentKey(body);
      $('[data-save]', m).disabled = false;
    };
    $('[data-save]', m).onclick = async () => {
      const { body, error } = read();
      if (error || contentKey(body) !== tested) { toast(error || 'Dry-run this version first', 'bad'); return; }
      const r = existing
        ? await attempt(() => api.put('/api/noise/filters/' + encodeURIComponent(existing), body), 'Filter saved')
        : await attempt(() => api.post('/api/noise/filters', body), 'Filter created');
      if (r) { m.close(); done(); }
    };
  });
}

function suppressionEditor(prefill, existing, done) {
  const p = prefill || {};
  modal(`<h3>${existing ? 'Edit' : 'New'} suppression</h3>
    <div class="stack" style="min-width:min(520px,86vw)">
      <label class="field">Name<input id="s-name" value="${esc(p.name || '')}"></label>
      <label class="field">Rule id (ndr-* matches a prefix)<input id="s-rule" value="${esc(p.rule || '')}"></label>
      <label class="field">Or ATT&amp;CK tag (technique or tactic)<input id="s-tag" value="${esc(p.tag || '')}"></label>
      <label class="field">Conditions on entities (host, ip, user, process, domain, hash), alert or event fields<textarea id="s-conds" rows="3">${esc(formatConditions(p.conditions))}</textarea></label>
      <label class="field">Reason<input id="s-reason" value="${esc(p.reason || '')}"></label>
      <label class="field">Expires (optional)<input id="s-expires" type="datetime-local"></label>
      <p class="faint small">Suppressed alerts stay stored and searchable (kind=alert suppressed=true) but add no risk, stay out of the queue and are not grouped into incidents.</p>
      <div id="s-dry" class="faint small">Run a dry run over the last 7 days of alerts before saving.</div>
    </div>
    <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button data-dry>Dry run</button><button class="primary" data-save disabled>Save</button></div>`, (m) => {
    let tested = '';
    const read = () => suppressionBody({
      name: $('#s-name', m).value, rule: $('#s-rule', m).value, tag: $('#s-tag', m).value,
      conditions: $('#s-conds', m).value, reason: $('#s-reason', m).value, expires: $('#s-expires', m).value,
    });
    m.addEventListener('input', () => { $('[data-save]', m).disabled = contentKey(read().body) !== tested; });
    $('[data-no]', m).onclick = () => m.close();
    $('[data-dry]', m).onclick = async () => {
      const { body, error } = read();
      if (error) { toast(error, 'bad'); return; }
      $('#s-dry', m).innerHTML = loadingHTML;
      const d = await attempt(() => api.post('/api/noise/suppressions/dry-run', { ...body, hours: 168 }));
      if (!d) { $('#s-dry', m).textContent = 'The dry run failed.'; return; }
      $('#s-dry', m).innerHTML = `<b>${esc(suppressionDryText(d))}</b>`
        + (d.samples.length ? `<br>${d.samples.slice(0, 5).map((a) => `${esc(fmtTime(a.time))} ${esc(a.title)}`).join('<br>')}` : '');
      tested = contentKey(body);
      $('[data-save]', m).disabled = false;
    };
    $('[data-save]', m).onclick = async () => {
      const { body, error } = read();
      if (error || contentKey(body) !== tested) { toast(error || 'Dry-run this version first', 'bad'); return; }
      const r = existing
        ? await attempt(() => api.put('/api/noise/suppressions/' + encodeURIComponent(existing), body), 'Suppression saved')
        : await attempt(() => api.post('/api/noise/suppressions', body), 'Suppression created');
      if (r) { m.close(); done(); }
    };
  });
}

// ---------- views ----------

async function insight(ctx, body) {
  const win = ctx.route.query.window === '7d' ? '7d' : '24h';
  const d = await api.get('/api/noise/insight' + qs({ window: win }));
  const t = d.totals;
  const prefills = [];
  const keep = (v) => { prefills.push(v); return prefills.length - 1; };
  const volRows = (list, dim, withAlerts) => list.map((x) => [
    { h: `<a href="${searchHref(`${dim}=${quoteValue(x.value)}`, win === '7d' ? '-7d' : '-24h')}">${esc(x.value || '(empty)')}</a>${x.protected ? ' <span class="badge unk">security</span>' : ''}`, c: 'm wrap-any' },
    { h: esc(fmtNum(x.events)), c: 'n' }, shareBar(x.share), shareBar(x.bytes_share, 'f-ok'),
    ...(withAlerts ? [x.alert_share === undefined ? '' : shareBar(x.alert_share, 'f-bad')] : []),
    x.filter && canWork(ctx.me) ? `<button data-mkfilter="${keep(x.filter)}">Create filter</button>` : '<span class="faint">-</span>',
  ]);
  const head = (name, withAlerts) => [name, 'Events', 'Storage share', 'Bytes share', ...(withAlerts ? ['Alert share'] : []), ''];
  const html = `<div class="chips" id="win" role="group" aria-label="Window">${['24h', '7d'].map((w) => `<button data-w="${w}" class="${w === win ? 'on' : ''}">${w}</button>`).join('')}</div>
    <div class="grid-auto">
      ${statCard('Events stored', esc(fmtNum(t.events)), '', esc(fmtBytes(t.bytes)) + ' estimated', '')}
      ${statCard('Alerts queued', esc(fmtNum(t.alerts)), '', 'in incidents', '')}
      ${statCard('Suppressed', esc(fmtNum(t.suppressed)), '', `${esc(fmtNum(t.throttled))} more throttled`, '')}
      ${statCard('Filtered', esc(fmtNum(t.filtered_dropped)), '', `dropped; ${esc(fmtNum(t.filtered_aggregated))} folded into aggregates`, '')}
    </div>
    <div class="grid">
      ${card('Suggested suppressions', tableHTML({
        head: ['Rule', 'Entity', 'False-positive incidents', 'Alerts', 'Last', ''],
        empty: 'No rule and entity was closed as a false positive often enough.',
        rows: d.suggestions.map((s) => [esc(s.rule_id), { h: esc(s.entity), c: 'm' }, { h: esc(fmtNum(s.incidents)), c: 'n' }, { h: esc(fmtNum(s.false_positives)), c: 'n' }, { h: when(s.last), c: 'm' },
          canWork(ctx.me) ? `<button class="primary" data-mksup="${keep(s.suppression)}">Create suppression</button>` : '']),
      }), { cls: 's12', right: 'from incidents closed as false positive' })}
      ${card('Noisiest rules', tableHTML({
        head: ['Rule', 'Alerts', 'Queue share', 'Suppressed', 'Throttled', 'Top entity', ''],
        empty: 'No alerts in this window.',
        rows: d.rules.map((r) => [`<a href="${buildHash(['detections', r.rule_id])}">${esc(r.rule_id)}</a>`, { h: esc(fmtNum(r.alerts)), c: 'n' }, shareBar(r.share, 'f-bad'),
          { h: esc(fmtNum(r.suppressed)), c: 'n' }, { h: esc(fmtNum(r.throttled)), c: 'n' }, { h: r.top_entity ? `${esc(r.top_entity)} <span class="faint">(${esc(fmtNum(r.top_entity_alerts))})</span>` : '-', c: 'm wrap-any' },
          canWork(ctx.me) ? `<button data-mksup="${keep(r.suppression)}">Create suppression</button>` : '']),
      }), { cls: 's12' })}
      ${card('Noisiest event kinds', tableHTML({ head: head('Kind'), rows: volRows(d.kinds, 'kind'), empty: 'Nothing counted yet.' }), { cls: 's12' })}
      ${card('Noisiest sources', tableHTML({ head: head('Source'), rows: volRows(d.sources, 'source'), empty: 'Nothing counted yet.' }), { cls: 's5' })}
      ${card('Noisiest hosts', tableHTML({ head: head('Host', true), rows: volRows(d.hosts, 'host', true), empty: 'Nothing counted yet.' }), { cls: 's7' })}
    </div>`;
  body.innerHTML = html;
  on(body, 'click', '#win button', (e, b) => ctx.go(buildHash(['noise'], { window: b.dataset.w })));
  on(body, 'click', '[data-mkfilter]', (e, b) => filterEditor(prefills[Number(b.dataset.mkfilter)], null, () => ctx.go('#/noise/filters')));
  on(body, 'click', '[data-mksup]', (e, b) => suppressionEditor(prefills[Number(b.dataset.mksup)], null, () => ctx.go('#/noise/suppressions')));
}

async function filters(ctx, body) {
  const load = async () => {
    const d = await api.get('/api/noise/filters');
    const admin = isAdmin(ctx.me);
    body.innerHTML = `${d.enabled ? '' : '<div class="banner stale"><div><b>Ingest filters are off</b><span>[noise] enabled = false in config.toml</span></div></div>'}
      <div class="grid">${card('Ingest filters', tableHTML({
        head: ['Order', 'Filter', 'Action', 'Matched 24h', 'Removed 24h', 'Matched 7d', 'Owner', 'Expires', ''],
        empty: 'No ingest filters.',
        rows: d.filters.map((f) => [{ h: esc(f.position), c: 'n' },
          `${onOff(f.enabled && f.active)} <b>${esc(f.name)}</b>${f.shipped ? ' <span class="badge unk">shipped</span>' : ''}<div class="faint small wrap-any">${esc(f.reason)}</div>`,
          { h: esc(actionText(f.action)), c: 'wrap-any' },
          { h: esc(fmtNum(f.hits_24h.matched)), c: 'n' }, { h: esc(fmtNum(f.hits_24h.dropped + f.hits_24h.aggregated)), c: 'n' }, { h: esc(fmtNum(f.hits_7d.matched)), c: 'n' },
          esc(f.owner), { h: f.expires ? esc(fmtTime(f.expires)) : '<span class="faint">never</span>', c: 'm' },
          admin ? `<div class="btns"><button data-toggle="${esc(f.id)}" data-on="${f.enabled ? 0 : 1}">${f.enabled ? 'Disable' : 'Enable'}</button><button data-edit="${esc(f.id)}">Edit</button><button class="danger" data-del="${esc(f.id)}">Delete</button></div>` : '']),
      }), { cls: 's12', right: `${esc(fmtNum(d.held))} aggregates held${admin ? ' <button data-flush>Release now</button> <button class="primary" data-new>New filter</button>' : ''}` })}</div>`;
    return d;
  };
  let d = await load();
  on(body, 'click', '[data-new]', () => filterEditor(null, null, async () => { d = await load(); }));
  on(body, 'click', '[data-edit]', (e, b) => filterEditor(d.filters.find((f) => f.id === b.dataset.edit), b.dataset.edit, async () => { d = await load(); }));
  on(body, 'click', '[data-toggle]', async (e, b) => {
    if (await attempt(() => api.patch('/api/noise/filters/' + encodeURIComponent(b.dataset.toggle), { enabled: b.dataset.on === '1' }), 'Filter updated')) d = await load();
  });
  on(body, 'click', '[data-del]', async (e, b) => {
    if (await confirmDialog(`Delete the filter ${b.dataset.del}? Its events are stored again from now on.`, 'Delete')
      && await attempt(() => api.del('/api/noise/filters/' + encodeURIComponent(b.dataset.del)), 'Filter deleted')) d = await load();
  });
  on(body, 'click', '[data-flush]', async () => {
    const r = await attempt(() => api.post('/api/noise/flush', {}));
    if (r) { toast(`${r.released} aggregates stored`); d = await load(); }
  });
}

async function suppressions(ctx, body) {
  const load = async () => {
    const [s, sup, t] = await Promise.all([api.get('/api/noise/suppressions'), api.get('/api/noise/suppressed' + qs({ limit: 50 })), api.get('/api/noise/throttles')]);
    const work = canWork(ctx.me);
    const admin = isAdmin(ctx.me);
    body.innerHTML = `<div class="grid">
      ${card('Suppressions', tableHTML({
        head: ['Suppression', 'Scope', 'Conditions', 'Suppressed 24h', '7d', 'Author', 'Expires', ''],
        empty: 'No suppressions.',
        rows: s.suppressions.map((x) => [`${onOff(x.enabled && x.active)} <b>${esc(x.name)}</b><div class="faint small wrap-any">${esc(x.reason)}</div>`,
          { h: esc(x.rule || x.tag), c: 'm' }, { h: esc(formatConditions(x.conditions)).replace(/\n/g, '<br>'), c: 'm wrap-any' },
          { h: esc(fmtNum(x.suppressed_24h)), c: 'n' }, { h: esc(fmtNum(x.suppressed_7d)), c: 'n' }, esc(x.author),
          { h: x.expires ? esc(fmtTime(x.expires)) : '<span class="faint">never</span>', c: 'm' },
          x.origin === 'baseline' ? `<a href="${buildHash(['noise', 'baseline'])}">baseline</a>`
            : work ? `<div class="btns"><button data-stoggle="${esc(x.id)}" data-on="${x.enabled ? 0 : 1}">${x.enabled ? 'Disable' : 'Enable'}</button><button data-sedit="${esc(x.id)}">Edit</button><button class="danger" data-sdel="${esc(x.id)}">Delete</button></div>` : '']),
      }), { cls: 's12', right: work ? '<button class="primary" data-snew>New suppression</button>' : '' })}
      ${card('Suppressed alerts', tableHTML({
        head: ['Time', 'Severity', 'Alert', 'Rule', 'By'],
        empty: 'Nothing suppressed in the last 7 days.',
        rows: sup.map((a) => [{ h: when(a.time), c: 'm' }, sevBadge(a.severity), esc(a.title), { h: esc(a.rule_id), c: 'm' }, { h: esc(a.suppression_id), c: 'm' }]),
      }), { cls: 's12', right: `<a href="${searchHref('kind=alert suppressed=true')}">search them</a>` })}
      ${card('Throttles', tableHTML({
        head: ['Rule', 'Window', 'Reason', 'Set by', ''],
        empty: t.default_seconds ? `Every rule: one open alert per ${fmtSecs(t.default_seconds)}.` : 'No throttles.',
        rows: t.throttles.map((x) => [{ h: esc(x.rule_id), c: 'm' }, esc(fmtSecs(x.window_secs)), esc(x.reason), esc(x.author), admin ? `<button class="danger" data-tdel="${esc(x.rule_id)}">Remove</button>` : '']),
      }) + (admin ? '<div class="row" style="margin-top:var(--sp-3)"><label class="field grow">Rule id (* for every rule)<input id="t-rule"></label><label class="field">Window (s)<input id="t-win" type="number" min="60" value="3600"></label><label class="field grow">Reason<input id="t-reason"></label><button data-tadd>Set throttle</button></div>' : ''), { cls: 's6', right: 'one open alert per rule and entities per window' })}
      ${card('Open throttle windows', tableHTML({
        head: ['Rule', 'Entities', 'Count', 'Last seen', 'Window ends'],
        empty: 'No repeats were folded.',
        rows: t.windows.map((w) => [{ h: esc(w.rule_id), c: 'm' }, { h: esc(w.entities), c: 'm wrap-any' }, { h: esc(fmtNum(w.count)), c: 'n' }, { h: when(w.last), c: 'm' }, { h: esc(fmtTime(w.window_end)), c: 'm' }]),
      }), { cls: 's6' })}
    </div>`;
    return s;
  };
  let s = await load();
  const reload = async () => { s = await load(); };
  on(body, 'click', '[data-snew]', () => suppressionEditor(null, null, reload));
  on(body, 'click', '[data-sedit]', (e, b) => suppressionEditor(s.suppressions.find((x) => x.id === b.dataset.sedit), b.dataset.sedit, reload));
  on(body, 'click', '[data-stoggle]', async (e, b) => {
    if (await attempt(() => api.patch('/api/noise/suppressions/' + encodeURIComponent(b.dataset.stoggle), { enabled: b.dataset.on === '1' }), 'Suppression updated')) reload();
  });
  on(body, 'click', '[data-sdel]', async (e, b) => {
    if (await confirmDialog(`Delete the suppression ${b.dataset.sdel}? Matching alerts reach the queue again.`, 'Delete')
      && await attempt(() => api.del('/api/noise/suppressions/' + encodeURIComponent(b.dataset.sdel)), 'Suppression deleted')) reload();
  });
  on(body, 'click', '[data-tadd]', async () => {
    const rule = $('#t-rule', body).value.trim();
    if (!rule) { toast('Name a rule id', 'bad'); return; }
    if (await attempt(() => api.put('/api/noise/throttles/' + encodeURIComponent(rule), { window_secs: Number($('#t-win', body).value), reason: $('#t-reason', body).value }), 'Throttle set')) reload();
  });
  on(body, 'click', '[data-tdel]', async (e, b) => {
    if (await attempt(() => api.del('/api/noise/throttles/' + encodeURIComponent(b.dataset.tdel)), 'Throttle removed')) reload();
  });
}

// ---------- learned baseline ----------

const STATUS_BADGE = { learning: 'unk', proposed: 'warn', refused: 'bad', active: 'ok', revoked: 'bad' };
const statusBadge = (st) => `<span class="badge ${STATUS_BADGE[st] || 'unk'}">${esc(st)}</span>`;
const scopeCell = (g) => ({ h: `<b>${esc(g.scope.rule_id)}</b><div class="mono small wrap-any">${esc(scopeText(g.scope))}</div>`, c: 'wrap-any' });

async function baselineView(ctx, body) {
  const load = async () => {
    const d = await api.get('/api/noise/baseline');
    const work = canWork(ctx.me);
    const admin = isAdmin(ctx.me);
    const s = d.settings;
    const n = (k) => fmtNum((d.counts || {})[k] || 0);
    const banners = [
      d.enabled ? '' : '<div class="banner stale"><div><b>Noise reduction is off</b><span>[noise] enabled = false in config.toml: baseline entries do not apply.</span></div></div>',
      d.intel.active ? '' : '<div class="banner stale" id="bl-intel"><div><b>Intel screening is inactive</b><span>The indicator store has no active indicators, so the guard cannot check entities against threat intel. It still checks alerts, incidents, deception, containment and geolocation. Turn on intel feeds to close this gap.</span></div></div>',
      d.geo.active ? '' : '<div class="banner stale"><div><b>Geolocation screening is inactive</b><span>No geolocation databases are loaded, so public addresses are not checked against denied countries and hosting networks.</span></div></div>',
    ].join('');
    const candidateActions = (g) => {
      const b = [];
      if (g.status === 'proposed' && admin) b.push(`<button class="primary" data-blapprove="${esc(g.id)}">Approve</button>`);
      if (g.status === 'proposed' && work) b.push(`<button data-blrevoke="${esc(g.id)}">Decline</button>`);
      if (g.status === 'refused' && admin) b.push(`<button data-blforget="${esc(g.id)}">Forget</button>`);
      return b.length ? `<div class="btns">${b.join('')}</div>` : '';
    };
    body.innerHTML = `${banners}
      <div class="grid-auto">
        ${statCard('Active', esc(n('active')), '', 'entries in force', '')}
        ${statCard('Proposed', esc(n('proposed')), '', 'wait for an admin', '')}
        ${statCard('Refused', esc(n('refused')), '', 'stopped by the guard or an escalation', '')}
        ${statCard('Learning', esc(n('learning')), '', `need ${esc(s.min_hours)} hours on ${esc(s.min_days)} days`, '')}
      </div>
      <div class="grid">
      ${card('How it works', `<p class="small">${esc(modeText(d.mode, d.public_mode))}</p>
        <p class="faint small">Alerts of eligible rules are grouped by rule and exact entities (network rules also by port). A group seen in ${esc(s.min_hours)} distinct hours on ${esc(s.min_days)} days within ${esc(s.lookback_days)} days, never escalated, becomes a candidate. The guard refuses any entity that matches an active indicator, was in an intel, deception, integrity or containment alert, a decoy touch, a containment record, a true-positive or open high incident, a denied country or hosting network, or a high alert of another rule; it checks active entries every minute and revokes them at once. Entries last ${esc(s.internal_expiry_days)} days (internal) or ${esc(s.public_expiry_days)} days (public) and renew while the pattern is seen.</p>`,
        { cls: 's12', right: `${d.last_run ? `last run ${when(d.last_run)}` : 'not run since start'}${admin ? ' <button data-blrun>Run now</button>' : ''}` })}
      ${card('Candidates', tableHTML({
        head: ['Status', 'Rule and scope', 'Seen', 'Alerts', 'Last seen', 'Why', ''],
        empty: 'Nothing is learning yet.',
        rows: d.candidates.map((g) => [statusBadge(g.status), scopeCell(g), { h: esc(progressText(g.evidence, s)), c: 'm' },
          { h: esc(fmtNum(g.evidence.alerts || g.alerts)), c: 'n' }, { h: when(g.last_seen), c: 'm' },
          { h: `${esc(g.note)}${g.internal ? '' : ' <span class="badge warn">public</span>'}`, c: 'wrap-any' }, candidateActions(g)]),
      }), { cls: 's12', right: 'proposed and refused first, then the most advanced learning groups' })}
      ${card('Active entries', tableHTML({
        head: ['Rule and scope', 'Evidence', 'Suppressed 24h', '7d', 'Guard', 'Expires', ''],
        empty: 'No baseline entries are in force.',
        rows: d.active.map((g) => [scopeCell(g),
          { h: `${esc(fmtNum(g.evidence.alerts))} alerts in ${esc(g.evidence.hours)} hours on ${esc(g.evidence.days)} days<div class="faint small">since ${esc(fmtTime(g.first_seen))}${g.approved_by ? `, approved by ${esc(g.approved_by)}` : ', made automatically'}</div>`, c: 'wrap-any' },
          { h: esc(fmtNum(g.suppressed_24h)), c: 'n' }, { h: esc(fmtNum(g.suppressed_7d)), c: 'n' },
          { h: `${esc(guardText(g.guard))}<div class="faint small">clean ${when(g.last_clean)}</div>`, c: 'wrap-any' },
          { h: g.expires ? esc(fmtTime(g.expires)) : '<span class="faint">never</span>', c: 'm' },
          work ? `<button class="danger" data-blrevoke="${esc(g.id)}">Revoke</button>` : '']),
      }), { cls: 's12', right: `<a href="${searchHref('kind=alert suppressed=true suppression_id=bl-*')}">search what they held</a>` })}
      ${card('Revoked', tableHTML({
        head: ['Rule and scope', 'Revoked', 'By', 'Reason', ''],
        empty: 'Nothing was revoked.',
        rows: d.revoked.map((g) => [scopeCell(g), { h: when(g.revoked), c: 'm' }, esc(g.revoked_by || ''), { h: esc(g.note), c: 'wrap-any' },
          admin ? `<button data-blforget="${esc(g.id)}">Forget</button>` : '']),
      }), { cls: 's12', right: 'not learned again until forgotten' })}
      ${card('Per-rule eligibility', tableHTML({
        head: ['Rule', 'Baseline', 'Why', 'Groups', ''],
        empty: 'No rules.',
        rows: d.rules.map((r) => [{ h: esc(r.rule_id), c: 'm' }, `<span class="badge ${r.eligible ? 'ok' : 'unk'}">${esc(eligibilityLabel(r))}</span>`, { h: esc(r.reason), c: 'wrap-any' }, { h: esc(fmtNum(r.groups)), c: 'n' },
          admin && r.source !== 'blocked' && !r.rule_id.endsWith('*') ? `<select data-blrule="${esc(r.rule_id)}" aria-label="Eligibility of ${esc(r.rule_id)}"><option value="default"${r.source === 'default' ? ' selected' : ''}>default</option><option value="in"${r.source === 'override' && r.eligible ? ' selected' : ''}>opt in</option><option value="out"${r.source === 'override' && !r.eligible ? ' selected' : ''}>opt out</option></select>` : '']),
      }) + (admin ? '<div class="row" style="margin-top:var(--sp-3)"><label class="field grow">Opt a rule in (high and critical alerts count too)<input id="bl-rule" placeholder="sigma-..."></label><button data-blruleadd>Opt in</button></div>' : ''),
      { cls: 's12', right: 'intel, deception, integrity, containment, patching and crown-jewel rules are never baselined' })}
      </div>`;
  };
  await load();
  const act = async (fn, msg) => { if (await attempt(fn, msg)) load(); };
  on(body, 'click', '[data-blrun]', async () => {
    const r = await attempt(() => api.post('/api/noise/baseline/run', {}));
    if (r) { toast(`${r.activated.length} made, ${r.proposed.length} proposed, ${r.refused.length} refused, ${r.revoked_ids.length} revoked`); load(); }
  });
  on(body, 'click', '[data-blapprove]', (e, b) => act(() => api.post(`/api/noise/baseline/${encodeURIComponent(b.dataset.blapprove)}/approve`, {}), 'Baseline approved'));
  on(body, 'click', '[data-blrevoke]', async (e, b) => {
    if (await confirmDialog(`Revoke ${b.dataset.blrevoke}? Its alerts reach the queue again, and it is not learned again until forgotten.`, 'Revoke')) {
      act(() => api.post(`/api/noise/baseline/${encodeURIComponent(b.dataset.blrevoke)}/revoke`, { reason: '' }), 'Baseline revoked');
    }
  });
  on(body, 'click', '[data-blforget]', (e, b) => act(() => api.del(`/api/noise/baseline/${encodeURIComponent(b.dataset.blforget)}`), 'Forgotten; it may be learned again'));
  on(body, 'change', '[data-blrule]', (e, sel) => {
    const eligible = sel.value === 'default' ? null : sel.value === 'in';
    act(() => api.put(`/api/noise/baseline/rules/${encodeURIComponent(sel.dataset.blrule)}`, { eligible }), 'Eligibility saved');
  });
  on(body, 'click', '[data-blruleadd]', () => {
    const rule = $('#bl-rule', body).value.trim();
    if (!rule) { toast('Name a rule id', 'bad'); return; }
    act(() => api.put(`/api/noise/baseline/rules/${encodeURIComponent(rule)}`, { eligible: true }), 'Rule opted in');
  });
}

const KIND_HINT = {
  host: 'host name', ip: 'address or CIDR', domain: 'domain (covers subdomains)', process: 'path or name, * allowed',
  user: 'user name', service: 'dst:port, src>dst:port or dst:port/tcp',
};

async function knownGood(ctx, body) {
  const load = async () => {
    const d = await api.get('/api/noise/known-good');
    const admin = isAdmin(ctx.me);
    body.innerHTML = `<div class="grid">${card('Known-good lists', tableHTML({
      head: ['List', 'Value', 'Note', 'Added by', 'Expires', ''],
      empty: 'The lists are empty. Expected services, backup hosts and scanners go here.',
      rows: d.entries.map((e) => [`<span class="badge">${esc(e.kind)}</span>`, { h: esc(e.value), c: 'm wrap-any' }, esc(e.note), esc(e.author),
        { h: e.expires ? esc(fmtTime(e.expires)) : '<span class="faint">never</span>', c: 'm' }, admin ? `<button class="danger" data-kdel="${esc(e.id)}">Remove</button>` : '']),
    }) + (admin ? `<div class="row" style="margin-top:var(--sp-3)"><label class="field">List<select id="k-kind">${LIST_KINDS.map((k) => `<option>${k}</option>`).join('')}</select></label><label class="field grow">Value<input id="k-value" placeholder="${esc(KIND_HINT.host)}"></label><label class="field grow">Note<input id="k-note"></label><button class="primary" data-kadd>Add</button></div>` : ''),
    { cls: 's8', right: 'events that hit a list get a known-good:<list> tag before detection' })}
    ${card('Network analytics', `<p class="faint small">Never scored as beacons or new destinations: the config's known_good plus the ip list here.</p>${(d.ndr_known_good || []).map((n) => `<div class="mono small">${esc(n)}</div>`).join('') || '<p class="empty">none</p>'}`, { cls: 's4' })}</div>`;
  };
  await load();
  on(body, 'change', '#k-kind', (e, s) => { $('#k-value', body).placeholder = KIND_HINT[s.value] || ''; });
  on(body, 'click', '[data-kadd]', async () => {
    const body2 = { kind: $('#k-kind', body).value, value: $('#k-value', body).value.trim(), note: $('#k-note', body).value.trim() };
    if (!body2.value) { toast('Give a value', 'bad'); return; }
    if (await attempt(() => api.post('/api/noise/known-good', body2), 'Added')) load();
  });
  on(body, 'click', '[data-kdel]', async (e, b) => {
    if (await attempt(() => api.del('/api/noise/known-good/' + encodeURIComponent(b.dataset.kdel)), 'Removed')) load();
  });
}

async function edge(ctx, body) {
  const load = async () => {
    const d = await api.get('/api/noise/edge');
    const f = d.filter || {};
    const admin = isAdmin(ctx.me);
    const dis = admin ? '' : ' disabled';
    body.innerHTML = `<div class="grid">
      ${card('Edge filter', `<form id="edge" class="stack">
        <label class="field">Event kinds agents and sensors skip (ndr.arp, ndr.dhcp)<input name="skip_kinds" value="${esc((f.skip_kinds || []).join(', '))}"${dis}></label>
        <label class="field">Hosts to ignore<input name="ignore_hosts" value="${esc((f.ignore_hosts || []).join(', '))}"${dis}></label>
        <label class="field">Networks to ignore (CIDR)<input name="ignore_nets" value="${esc((f.ignore_nets || []).join(', '))}"${dis}></label>
        <label class="field">Ports to ignore<input name="ignore_ports" value="${esc((f.ignore_ports || []).join(', '))}"${dis}></label>
        <label class="field">Sensor capture filter (BPF-style: host, net, port, portrange, tcp, udp, arp, broadcast, and, or, not)<input name="capture_filter" value="${esc(f.capture_filter || '')}"${dis}></label>
        <div id="cap-check" class="faint small">The sensor applies it in its packet loop (${esc(d.capture_filter_mode)}); security events are never skipped.</div>
        ${admin ? '<div class="btns"><button type="button" data-check>Check capture filter</button><button class="primary" type="submit">Push to agents</button></div>' : ''}
      </form>`, { cls: 's6', right: `policy ${esc(d.policy_version)}${d.author ? ` by ${esc(d.author)}` : ''}` })}
      ${card('Standalone sensors', `<p class="faint small">Sensors without an agent read [sensor.filter] from their own config.toml:</p><pre class="json">${esc(d.sensor_toml)}</pre>`, { cls: 's6' })}
      ${card('Agents', tableHTML({
        head: ['Agent', 'Policy', 'Skipped', 'By kind'],
        empty: 'No agents enrolled.',
        rows: d.agents.map((a) => [`${esc(a.hostname)}${a.online ? '' : ' <span class="badge unk">offline</span>'}${a.error ? ` <span class="badge bad" title="${esc(a.error)}">filter error</span>` : ''}`,
          a.current ? '<span class="badge ok">current</span>' : '<span class="badge warn">pending</span>', { h: esc(fmtNum(a.filtered)), c: 'n' },
          { h: Object.entries(a.counters).map(([k, n]) => `${esc(k)} ${esc(fmtNum(n))}`).join(', ') || '-', c: 'm wrap-any' }]),
      }), { cls: 's6', right: 'counted since each agent started' })}
      ${card('Sensors', tableHTML({
        head: ['Sensor', 'Reported', 'Packets dropped', 'Events skipped', 'By kind'],
        empty: 'No sensor has reported filter counts in the last day.',
        rows: d.sensors.map((x) => [esc(x.host), { h: when(x.time), c: 'm' }, { h: esc(fmtNum(x.packets)), c: 'n' }, { h: esc(fmtNum(x.events)), c: 'n' },
          { h: Object.entries(x.kinds).map(([k, n]) => `${esc(k)} ${esc(fmtNum(n))}`).join(', ') || '-', c: 'm wrap-any' }]),
      }), { cls: 's6' })}
    </div>`;
  };
  await load();
  const form = () => Object.fromEntries(new FormData($('#edge', body)).entries());
  on(body, 'click', '[data-check]', async () => {
    const r = await attempt(() => api.post('/api/noise/edge/check', { capture_filter: form().capture_filter || '' }));
    if (r) $('#cap-check', body).innerHTML = r.ok ? '<span class="t-ok">The capture filter is valid.</span>' : `<span class="t-bad">At ${esc(r.at)}: ${esc(r.error)}</span>`;
  });
  body.addEventListener('submit', async (e) => {
    if (!e.target.closest('#edge')) return;
    e.preventDefault();
    const { filter, error } = edgeFrom(form());
    if (error) { toast(error, 'bad'); return; }
    if (await attempt(() => api.put('/api/noise/edge', filter), 'Edge filter pushed; agents pick it up at their next policy fetch')) load();
  });
}

async function changes(ctx, body) {
  const rows = await api.get('/api/noise/changes' + qs({ limit: 200 }));
  body.innerHTML = `<div class="grid">${card('Who changed what', tableHTML({
    head: ['Time', 'User', 'Change', 'Target', 'Detail'],
    empty: 'No noise settings were changed yet.',
    rows: rows.map((a) => [{ h: esc(fmtTime(a.time)), c: 'm' }, esc(a.user), esc(a.action), { h: esc(a.target), c: 'm' }, { h: esc(a.detail), c: 'wrap-any' }]),
  }), { cls: 's12', right: 'filters, suppressions, baseline, throttles, known-good and edge filters' })}</div>`;
}

const RENDER = { insight, filters, suppressions, baseline: baselineView, 'known-good': knownGood, edge, changes };

export async function render(ctx) {
  const view = RENDER[ctx.route.parts[0]] ? ctx.route.parts[0] : 'insight';
  ctx.el.innerHTML = pageTitle('Noise', 'What fills storage and the alert queue, and what cuts it')
    + tabs(view) + `<div id="body" class="stack">${loadingHTML}</div>`;
  const body = $('#body', ctx.el);
  try { await RENDER[view](ctx, body); } catch (e) { body.innerHTML = errorBanner(e.message || String(e)); }
}
