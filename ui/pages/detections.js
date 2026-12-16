import { api } from '../api.js';
import { esc, sevBadge, fmtTime, buildHash, searchHref } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, toast, attempt, confirmDialog } from '../ui.js';
import { analystPanel, analystStatus } from '../analyst.js';
import { sigmaTab } from '../sigma.js';

const TEMPLATE = `id: custom-example
title: Example rule
severity: medium
risk: 20
techniques: [T1110]
description: Why this matters, in a sentence.
detection:
  selection:
    action: login_failure
  condition: selection
threshold:
  count: 5
  within: 5m
  by: [src_ip]
`;

// Shade 0.12 to 0.55 by how many rules cover a technique, relative to the best covered one; text stays readable on it.
export const shade = (n, max) => (n <= 0 ? 0 : Math.round((0.12 + 0.43 * (n / Math.max(max, 1))) * 100) / 100);

async function rules(el, technique) {
  let list = await api.get('/api/rules');
  if (technique) list = list.filter((r) => (r.techniques || []).some((t) => t === technique || t.startsWith(technique + '.')));
  el.insertAdjacentHTML('beforeend', card('Rules', tableHTML({
    head: ['On', 'Rule', 'Kind', 'Severity', 'Risk', 'Techniques', 'Hits 24h', 'Source'],
    empty: 'No rules loaded.',
    rows: list.map((r) => [
      `<label class="check"><input type="checkbox" data-toggle="${esc(r.id)}"${r.enabled ? ' checked' : ''} aria-label="Enable ${esc(r.id)}"></label>`,
      `<a href="${buildHash(['detections', r.id])}">${esc(r.title)}</a><div class="faint small mono">${esc(r.id)}</div>`,
      esc(r.kind), sevBadge(r.severity), { h: String(r.risk), c: 'n' },
      (r.techniques || []).map((t) => `<span class="badge violet">${esc(t)}</span>`).join(' '),
      { h: r.hits_24h ? `<a href="${searchHref('rule_id=' + r.id, '-24h')}">${r.hits_24h}</a>` : '0', c: 'n' },
      `<span class="badge ${r.source === 'custom' ? 'working' : 'unk'}">${esc(r.source)}</span>`,
    ]),
  }), { right: `${technique ? `<span class="badge violet">${esc(technique)}</span> <a href="#/detections">clear</a> ` : ''}<a class="btn" href="#/detections/new">New rule</a>` }));
  on(el, 'change', '[data-toggle]', async (ev, cb) => {
    const ok = await attempt(() => api.patch('/api/rules/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Rule enabled' : 'Rule disabled');
    if (!ok) cb.checked = !cb.checked;
  });
}

// The validated state from detection validation runs, by technique id.
export function validatedMap(cov) {
  const out = new Map();
  for (const t of (cov && cov.techniques) || []) if (t.state === 'validated') out.set(t.id, t);
  return out;
}

// Extra cell class and tooltip text for a technique's validated state.
export function validatedCell(v) {
  if (!v) return { cls: '', note: '' };
  const day = String(v.validated.at).slice(0, 10);
  return v.failing
    ? { cls: ' val-fail', note: `; validated ${day}, missed since` }
    : { cls: ' val', note: `; validated ${day}` };
}

async function matrix(el) {
  const [m, cov] = await Promise.all([api.get('/api/attack'), api.get('/api/validation/coverage').catch(() => null)]);
  const val = validatedMap(cov);
  const max = Math.max(1, ...m.tactics.flatMap((t) => t.techniques.map((x) => x.rules)));
  const total = m.tactics.flatMap((t) => t.techniques);
  const covered = total.filter((t) => t.rules > 0).length;
  const proved = total.filter((t) => val.has(t.id)).length;
  const legend = cov ? `<div class="legend inline small"><div><span class="tcell val sw"></span> validated</div><div><span class="tcell val-fail sw"></span> validated, then missed</div><div><a href="#/validation?tab=gaps">gaps</a></div></div>` : '';
  el.insertAdjacentHTML('beforeend', card('ATT&CK coverage', `${legend}<div class="matrix">${m.tactics.map((t) => `<div class="col"><h4>${esc(t.name)}</h4>${t.techniques.map((x) => { const v = validatedCell(val.get(x.id)); return `<a class="tcell${x.rules ? '' : ' zero'}${v.cls}" style="--shade:${shade(x.rules, max)}" href="${buildHash(['detections'], { technique: x.id })}" title="${esc(x.id)} ${esc(x.name)}: ${x.rules} rule${x.rules === 1 ? '' : 's'}${esc(v.note)}"><span>${esc(x.id)} ${esc(x.name)}</span><b>${x.rules || ''}</b></a>`; }).join('')}</div>`).join('')}</div>`, { right: `${covered} of ${total.length} techniques covered${cov ? `, ${proved} validated` : ''}` }));
}

async function editor(el, id) {
  const isNew = id === 'new';
  let rule = { yaml: TEMPLATE, rule: { id: '' } };
  if (!isNew) rule = await api.get('/api/rules/' + encodeURIComponent(id));
  const custom = isNew || (rule.rule && rule.rule.source !== 'shipped');
  const ap = isNew ? null : analystPanel({ tasks: ['explain_rule'], id, status: await analystStatus(), question: false });
  el.innerHTML = pageTitle(isNew ? 'New rule' : (rule.rule.title || id), isNew ? 'custom rule' : id, '<a class="btn" href="#/detections">All rules</a>')
    + card('Rule YAML', `<div class="editor"><pre class="ln" id="ln" aria-hidden="true"></pre><textarea id="yaml" spellcheck="false" aria-label="Rule YAML"></textarea></div>
      <div id="yerr" class="qerr" hidden></div>
      <div class="btns" style="margin-top:var(--sp-3)"><button id="test">Test against the last 24 hours</button><button class="primary" id="save">Save</button>${!isNew && custom ? '<button class="danger" id="del">Delete</button>' : ''}</div>`)
    + '<div id="testout"></div>'
    + (ap ? ap.html() : '');
  const ta = $('#yaml', el);
  const ln = $('#ln', el);
  ta.value = rule.yaml;
  let badLine = 0;
  const paint = () => {
    const n = ta.value.split('\n').length;
    ln.innerHTML = Array.from({ length: n }, (_, i) => (i + 1 === badLine ? `<span class="bad">${i + 1}</span>` : String(i + 1))).join('\n');
    ln.scrollTop = ta.scrollTop;
  };
  const showErr = (e) => {
    badLine = Number(e.body && e.body.line) || 0;
    const box = $('#yerr', el);
    box.textContent = e.message + (badLine ? ` (line ${badLine})` : '');
    box.hidden = false;
    paint();
  };
  ta.addEventListener('input', () => { badLine = 0; $('#yerr', el).hidden = true; paint(); });
  ta.addEventListener('scroll', () => { ln.scrollTop = ta.scrollTop; });
  paint();
  $('#test', el).onclick = async () => {
    try {
      const r = await api.post('/api/rules/test', { yaml: ta.value, from: '-24h', to: 'now' });
      $('#testout', el).innerHTML = card('Test result', `<p>${r.hits ? `<b>${r.hits}</b> hit${r.hits === 1 ? '' : 's'} in the last 24 hours.` : 'No hits in the last 24 hours.'}</p>${r.sample.length ? tableHTML({ head: ['Time', 'Host', 'Message'], rows: r.sample.map((e) => [{ h: esc(fmtTime(e.time)), c: 'm' }, esc(e.host), { h: esc(e.message), c: 'wrap-any' }]) }) : ''}`);
      badLine = 0; $('#yerr', el).hidden = true; paint();
    } catch (e) { showErr(e); }
  };
  $('#save', el).onclick = async () => {
    const m = /^id:\s*(\S+)/m.exec(ta.value);
    const rid = isNew ? (m && m[1]) : id;
    if (!rid) { toast('The YAML needs an id: line', 'bad'); return; }
    try {
      await api.put('/api/rules/' + encodeURIComponent(rid), { yaml: ta.value });
      toast('Rule saved');
      badLine = 0; $('#yerr', el).hidden = true; paint();
      if (isNew) location.hash = buildHash(['detections', rid]);
    } catch (e) { if (e.status === 400) showErr(e); else toast(e.message, 'bad'); }
  };
  const del = $('#del', el);
  if (del) del.onclick = async () => {
    if (await confirmDialog(`Delete the rule ${id}? This cannot be undone.`, 'Delete') && await attempt(() => api.del('/api/rules/' + encodeURIComponent(id)), 'Rule deleted')) location.hash = '#/detections';
  };
  return ap ? ap.bind(el) : undefined;
}

export async function render(ctx) {
  const el = ctx.el;
  try {
    if (ctx.route.parts[0]) return await editor(el, ctx.route.parts[0]);
    const tab = ['attack', 'sigma'].includes(ctx.route.query.tab) ? ctx.route.query.tab : 'rules';
    el.innerHTML = pageTitle('Detections', 'Rules, Sigma library, hits and ATT&CK coverage')
      + `<div class="tabs" role="tablist"><button role="tab" aria-selected="${tab === 'rules'}" data-t="rules">Rules</button><button role="tab" aria-selected="${tab === 'sigma'}" data-t="sigma">Sigma library</button><button role="tab" aria-selected="${tab === 'attack'}" data-t="attack">ATT&CK coverage</button></div>`;
    on(el, 'click', '[data-t]', (e, b) => { location.hash = buildHash(['detections'], b.dataset.t === 'rules' ? {} : { tab: b.dataset.t }); });
    if (tab === 'attack') await matrix(el); else if (tab === 'sigma') await sigmaTab(el, ctx); else await rules(el, ctx.route.query.technique);
  } catch (e) { el.innerHTML = errorBanner(e.message); }
}
