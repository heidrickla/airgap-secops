import { api, qs } from '../api.js';
import { esc, sevBadge, fmtTime, ago, entityHref, buildHash, searchHref, SEVERITIES, eventsQuery } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, jsonView } from '../ui.js';
import { storylineView, hasNodes } from '../storyline.js';
import { analystPanel, analystStatus } from '../analyst.js';
import { canContain, containDialog, blackholeDialog, blackholeTargets, blackholeButton } from '../contain.js';
import { deceptionTag } from '../deception-lib.js';
import { winlogView } from '../winlog.js';

const entLinks = (list) => (list || []).map((e) => `<a class="ent" href="${entityHref(e)}">${esc(e.kind + ':' + e.value)}</a>`).join(' ');
const techs = (list) => (list || []).map((t) => `<span class="badge violet" title="${esc(t.tactic)}">${esc(t.id)}</span>`).join(' ');

// The storyline is optional: with EDR off or no agent data the call fails or is empty and the page stays as it was.
async function storyOf(query) {
  try { const s = await api.get('/api/edr/storyline' + qs(query)); return hasNodes(s) ? s : null; } catch { return null; }
}

async function detail(el, id, me) {
  const [d, story, status] = await Promise.all([api.get('/api/alerts/' + encodeURIComponent(id)), storyOf({ alert: id }), analystStatus()]);
  const ap = analystPanel({ tasks: ['alert_summary', 'alert_next_steps'], id, status });
  const a = d.alert;
  const sl = story ? storylineView(story, { me, incidentId: d.alert.incident_id || '' }) : null;
  el.innerHTML = pageTitle(a.title, `${fmtTime(a.time)}, rule ${a.rule_id}`, '<a class="btn" href="#/alerts">Back to alerts</a>')
    + `<div class="grid">
      ${card('Alert', `<div class="kv"><span>Severity</span><b>${sevBadge(a.severity)}${deceptionTag(a)}</b><span>Risk</span><b>${a.risk} points</b><span>Rule</span><b>${esc(a.rule_id)}</b><span>Techniques</span><b>${techs(a.techniques) || '-'}</b><span>Entities</span><b>${entLinks(a.entities) || '-'}</b><span>Incident</span><b>${a.incident_id ? `<a href="${buildHash(['incidents', a.incident_id])}">Open the incident</a>` : 'not grouped yet'}</b></div><p>${esc(a.summary)}</p><div class="btns"><a class="btn" href="${searchHref(eventsQuery(a.event_ids), '-30d')}">Search for its events</a>${canContain(me.role) ? '<button class="danger" id="contain">Contain</button>' + blackholeTargets(a.entities).map((t) => blackholeButton(t)).join('') : ''}</div>`, { cls: 's5' })}
      ${card('Triggering events', d.events.length ? tableHTML({ head: ['Time', 'Host', 'Message'], rows: d.events.map((e) => [{ h: esc(fmtTime(e.time)), c: 'm' }, esc(e.host), { h: esc(e.message), c: 'wrap-any' }]) }) + d.events.map(winlogView).join('') + `<details><summary class="dim">Raw JSON</summary>${jsonView(d.events)}</details>` : '<p class="empty">The events are older than the retention window.</p>', { cls: 's7' })}
      ${sl ? sl.html() : ''}
      ${ap.html()}
    </div>`;
  on(el, 'click', '#contain', () => containDialog({ alertId: a.id }));
  on(el, 'click', '[data-blackhole]', (ev, b) => blackholeDialog({ target: b.dataset.blackhole, alertId: a.id }));
  const offs = [ap.bind(el), ...(sl ? [sl.bind(el)] : [])];
  return () => offs.forEach((f) => f());
}

async function list(el, query) {
  const f = { severity: query.severity || '', rule: query.rule || '', entity: query.entity || '', status: query.status || '' };
  el.innerHTML = pageTitle('Alerts', 'Detections that fired, newest first')
    + `<div class="card"><div class="toolbar">
        <div class="chips" id="sev" role="group" aria-label="Severity"><button data-s="" class="${f.severity ? '' : 'on'}">All</button>${SEVERITIES.slice(0, 4).map((s) => `<button data-s="${s}" class="${f.severity === s ? 'on' : ''}">${s}</button>`).join('')}</div>
        <label class="field grow">Rule<input id="rule" value="${esc(f.rule)}" placeholder="rule id"></label>
        <label class="field grow">Entity<input id="entity" value="${esc(f.entity)}" placeholder="user:root"></label>
        <label class="field">Status<select id="status"><option value="">any</option>${['open', 'closed'].map((s) => `<option${f.status === s ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
      </div></div><div id="rows" class="card"></div>`;
  async function load() {
    const rows = $('#rows', el);
    try {
      const alerts = await api.get('/api/alerts' + qs({ ...f, limit: 200 }));
      rows.innerHTML = tableHTML({
        head: ['Time', 'Severity', 'Title', 'Rule', 'Entities', 'Incident', ''],
        empty: 'No alerts match these filters.',
        rows: alerts.map((a) => [
          { h: `<span title="${esc(fmtTime(a.time))}">${esc(ago(a.time))}</span>`, c: 'm' },
          sevBadge(a.severity),
          `<a href="${buildHash(['alerts', a.id])}">${esc(a.title)}</a>${deceptionTag(a)}`,
          { h: esc(a.rule_id), c: 'm' },
          { h: entLinks(a.entities), c: 'wrap-any' },
          a.incident_id ? `<a href="${buildHash(['incidents', a.incident_id])}">incident</a>` : '<span class="faint">none</span>',
          `<a href="${searchHref(eventsQuery(a.event_ids), '-30d')}">events</a>`,
        ]),
      });
    } catch (e) { rows.innerHTML = errorBanner(e.message); }
  }
  const refresh = () => { history.replaceState(null, '', buildHash(['alerts'], f)); load(); };
  on(el, 'click', '#sev button', (ev, b) => { f.severity = b.dataset.s; $$all(el, '#sev button').forEach((x) => x.classList.toggle('on', x === b)); refresh(); });
  let t;
  for (const k of ['rule', 'entity']) $('#' + k, el).oninput = (e) => { f[k] = e.target.value.trim(); clearTimeout(t); t = setTimeout(refresh, 300); };
  $('#status', el).onchange = (e) => { f.status = e.target.value; refresh(); };
  await load();
}
const $$all = (root, sel) => [...root.querySelectorAll(sel)];

export async function render(ctx) {
  try {
    if (ctx.route.parts[0]) return await detail(ctx.el, ctx.route.parts[0], ctx.me);
    await list(ctx.el, ctx.route.query);
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
