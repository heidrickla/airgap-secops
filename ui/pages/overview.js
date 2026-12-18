import { api } from '../api.js';
import { esc, sevBadge, entityHref, fmtNum, fmtMinutes, fmtBytes, ago, SEVERITIES, sevColor, buildHash } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner } from '../ui.js';
import { sparklineSVG, barChartSVG } from '../charts.js';

function draw(el, d) {
  const sev = d.incidents.open_by_severity || {};
  const open = Object.values(sev).reduce((a, b) => a + b, 0);
  const maxSev = Math.max(...Object.values(sev), 1);
  const bars = SEVERITIES.filter((s) => s in sev).map((s) => `<div class="row"><span class="lab">${esc(s)}</span><div class="bar"><b style="width:${(sev[s] / maxSev) * 100}%;background:${sevColor(s)}"></b></div><span class="n">${sev[s]}</span></div>`).join('');
  const perMin = d.ingest.per_minute.map((p) => p.count);
  const total = perMin.reduce((a, b) => a + b, 0);
  const last = perMin.length ? perMin[perMin.length - 1] : 0;
  const alerts = tableHTML({
    head: ['Time', 'Severity', 'Rule', 'Entities'],
    empty: 'No alerts yet. Detections raise one when a rule matches.',
    rows: d.recent_alerts.map((a) => [
      { h: esc(ago(a.time)), c: 'm' },
      sevBadge(a.severity),
      `<a href="${buildHash(['alerts', a.id])}">${esc(a.title)}</a>`,
      (a.entities || []).slice(0, 3).map((e) => `<a class="ent" href="${entityHref(e)}">${esc(e.kind + ':' + e.value)}</a>`).join(' '),
    ]),
  });
  const risky = tableHTML({
    head: ['Entity', 'Score'],
    empty: 'No entity has risk yet.',
    rows: d.top_entities.map((e) => [`<a class="ent" href="${entityHref(e.entity)}">${esc(e.entity)}</a>`, { h: `<span class="score">${fmtNum(e.score)}</span>`, c: 'n' }]),
  });
  const firstRun = !d.storage.events && !d.ingest.by_source.length;
  el.innerHTML = pageTitle('Overview', `${d.storage.days} days, ${fmtNum(d.storage.events)} events, ${fmtBytes(d.storage.bytes)} stored`,
    firstRun ? '<a class="btn primary" href="#/sources">Connect your first log source</a>' : '')
    + `<div class="grid">
      ${statCard('Open incidents', open, '', 'across all severities', 's3', `<div class="bar thin"><b class="${sev.critical ? 'f-bad' : 'f-ok'}" style="width:${Math.min(100, open * 10)}%"></b></div>`)}
      ${statCard('Overdue', d.incidents.overdue, '', 'past their SLA due time', 's3', `<div class="bar thin"><b class="${d.incidents.overdue ? 'f-bad' : 'f-ok'}" style="width:${d.incidents.overdue ? 100 : 0}%"></b></div>`)}
      ${statCard('MTTA', fmtMinutes(d.incidents.mtta_minutes), '', 'mean time to acknowledge')}
      ${statCard('MTTR', fmtMinutes(d.incidents.mttr_minutes), '', 'mean time to resolve')}
      ${card('Open by severity', `<div class="sev-bars">${bars || '<p class="empty">No open incidents.</p>'}</div>`, { cls: 's4' })}
      ${card('Ingest rate', sparklineSVG(perMin) + `<div class="kpi-line small dim"><span>now ${fmtNum(last)} per min</span><span>${fmtNum(total)} in the last ${perMin.length} min</span></div>`, { cls: 's4', right: 'events per minute' })}
      ${card('Events by source', barChartSVG(d.ingest.by_source.map((s) => ({ label: s.source, value: s.count })), { width: 340 }), { cls: 's4' })}
      ${card('Recent alerts', alerts, { cls: 's8', right: '<a href="#/alerts">all alerts</a>' })}
      ${card('Top risky entities', risky, { cls: 's4', right: '<a href="#/entities">leaderboard</a>' })}
    </div>`;
}

export async function render(ctx) {
  const el = ctx.el;
  async function load() {
    try { draw(el, await api.get('/api/overview')); } catch (e) { el.innerHTML = errorBanner(e.message); }
  }
  await load();
  const t = setInterval(load, 30000);
  return () => clearInterval(t);
}
