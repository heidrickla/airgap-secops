import { api } from '../api.js';
import { esc, sevBadge, statusBadge, fmtTime, ago, entityHref, buildHash, searchHref, entityQuery, fmtNum, incNumber } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, on, $ } from '../ui.js';
import { columnsSVG } from '../charts.js';
import { enrichable } from '../intel-lib.js';
import { enrichCard } from '../intel/enrich.js';
import { locationCard } from '../geo-admin.js';

async function board(el) {
  const rows = await api.get('/api/entities/risk?limit=100');
  const max = Math.max(...rows.map((r) => r.score), 1);
  let kind = '';
  const kinds = [...new Set(rows.map((r) => r.entity.split(':')[0]))];
  const paint = () => {
    const shown = rows.filter((r) => !kind || r.entity.startsWith(kind + ':'));
    $('#tbl', el).innerHTML = tableHTML({
      head: ['#', 'Entity', 'Risk', '', 'Findings'],
      empty: 'No entity carries risk. Scores rise as alerts fire and decay with a 24 hour half-life.',
      rows: shown.map((r, i) => [
        { h: String(i + 1), c: 'n' },
        `<a class="ent" href="${entityHref(r.entity)}">${esc(r.entity)}</a>`,
        { h: `<span class="score">${fmtNum(r.score)}</span>`, c: 'n' },
        `<div class="bar thin" style="min-width:120px"><b class="${r.score >= 100 ? 'f-bad' : r.score >= 50 ? 'f-warn' : 'f-ok'}" style="width:${(r.score / max) * 100}%"></b></div>`,
        { h: String(r.findings), c: 'n' },
      ]),
    });
  };
  el.innerHTML = pageTitle('Entities', 'Risk leaderboard: users, hosts and addresses by current risk')
    + `<div class="card"><div class="chips" id="kinds"><button data-k="" class="on">All<span class="n">${rows.length}</span></button>${kinds.map((k) => `<button data-k="${esc(k)}">${esc(k)}<span class="n">${rows.filter((r) => r.entity.startsWith(k + ':')).length}</span></button>`).join('')}</div></div>
    <div class="card"><div id="tbl"></div></div>`;
  paint();
  on(el, 'click', '#kinds button', (e, b) => { kind = b.dataset.k; el.querySelectorAll('#kinds button').forEach((x) => x.classList.toggle('on', x === b)); paint(); });
}

async function page(el, ent) {
  const d = await api.get('/api/entities/' + encodeURIComponent(ent).replace(/%3A/i, ':'));
  const ev = d.timeline.events;
  // Addresses, domains, hashes and URLs are also looked up in the intel store.
  const colon = d.entity.indexOf(':');
  const enrich = enrichable(d.entity.slice(0, colon)) ? await enrichCard(d.entity.slice(colon + 1)) : '';
  const where = d.entity.startsWith('ip:') ? await locationCard(d.entity.slice(3)) : '';
  el.innerHTML = pageTitle(d.entity, `first seen ${fmtTime(d.first_seen)}, last seen ${ago(d.last_seen)}`, `<a class="btn" href="#/entities">Leaderboard</a><a class="btn" href="${searchHref(entityQuery(d.entity), '-7d')}">Search events</a>`)
    + `<div class="grid">
      ${statCard('Risk score', fmtNum(d.score), '', d.score >= 100 ? 'above the alert threshold' : 'below the alert threshold', 's3', `<div class="bar thin"><b class="${d.score >= 100 ? 'f-bad' : d.score >= 50 ? 'f-warn' : 'f-ok'}" style="width:${Math.min(100, d.score)}%"></b></div>`)}
      ${statCard('Incidents', d.incidents.length, '', 'involving this entity', 's3')}
      ${statCard('Alerts', d.alerts.length, '', 'raised on it', 's3')}
      ${statCard('Intel matches', d.intel.length, '', d.intel.length ? 'known indicators' : 'none known', 's3')}
      ${where}
      ${enrich}
      ${card('Activity', columnsSVG(d.timeline.per_hour), { cls: 's12', right: 'events per hour' })}
      ${card('Recent events', tableHTML({ head: ['Time', 'Host', 'Message'], empty: 'No events in the retention window.', rows: ev.map((e) => [{ h: esc(fmtTime(e.time)), c: 'm' }, esc(e.host), { h: esc(e.message), c: 'wrap-any' }]) }), { cls: 's8' })}
      ${card('Related incidents', tableHTML({ head: ['ID', 'Title', 'Status'], empty: 'None.', rows: d.incidents.map((i) => [{ h: `<a href="${buildHash(['incidents', i.id])}">${incNumber(i.number)}</a>`, c: 'm' }, esc(i.title), statusBadge(i.status)]) }), { cls: 's4' })}
      ${card('Alerts', tableHTML({ head: ['Time', 'Severity', 'Alert'], empty: 'None.', rows: d.alerts.map((a) => [{ h: esc(ago(a.time)), c: 'm' }, sevBadge(a.severity), `<a href="${buildHash(['alerts', a.id])}">${esc(a.title)}</a>`]) }), { cls: 's6' })}
      ${card('Threat intel', tableHTML({ head: ['Type', 'Value', 'Source', 'Severity'], empty: 'No indicators match this entity.', rows: d.intel.map((i) => [esc(i.type), { h: esc(i.value), c: 'm wrap-any' }, esc(i.source), sevBadge(i.severity)]) }), { cls: 's6' })}
    </div>`;
}

export async function render(ctx) {
  try {
    if (ctx.route.parts[0]) await page(ctx.el, ctx.route.parts[0]);
    else await board(ctx.el);
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
