import { api } from '../api.js';
import { esc, fmtNum, fmtBytes, fmtTime, ago, searchHref } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner } from '../ui.js';
import { columnsSVG } from '../charts.js';
import { renderCrown } from '../crown.js';

export async function render(ctx) {
  const el = ctx.el;
  try {
    const d = await api.get('/api/sources');
    const g = d.graylog;
    const lagClass = g.error ? 'bad' : g.lag_seconds > 60 ? 'warn' : 'ok';
    const maxBytes = Math.max(1, ...d.retention.partitions.map((p) => p.bytes));
    el.innerHTML = pageTitle('Sources', 'What is sending logs, and what is kept')
      + `<div class="grid">
        ${statCard('Graylog lag', fmtNum(g.lag_seconds), 's', g.error ? 'pull is failing' : 'behind the live stream', 's3', `<div class="bar thin"><b class="f-${lagClass === 'ok' ? 'ok' : lagClass === 'warn' ? 'warn' : 'bad'}" style="width:${Math.min(100, g.lag_seconds)}%"></b></div>`)}
        ${statCard('Graylog events', fmtNum(g.events_1h), '', 'pulled in the last hour')}
        ${statCard('Listener events', fmtNum(d.listeners.reduce((s, l) => s + l.events_1h, 0)), '', 'received in the last hour')}
        ${statCard('Retention', d.retention.days, 'days', `${d.retention.partitions.length} day partitions on disk`)}
        ${g.error ? `<div class="banner error s12"><div><b>Graylog pull error</b><span>${esc(g.error)}</span></div><span class="t">${esc(ago(g.last_pull))}</span></div>` : ''}
        ${card('Listeners', tableHTML({
          head: ['Protocol', 'Port', 'Events 1h', 'Errors 1h'],
          empty: 'No listeners are configured.',
          rows: d.listeners.map((l) => [esc(l.proto.toUpperCase()), { h: String(l.port), c: 'n' }, { h: fmtNum(l.events_1h), c: 'n' }, { h: l.errors_1h ? `<span class="t-bad">${l.errors_1h}</span>` : '0', c: 'n' }]),
        }), { cls: 's5' })}
        ${card('Graylog pull', `<div class="kv"><span>URL</span><b>${esc(g.url)}</b><span>Cursor</span><b>${esc(g.cursor)}</b><span>Last pull</span><b>${esc(fmtTime(g.last_pull))} (${esc(ago(g.last_pull))})</b><span>Lag</span><b><span class="badge ${lagClass}">${fmtNum(g.lag_seconds)} s</span></b><span>Last error</span><b>${g.error ? `<span class="t-bad">${esc(g.error)}</span>` : 'none'}</b></div>`, { cls: 's7' })}
        ${card('Events by source and host', tableHTML({
          head: ['Source', 'Kind', 'Host', 'Last seen', 'Events 24h'],
          empty: 'No events yet.',
          rows: d.by_source.map((s) => [esc(s.source), esc(s.kind), `<a href="${searchHref('host=' + s.host)}">${esc(s.host)}</a>`, { h: esc(ago(s.last_seen)), c: 'm' }, { h: fmtNum(s.events_24h), c: 'n' }]),
        }), { cls: 's7' })}
        ${card('Retention by day', columnsSVG(d.retention.partitions.map((p) => ({ t: p.day, count: p.events })), { width: 480, height: 120 }) + tableHTML({
          head: ['Day', 'Events', 'Size', ''],
          rows: d.retention.partitions.slice().reverse().slice(0, 14).map((p) => [{ h: esc(p.day), c: 'm' }, { h: fmtNum(p.events), c: 'n' }, { h: fmtBytes(p.bytes), c: 'n' }, `<div class="bar thin" style="min-width:90px"><b style="width:${(p.bytes / maxBytes) * 100}%"></b></div>`]),
        }), { cls: 's5', right: 'newest 14 days listed' })}
      </div>`;
    await renderCrown(el.querySelector('.grid'), api);
  } catch (e) { el.innerHTML = errorBanner(e.message); }
}
