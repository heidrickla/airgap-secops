import { api } from '../api.js';
import { esc, fmtNum, fmtBytes, fmtTime, ago, searchHref } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner } from '../ui.js';
import { columnsSVG } from '../charts.js';
import { renderCrown } from '../crown.js';

function scope(address) {
  if (!address) return '';
  if (address === '::1' || address.startsWith('127.')) return 'This server';
  if (address === '0.0.0.0' || address === '::') return 'All interfaces';
  return esc(address);
}

export function localSourceCard(listeners) {
  const tcp = listeners.find(l => l.proto === 'syslog-tcp'
    && ['127.0.0.1', '0.0.0.0'].includes(l.address)
    && Number.isInteger(l.port) && l.port > 0 && l.port <= 65535);
  if (!tcp) return card('Connect a log source',
    '<p>Send logs to a matching address and port in Listeners. To accept local syslog messages, run <code>sudo airgap-secops setup --inputs</code> on the server. Choose a free TCP port, for example <code>127.0.0.1:1514</code>.</p>',
    { cls: 's6' });
  const command = `logger --tcp --server 127.0.0.1 --port ${tcp.port} --tag secops-setup 'First SecOps event'`;
  return card('Test a log source',
    `<p>Run this command in a terminal on the SecOps server.</p>
    <pre class="json"><code>${esc(command)}</code></pre>
    <p>Wait a few seconds, then select View syslog events and look for “First SecOps event”.</p>
    <div class="btns"><button type="button" id="copy-event">Copy command</button>
    <a class="btn primary" href="${searchHref('source=syslog', '-15m')}">View syslog events</a></div>
    <span class="small dim" role="status"></span>
    <p class="small dim">To change where SecOps listens, run <code>sudo airgap-secops setup --inputs</code> on the server.</p>`,
    { cls: 's6', id: 'source-start' });
}

export function sourcesHTML(d) {
  const g = d.graylog;
  const connected = g.enabled !== false;
  const lagClass = g.error ? 'bad' : g.lag_seconds > 60 ? 'warn' : 'ok';
  const maxBytes = Math.max(1, ...d.retention.partitions.map((p) => p.bytes));
  const summary = connected
    ? statCard('Graylog lag', fmtNum(g.lag_seconds), 's', g.error ? 'pull is failing' : 'behind the live stream', 's3', `<div class="bar thin"><b class="f-${lagClass}" style="width:${Math.min(100, g.lag_seconds)}%"></b></div>`)
      + statCard('Graylog events', fmtNum(g.events_1h), '', 'pulled in the last hour')
    : statCard('Active listeners', d.listeners.length, '', 'ready to receive logs')
      + statCard('Sending hosts', new Set(d.by_source.map(s => s.host)).size, '', 'seen in the last 24 hours');
  return pageTitle('Sources', 'What is sending logs, and what is kept')
    + `<div class="grid source-grid${!connected && !d.by_source.length ? ' new-source' : ''}">
      ${summary}
      ${statCard('Listener events', fmtNum(d.listeners.reduce((s, l) => s + l.events_1h, 0)), '', 'received in the last hour')}
      ${statCard('Retention', d.retention.days, 'days', d.retention.partitions.length === 1 ? '1 day of logs on disk' : `${d.retention.partitions.length} days of logs on disk`)}
      ${connected && g.error ? `<div class="banner error s12"><div><b>Graylog pull error</b><span>${esc(g.error)}</span></div><span class="t">${esc(ago(g.last_pull))}</span></div>` : ''}
      ${card('Listeners', tableHTML({
        head: ['Protocol', 'Port', 'Listening on', 'Events 1h', 'Errors 1h'],
        empty: 'No listeners are configured.',
        rows: d.listeners.map((l) => [esc(l.proto.toUpperCase()), { h: esc(String(l.port)), c: 'n' }, scope(l.address), { h: fmtNum(l.events_1h), c: 'n' }, { h: l.errors_1h ? `<span class="t-bad">${l.errors_1h}</span>` : '0', c: 'n' }]),
      }), { cls: 's6' })}
      ${connected ? card('Graylog pull', `<div class="kv"><span>URL</span><b>${esc(g.url)}</b><span>Cursor</span><b>${esc(g.cursor)}</b><span>Last pull</span><b>${esc(fmtTime(g.last_pull))} (${esc(ago(g.last_pull))})</b><span>Lag</span><b><span class="badge ${lagClass}">${fmtNum(g.lag_seconds)} s</span></b><span>Last error</span><b>${g.error ? `<span class="t-bad">${esc(g.error)}</span>` : 'none'}</b></div>`, { cls: 's6' }) : localSourceCard(d.listeners)}
      ${card('Events by source and host', tableHTML({
        head: ['Source', 'Kind', 'Host', 'Last seen', 'Events 24h'],
        empty: 'No recent messages. Counts restart with the service. Search includes stored events.',
        rows: d.by_source.map((s) => [esc(s.source), esc(s.kind), `<a href="${searchHref('host=' + s.host)}">${esc(s.host)}</a>`, { h: esc(ago(s.last_seen)), c: 'm' }, { h: fmtNum(s.events_24h), c: 'n' }]),
      }), { cls: 's7' })}
      ${card('Retention by day', columnsSVG(d.retention.partitions.map((p) => ({ t: p.day, count: p.events })), { width: 480, height: 120 }) + tableHTML({
        head: ['Day', 'Events', 'Size', ''],
        rows: d.retention.partitions.slice().reverse().slice(0, 14).map((p) => [{ h: esc(p.day), c: 'm' }, { h: fmtNum(p.events), c: 'n' }, { h: fmtBytes(p.bytes), c: 'n' }, `<div class="bar thin" style="min-width:90px"><b style="width:${(p.bytes / maxBytes) * 100}%"></b></div>`]),
      }), { cls: 's5', right: 'newest 14 days listed' })}
    </div>`;
}

export async function render(ctx) {
  const el = ctx.el;
  try {
    el.innerHTML = sourcesHTML(await api.get('/api/sources'));
    const start = el.querySelector('#source-start');
    start?.querySelector('#copy-event').addEventListener('click', async () => {
      const note = start.querySelector('[role=status]');
      try {
        await navigator.clipboard.writeText(start.querySelector('pre code').textContent);
        note.textContent = 'Command copied.';
      } catch {
        note.textContent = 'Select the command above to copy it manually.';
      }
    });
    await renderCrown(el.querySelector('.grid'), api);
  } catch (e) { el.innerHTML = errorBanner(e.message); }
}
