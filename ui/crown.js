// The crown-jewel sources on the Sources page (GET /api/crown/sources): each
// source's last event and whether it has gone quiet for longer than expected,
// and the vCenter and Cloudflare pull connectors.
import { esc, fmtNum, fmtTime, ago, buildHash } from './util.js';
import { card, tableHTML } from './ui.js';

const STATE = {
  ok: ['ok', 'live'],
  silent: ['bad', 'silent'],
  waiting: ['warn', 'not yet heard'],
  ignored: ['', 'not watched'],
};

// 3600 -> "1 h", 1800 -> "30 min", 86400 -> "24 h".
export function interval(secs) {
  if (secs >= 3600 && secs % 3600 === 0) return `${secs / 3600} h`;
  if (secs >= 60) return `${Math.round(secs / 60)} min`;
  return `${secs} s`;
}

export function stateBadge(state) {
  const [cls, label] = STATE[state] || ['', state];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function connectorState(c) {
  if (!c.enabled) return '<span class="badge">off</span>';
  if (c.error) return '<span class="badge bad">failing</span>';
  if (!c.last_success) return '<span class="badge warn">starting</span>';
  return '<span class="badge ok">pulling</span>';
}

// The cards, as html; `d` is the /api/crown/sources body.
export function crownHTML(d) {
  const silent = d.sources.filter((s) => s.state === 'silent');
  const banner = silent.length
    ? `<div class="banner error s12"><div><b>Crown-jewel source silent</b><span>${esc(silent.map((s) => s.label).join(', '))}: nothing for longer than expected. Every rule for ${silent.length === 1 ? 'it' : 'them'} is blind until it is back.</span></div></div>`
    : '';
  const unused = !d.sources.some(s => s.last_seen || s.state === 'silent' || s.state === 'ok')
    && !d.connectors.some(c => c.enabled);
  const sources = card('Crown-jewel sources', tableHTML({
    head: ['Source', 'State', 'Last event', 'Expected every', 'Events 24h', ''],
    empty: 'No crown-jewel sources are defined.',
    rowAttrs: (i) => ` data-crown="${esc(d.sources[i].id)}"`,
    rows: d.sources.map((s) => [
      `<b>${esc(s.label)}</b><div class="dim">${esc(s.why)}</div>`,
      stateBadge(s.state),
      s.last_seen ? { h: `${esc(ago(s.last_seen))}<div class="dim">${esc(fmtTime(s.last_seen))}</div>`, c: 'm' } : { h: '-', c: 'm' },
      { h: esc(interval(s.expected_seconds)), c: 'n' },
      { h: fmtNum(s.events_24h), c: 'n' },
      `<a href="${buildHash(['dashboards', s.dashboard])}">Dashboard</a><div class="dim">Setup: docs/CROWN.md#${esc(s.setup)}</div>`,
    ]),
  }), { cls: 's12', right: `${d.sources.filter((s) => s.state === 'ok').length} of ${d.sources.length} live` });
  const connectors = d.connectors.length
    ? card('Crown pull connectors', tableHTML({
      head: ['Connector', 'State', 'Pulls from', 'Last success', 'Cursor', 'Pulled', 'Last error'],
      rows: d.connectors.map((c) => [
        esc(c.name),
        connectorState(c),
        { h: esc(c.target), c: 'm' },
        { h: c.last_success ? esc(ago(c.last_success)) : '-', c: 'm' },
        { h: c.cursor ? esc(fmtTime(c.cursor)) : '-', c: 'm' },
        { h: fmtNum(c.pulled), c: 'n' },
        c.error ? `<span class="t-bad">${esc(c.error)}</span>` : 'none',
      ]),
    }), { cls: 's12' })
    : '';
  if (unused) return `<details class="s12 optional-sources"><summary>Optional integrations for high-value systems</summary>
    <p class="dim">These sources help monitor critical services. Configure only the ones you use.</p>${sources}${connectors}</details>`;
  return banner + sources + connectors;
}

// Fills `el` (a .grid) with the cards; an older server without the route shows nothing.
export async function renderCrown(el, api) {
  try {
    const d = await api.get('/api/crown/sources');
    el.insertAdjacentHTML('beforeend', crownHTML(d));
  } catch (e) {
    if (e.status !== 404) {
      el.insertAdjacentHTML('beforeend', `<div class="banner error s12"><div><b>Crown-jewel sources</b><span>${esc(e.message)}</span></div></div>`);
    }
  }
}
