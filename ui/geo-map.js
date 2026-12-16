// The Traffic map: countries shaded by traffic, points and arcs from home,
// direction toggles and filters, with every value in the tables beneath.
// mapSVG() is pure; mapView() draws the Network page's map tab.
import { api, qs } from './api.js';
import { esc, fmtNum, fmtBytes, buildHash, debounce } from './util.js';
import { card, tableHTML, errorBanner, loadingHTML, on, $ } from './ui.js';
import {
  MAP_W, MAP_H, ringsPath, project, shade, radius, arcPath, countryHref, countryHTML, countryValue,
  metricLabel, attributionHTML, loadShapes, getShapes,
} from './geo-lib.js';

const RANGES = ['-1h', '-24h', '-7d', '-30d'];
const pathCache = new Map();
const countryPath = (c) => {
  if (!pathCache.has(c.iso)) pathCache.set(c.iso, ringsPath(c.rings));
  return pathCache.get(c.iso);
};

// The map for one result. `opts`: direction (both, inbound, outbound), metric
// (conns, bytes), from (time range for the click-through search), home {lat, lon}.
export function mapSVG(shapes, result, opts = {}) {
  const direction = opts.direction || 'both';
  const metric = opts.metric || 'conns';
  const from = opts.from || '-24h';
  const byIso = new Map((result.countries || []).map((c) => [c.iso, c]));
  const max = Math.max(0, ...[...byIso.values()].map((c) => countryValue(c, metric, direction)));
  const paths = (shapes ? shapes.countries : []).map((c) => {
    const row = byIso.get(c.iso);
    const v = row ? countryValue(row, metric, direction) : 0;
    const name = (row && row.name) || c.name;
    const label = v ? `${name}: ${metric === 'bytes' ? fmtBytes(v) : fmtNum(v) + ' connections'}` : name;
    const href = countryHref(c.iso, direction, from);
    return `<a href="${esc(href)}" data-iso="${esc(c.iso)}" aria-label="${esc(label)}"><path class="geo-land${v ? ' hot' : ''}" d="${countryPath(c)}"${v ? ` style="fill-opacity:${shade(v, max)}"` : ''}><title>${esc(label)}</title></path></a>`;
  }).join('');
  const pts = (result.points || []).filter((p) => (direction === 'inbound' ? p.inbound : direction === 'outbound' ? p.outbound : true));
  const pmax = Math.max(0, ...pts.map((p) => (metric === 'bytes' ? p.bytes : p.conns)));
  const home = opts.home;
  // One arc per place, in the colour of the direction it mostly carries.
  const inward = (p) => (direction === 'inbound' || (direction === 'both' && p.inbound > p.outbound));
  const arcs = home
    ? pts.slice(0, 80).map((p) => (inward(p) ? `<path class="geo-arc in" d="${arcPath(p, home)}"/>` : `<path class="geo-arc" d="${arcPath(home, p)}"/>`)).join('')
    : '';
  const dots = pts.map((p) => {
    const [x, y] = project(p.lon, p.lat);
    const v = metric === 'bytes' ? p.bytes : p.conns;
    const where = [p.city, p.iso].filter(Boolean).join(', ');
    return `<circle class="geo-pt${p.inbound && !p.outbound ? ' in' : ''}" cx="${x}" cy="${y}" r="${radius(v, pmax)}"><title>${esc(where)}: ${esc(metric === 'bytes' ? fmtBytes(v) : fmtNum(v) + ' connections')}</title></circle>`;
  }).join('');
  const homeDot = home ? (() => { const [x, y] = project(home.lon, home.lat); return `<circle class="geo-home" cx="${x}" cy="${y}" r="4"><title>Home</title></circle>`; })() : '';
  return `<svg class="geo-map" viewBox="0 0 ${MAP_W} ${MAP_H}" role="img" aria-label="World map of traffic by country, ${esc(metricLabel(metric))}, ${esc(direction)}" preserveAspectRatio="xMidYMid meet">
    <rect class="geo-sea" x="0" y="0" width="${MAP_W}" height="${MAP_H}"/>${paths}${arcs}${dots}${homeDot}</svg>`;
}

export const legendHTML = (direction, metric) => `<div class="geo-legend small faint"><span><i class="sw lo"></i>less</span><span><i class="sw hi"></i>more ${esc(metricLabel(metric))}</span>${direction !== 'inbound' ? '<span><i class="ln out"></i>outbound</span>' : ''}${direction !== 'outbound' ? '<span><i class="ln in"></i>inbound</span>' : ''}<span><i class="dt"></i>home</span></div>`;

export function countriesTable(result, direction, from) {
  return tableHTML({
    head: ['Country', 'Name', 'Connections', 'Out', 'In', 'Bytes', 'Bytes out', 'Bytes in'],
    empty: 'No located traffic in this range.',
    rows: (result.countries || []).map((c) => [
      { h: `<a href="${esc(countryHref(c.iso, direction, from))}">${countryHTML(c.iso, c.name)}</a>`, c: 'm' }, esc(c.name),
      { h: esc(fmtNum(c.conns)), c: 'n' }, { h: esc(fmtNum(c.conns_out)), c: 'n' }, { h: esc(fmtNum(c.conns_in)), c: 'n' },
      { h: esc(fmtBytes(c.bytes)), c: 'n' }, { h: esc(fmtBytes(c.bytes_out)), c: 'n' }, { h: esc(fmtBytes(c.bytes_in)), c: 'n' },
    ]),
  });
}

export function asnTable(result, from) {
  return tableHTML({
    head: ['AS', 'Organization', 'Connections', 'Bytes'],
    empty: 'No autonomous systems in this range.',
    rows: (result.top_asns || []).map((a) => [
      { h: `<a href="${esc(buildHash(['search'], { q: `(dst_as.number=${a.number} OR src_as.number=${a.number} OR destination.as.number=${a.number} OR source.as.number=${a.number})`, from, to: 'now' }))}">AS${esc(a.number)}</a>`, c: 'm' },
      esc(a.organization || '-'), { h: esc(fmtNum(a.conns)), c: 'n' }, { h: esc(fmtBytes(a.bytes)), c: 'n' },
    ]),
  });
}

export function placesTable(result) {
  return tableHTML({
    head: ['Place', 'Country', 'Latitude', 'Longitude', 'Connections', 'Out', 'In', 'Bytes'],
    empty: 'No located places in this range.',
    rows: (result.points || []).map((p) => [
      esc(p.city || '-'), { h: countryHTML(p.iso), c: 'm' }, { h: esc(p.lat), c: 'n' }, { h: esc(p.lon), c: 'n' },
      { h: esc(fmtNum(p.conns)), c: 'n' }, { h: esc(fmtNum(p.outbound)), c: 'n' }, { h: esc(fmtNum(p.inbound)), c: 'n' }, { h: esc(fmtBytes(p.bytes)), c: 'n' },
    ]),
  });
}

// Direction from the two toggles; both off reads as both on.
export const directionOf = (inb, outb) => (inb && !outb ? 'inbound' : outb && !inb ? 'outbound' : 'both');

export async function mapView(ctx, body) {
  const q = ctx.route.query;
  const st = {
    from: RANGES.includes(q.from) ? q.from : '-24h',
    inb: q.direction !== 'outbound',
    outb: q.direction !== 'inbound',
    metric: q.metric === 'bytes' ? 'bytes' : 'conns',
    host: q.host || '', sensor: q.sensor || '', protocol: q.protocol || '',
  };
  body.innerHTML = card('Traffic map', `<div class="toolbar geo-tools">
      <div class="chips" id="grange" role="group" aria-label="Time range">${RANGES.map((r) => `<button data-r="${r}" class="${r === st.from ? 'on' : ''}">${r}</button>`).join('')}</div>
      <div class="chips" role="group" aria-label="Direction"><button id="ginb" aria-pressed="${st.inb}">inbound</button><button id="goutb" aria-pressed="${st.outb}">outbound</button></div>
      <div class="chips" role="group" aria-label="Measure"><button data-m="conns" aria-pressed="${st.metric === 'conns'}">connections</button><button data-m="bytes" aria-pressed="${st.metric === 'bytes'}">bytes</button></div>
      <label class="field">Host<input id="ghost" value="${esc(st.host)}" placeholder="any"></label>
      <label class="field">Sensor<input id="gsensor" value="${esc(st.sensor)}" placeholder="any"></label>
      <label class="field">Protocol<input id="gproto" value="${esc(st.protocol)}" placeholder="any"></label>
    </div><div id="gmap" class="geo-wrap">${loadingHTML}</div><div id="gnote" class="small faint"></div>`, { cls: 's12', right: 'select a country to search its traffic' })
    + `<div class="grid"><div class="s12" id="gtables"></div></div>`;
  let seq = 0;
  const load = async () => {
    const mine = ++seq;
    const direction = directionOf(st.inb, st.outb);
    const params = { from: st.from, to: 'now', direction, host: st.host, sensor: st.sensor, protocol: st.protocol };
    history.replaceState(null, '', buildHash(['network', 'map'], { from: st.from, direction: direction === 'both' ? '' : direction, metric: st.metric === 'bytes' ? 'bytes' : '', host: st.host, sensor: st.sensor, protocol: st.protocol }));
    try {
      const [shapes, r] = await Promise.all([loadShapes(), api.get('/api/geo/map' + qs(params))]);
      if (mine !== seq) return;
      $('#gmap', body).innerHTML = mapSVG(shapes, r, { direction, metric: st.metric, from: st.from, home: r.home }) + legendHTML(direction, st.metric);
      const notes = [];
      if (!r.databases) notes.push('No geolocation database is installed: an administrator adds one on the Admin page.');
      if (!r.home) notes.push('Set [geo.home] in the configuration to draw arcs from this network.');
      if (r.truncated) notes.push(`Read the first ${fmtNum(r.events)} events only; narrow the range or filters.`);
      notes.push(`${fmtNum(r.located)} of ${fmtNum(r.events)} events located.`);
      const attr = attributionHTML(r.attribution);
      $('#gnote', body).innerHTML = esc(notes.join(' ')) + (attr ? ` ${attr}` : '');
      $('#gtables', body).innerHTML = `<div class="grid">${card('Countries', countriesTable(r, direction, st.from), { cls: 's12', right: 'all located countries' })}
        ${card('Top autonomous systems', asnTable(r, st.from), { cls: 's6' })}
        ${card('Places', placesTable(r), { cls: 's6', right: 'points on the map' })}</div>`;
    } catch (e) {
      if (mine === seq) $('#gmap', body).innerHTML = errorBanner(e.message || String(e));
    }
  };
  on(body, 'click', '#grange button', (e, b) => { st.from = b.dataset.r; body.querySelectorAll('#grange button').forEach((x) => x.classList.toggle('on', x === b)); load(); });
  on(body, 'click', '#ginb', (e, b) => { st.inb = !st.inb; b.setAttribute('aria-pressed', String(st.inb)); load(); });
  on(body, 'click', '#goutb', (e, b) => { st.outb = !st.outb; b.setAttribute('aria-pressed', String(st.outb)); load(); });
  on(body, 'click', '[data-m]', (e, b) => { st.metric = b.dataset.m; body.querySelectorAll('[data-m]').forEach((x) => x.setAttribute('aria-pressed', String(x === b))); load(); });
  on(body, 'click', 'a[data-iso]', (e, a) => { e.preventDefault(); ctx.go(a.getAttribute('href')); });
  const typed = debounce(() => { st.host = $('#ghost', body).value.trim(); st.sensor = $('#gsensor', body).value.trim(); st.protocol = $('#gproto', body).value.trim(); load(); });
  for (const id of ['#ghost', '#gsensor', '#gproto']) $(id, body).oninput = typed;
  await load();
}

// The dashboard panel: a search result's country column drawn on the map.
// Rows need a two-letter country code column; the first numeric column is the value.
export function panelMapHTML(result) {
  const shapes = getShapes();
  if (!shapes) return '<p class="empty">Loading the map...</p>';
  const cols = (result.columns || []).filter((c) => c !== '_id');
  const first = result.rows[0] || {};
  const isoCol = cols.find((c) => /country_iso_code$|^country$|^iso$/.test(c)) || cols.find((c) => typeof first[c] === 'string' && /^[A-Za-z]{2}$/.test(first[c]));
  const valCol = cols.find((c) => c !== isoCol && typeof first[c] === 'number');
  if (!isoCol || !valCol) return '<p class="empty">A map panel needs a country code column and a count, for example: kind=ndr.conn | stats count by dst_geo.country_iso_code</p>';
  const countries = result.rows.filter((r) => r[isoCol]).map((r) => {
    const v = Number(r[valCol]) || 0;
    const iso = String(r[isoCol]).toUpperCase();
    return { iso, name: '', conns: v, conns_in: v, conns_out: v, bytes: v, bytes_in: v, bytes_out: v };
  });
  const table = tableHTML({ head: ['Country', esc(valCol)], rows: countries.map((c) => [{ h: countryHTML(c.iso), c: 'm' }, { h: esc(fmtNum(c.conns)), c: 'n' }]) });
  return mapSVG(shapes, { countries }, { direction: 'both', metric: 'conns' }) + `<details class="small"><summary>Values</summary>${table}</details>`;
}
