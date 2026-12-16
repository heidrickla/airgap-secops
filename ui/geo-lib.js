// IP geolocation in the UI: the Equal Earth projection, country shapes, flags,
// the geo fields events carry, and the place shown beside an address. Pure
// apart from loadShapes() and decorateIps(), so Node tests can call it.
import { esc, searchHref, fmtNum } from './util.js';

// Equal Earth (Savric, Patterson and Jenny, 2018).
const A1 = 1.340264, A2 = -0.081106, A3 = 0.000893, A4 = 0.003796, M = Math.sqrt(3) / 2;
const RAD = Math.PI / 180;
function equalEarth(lon, lat) {
  const t = Math.asin(M * Math.sin(lat * RAD));
  const t2 = t * t, t6 = t2 * t2 * t2;
  const x = (2 * Math.sqrt(3) * lon * RAD * Math.cos(t)) / (3 * (9 * A4 * t6 * t2 + 7 * A3 * t6 + 3 * A2 * t2 + A1));
  const y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2));
  return [x, y];
}
const XMAX = equalEarth(180, 0)[0];
const NORTH = 84, SOUTH = -58; // Antarctica is left off; nothing routes there
export const MAP_W = 1000;
const SCALE = MAP_W / 2 / XMAX;
const TOP = equalEarth(0, NORTH)[1] * SCALE;
export const MAP_H = Math.ceil(TOP - equalEarth(0, SOUTH)[1] * SCALE);

// Longitude and latitude in degrees to map units, rounded to 0.1.
export function project(lon, lat) {
  const [x, y] = equalEarth(Math.max(-180, Math.min(180, lon)), Math.max(SOUTH, Math.min(NORTH, lat)));
  return [Math.round((x * SCALE + MAP_W / 2) * 10) / 10, Math.round((TOP - y * SCALE) * 10) / 10];
}

// The checked-in shapes keep each ring as tenths of a degree, deltas after the first point.
export function decodeRing(flat) {
  const pts = [];
  let x = 0, y = 0;
  for (let i = 0; i + 1 < flat.length; i += 2) {
    x += flat[i]; y += flat[i + 1];
    pts.push([x / 10, y / 10]);
  }
  return pts;
}

export function ringsPath(rings) {
  return rings.map((r) => {
    const pts = decodeRing(r).map(([lon, lat]) => project(lon, lat));
    return 'M' + pts.map((p) => p.join(' ')).join('L') + 'Z';
  }).join('');
}

let shapes = null;
let pending = null;
export function setShapes(data) { shapes = data; pending = null; }
export const getShapes = () => shapes;
// The map's country outlines, fetched once from this server (ui/geo/countries-110m.json).
export function loadShapes() {
  if (shapes) return Promise.resolve(shapes);
  if (!pending) {
    pending = fetch('geo/countries-110m.json', { credentials: 'same-origin' })
      .then((r) => { if (!r.ok) throw new Error('the map shapes did not load: ' + r.status); return r.json(); })
      .then((d) => { shapes = d; return d; })
      .catch((e) => { pending = null; throw e; });
  }
  return pending;
}

// A flag from the two regional indicator letters, for systems whose fonts draw them;
// the code is always shown beside it, so nothing depends on the font.
export function flag(iso) {
  const c = String(iso || '').toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return '';
  return String.fromCodePoint(...[...c].map((ch) => 0x1f1e6 + ch.charCodeAt(0) - 65));
}

export function countryHTML(iso, name) {
  if (!iso) return '<span class="faint">-</span>';
  return `<span class="geo-c" title="${esc(name || iso)}"><span class="geo-flag" aria-hidden="true">${flag(iso)}</span><span class="m">${esc(String(iso).toUpperCase())}</span></span>`;
}

// "Paris, Ile-de-France, France" from a lookup or stored fields.
export function placeText(g) {
  if (!g) return '';
  return [g.city_name, g.region_name, g.country_name || g.country_iso_code].filter(Boolean).join(', ');
}
export const asText = (g) => (g && g.as_number ? `AS${g.as_number}${g.as_organization ? ' ' + g.as_organization : ''}` : '');

// Where geo fields go for an address field; secops-geo's enrich.rs names them the same way.
export function prefixes(field) {
  if (field.endsWith('.ip')) { const p = field.slice(0, -3); return { geo: p + '.geo', as: p + '.as' }; }
  if (field.endsWith('_ip')) { const p = field.slice(0, -3); return { geo: p + '_geo', as: p + '_as' }; }
  return { geo: field + '.geo', as: field + '.as' };
}
export const SOURCE_FIELDS = ['src_ip', 'source.ip', 'client.ip'];
export const DEST_FIELDS = ['dst_ip', 'destination.ip', 'server.ip'];

const fieldOf = (ev, k) => {
  const v = ev && (ev[k] ?? (ev.fields && ev.fields[k]));
  return v === undefined || v === null || v === '' ? undefined : String(v);
};

// The stored geo of one address field, or null; `internal` when the address is private.
export function storedGeo(ev, field) {
  const { geo, as } = prefixes(field);
  if (fieldOf(ev, geo + '.network') === 'internal') return { internal: true };
  const g = {
    country_iso_code: fieldOf(ev, geo + '.country_iso_code'),
    country_name: fieldOf(ev, geo + '.country_name'),
    city_name: fieldOf(ev, geo + '.city_name'),
    region_name: fieldOf(ev, geo + '.region_name'),
    continent_code: fieldOf(ev, geo + '.continent_code'),
    lat: fieldOf(ev, geo + '.location.lat'),
    lon: fieldOf(ev, geo + '.location.lon'),
    as_number: fieldOf(ev, as + '.number'),
    as_organization: fieldOf(ev, as + '.organization.name'),
  };
  return Object.values(g).some((v) => v !== undefined) ? g : null;
}

// Every address field of an event that carries geo: [{field, ip, geo}].
export function eventGeo(ev) {
  const keys = new Set([...Object.keys(ev || {}), ...Object.keys((ev && ev.fields) || {})]);
  const fields = new Set();
  for (const k of keys) {
    const m = k.match(/^(.*?)(?:\.geo|_geo)\.(?:country_iso_code|network)$/) || k.match(/^(.*?)(?:\.as|_as)\.number$/);
    if (!m) continue;
    const sep = k.slice(m[1].length, m[1].length + 1);
    const base = m[1];
    const cands = sep === '_' ? [base + '_ip'] : [base + '.ip', base];
    const f = cands.find((c) => fieldOf(ev, c) !== undefined);
    if (f) fields.add(f);
  }
  return [...fields].sort().map((field) => ({ field, ip: fieldOf(ev, field), geo: storedGeo(ev, field) })).filter((x) => x.geo);
}

// The far end of a connection: the destination when it is public, else the source.
export function remoteGeo(ev) {
  for (const f of [...DEST_FIELDS, ...SOURCE_FIELDS]) {
    const g = storedGeo(ev, f);
    if (g && !g.internal && g.country_iso_code) return g;
  }
  return null;
}

// One line per located address, for the event detail and the flow view.
export function eventGeoHTML(ev) {
  const list = eventGeo(ev);
  if (!list.length) return '';
  const rows = list.map(({ field, ip, geo }) => {
    const where = geo.internal ? '<span class="badge unk">internal</span>'
      : `${countryHTML(geo.country_iso_code, geo.country_name)} ${esc(placeText(geo))}${geo.as_number ? ` <span class="faint">${esc(asText(geo))}</span>` : ''}`;
    return `<span class="faint m">${esc(field)}</span><b><span class="m">${esc(ip)}</span> ${where}</b>`;
  });
  return `<div class="kv geo-kv">${rows.join('')}</div>`;
}

// A search for one country's traffic, both ends or one direction.
export function countryQuery(iso, direction = 'both') {
  const c = String(iso).toUpperCase();
  const src = SOURCE_FIELDS.map((f) => `${prefixes(f).geo}.country_iso_code=${c}`);
  const dst = DEST_FIELDS.map((f) => `${prefixes(f).geo}.country_iso_code=${c}`);
  const terms = direction === 'inbound' ? src : direction === 'outbound' ? dst : [...src, ...dst];
  return `(${terms.join(' OR ')})`;
}
export const countryHref = (iso, direction, from = '-24h') => searchHref(countryQuery(iso, direction), from);

// Fill strength for a country: log scale so one busy country does not hide the rest.
export function shade(value, max) {
  if (!value || !max) return 0;
  return Math.round((0.15 + 0.75 * (Math.log1p(value) / Math.log1p(max))) * 100) / 100;
}

// Point radius in map units by volume.
export const radius = (value, max) => (value && max ? Math.round((2 + 8 * Math.sqrt(value / max)) * 10) / 10 : 0);

// A gentle arc from home to a point: a quadratic curve bowed toward the pole.
export function arcPath(from, to) {
  const [x1, y1] = project(from.lon, from.lat);
  const [x2, y2] = project(to.lon, to.lat);
  const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
  const d = Math.hypot(x2 - x1, y2 - y1);
  return `M${x1} ${y1}Q${Math.round(mx * 10) / 10} ${Math.round((my - d * 0.2) * 10) / 10} ${x2} ${y2}`;
}

export const metricLabel = (metric) => (metric === 'bytes' ? 'bytes' : 'connections');
export function countryValue(c, metric, direction) {
  if (metric === 'bytes') return direction === 'inbound' ? c.bytes_in : direction === 'outbound' ? c.bytes_out : c.bytes;
  return direction === 'inbound' ? c.conns_in : direction === 'outbound' ? c.conns_out : c.conns;
}
export const fmtValue = (v, metric, fmtBytes) => (metric === 'bytes' ? fmtBytes(v) : fmtNum(v));

// Address links (`#/entities/ip:...`) inside an element, by address.
export function ipLinks(root) {
  const out = new Map();
  for (const a of root.querySelectorAll('a[href^="#/entities/ip"]')) {
    if (a.dataset.geo) continue;
    const ent = decodeURIComponent(a.getAttribute('href').slice('#/entities/'.length));
    if (!ent.startsWith('ip:')) continue;
    const ip = ent.slice(3);
    if (!out.has(ip)) out.set(ip, []);
    out.get(ip).push(a);
  }
  return out;
}

// Puts the country after every public address link in `root`; one lookup per
// render. Never throws: pages draw the same without geolocation.
export async function decorateIps(root, get) {
  try {
    const links = ipLinks(root);
    const ips = [...links.keys()].slice(0, 200);
    if (!ips.length) return;
    const res = await get('/api/geo/lookup?ip=' + encodeURIComponent(ips.join(',')));
    for (const r of res || []) {
      const g = r.geo;
      for (const a of links.get(r.ip) || []) {
        a.dataset.geo = r.scope;
        if (!g || !g.country_iso_code) continue;
        const s = document.createElement('span');
        s.className = 'geo-tag';
        s.title = [placeText(g), asText(g)].filter(Boolean).join('; ');
        s.innerHTML = ' ' + countryHTML(g.country_iso_code, g.country_name);
        a.after(s);
      }
    }
  } catch { /* no databases, or the lookup failed: the page is complete without it */ }
}

// The Location card on an address's entity page and indicator detail.
export function locationHTML(r) {
  if (!r) return '<p class="empty">No lookup.</p>';
  if (r.scope === 'internal') return '<p class="empty">An internal address: private, loopback, link-local, CGNAT, multicast, documentation or a home network.</p>';
  const g = r.geo;
  if (!g) return '<p class="empty">The geolocation databases do not know this address, or none are installed (Admin, Geolocation).</p>';
  const rows = [
    ['Country', `${countryHTML(g.country_iso_code, g.country_name)} ${esc(g.country_name || '')}`],
    ['Region', esc(g.region_name || '-')],
    ['City', esc(g.city_name || '-')],
    ['Continent', esc(g.continent_code || '-')],
    ['Coordinates', g.lat !== undefined && g.lat !== null ? esc(`${g.lat}, ${g.lon}`) : '-'],
    ['AS', esc(asText(g) || '-')],
  ];
  return `<div class="kv">${rows.map(([k, v]) => `<span>${esc(k)}</span><b>${v}</b>`).join('')}</div>`
    + (g.country_iso_code ? `<p class="small"><a href="${esc(countryHref(g.country_iso_code, 'both', '-7d'))}">All traffic with ${esc(g.country_name || g.country_iso_code)}</a></p>` : '');
}

// The attribution line the database licences ask for, from the server's status.
export function attributionHTML(list) {
  return (list || []).map((a) => (a.url
    ? `<a href="${esc(a.url)}" rel="noreferrer noopener" target="_blank">${esc(a.text)}</a>`
    : esc(a.text)) + (a.license ? ` <span class="faint">(${esc(a.license)})</span>` : '')).join('; ');
}
