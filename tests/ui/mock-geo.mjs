// The mock server's geolocation routes (docs/API.md "Geolocation"), kept apart
// from mock-server.mjs. Sample data only: made-up places on documentation ranges.

const DAY = 86400000;
const iso = (t) => new Date(t).toISOString();

// The documentation addresses the mock's alerts, incidents and assets use.
const PLACES = {
  '203.0.113.7': { country_iso_code: 'NL', country_name: 'Netherlands', city_name: 'Amsterdam', region_name: 'North Holland', continent_code: 'EU', lat: 52.37, lon: 4.89, as_number: 64500, as_organization: 'Example Hosting BV' },
  '192.0.2.44': { country_iso_code: 'DE', country_name: 'Germany', city_name: 'Frankfurt am Main', region_name: 'Hesse', continent_code: 'EU', lat: 50.11, lon: 8.68, as_number: 64501, as_organization: 'Example Cloud GmbH' },
  '198.51.100.23': { country_iso_code: 'JP', country_name: 'Japan', city_name: 'Tokyo', region_name: 'Tokyo', continent_code: 'AS', lat: 35.69, lon: 139.69, as_number: 64502, as_organization: 'Example Telecom KK' },
};

const COUNTRIES = [
  ['US', 'United States', 'Ashburn', 39.04, -77.49, 18200, 9.1e8, 0.92],
  ['DE', 'Germany', 'Frankfurt am Main', 50.11, 8.68, 4100, 2.2e8, 0.85],
  ['NL', 'Netherlands', 'Amsterdam', 52.37, 4.89, 2600, 1.4e8, 0.7],
  ['GB', 'United Kingdom', 'London', 51.51, -0.13, 1900, 0.9e8, 0.9],
  ['IE', 'Ireland', 'Dublin', 53.35, -6.26, 1200, 0.7e8, 0.95],
  ['JP', 'Japan', 'Tokyo', 35.69, 139.69, 640, 0.3e8, 0.8],
  ['BR', 'Brazil', 'Sao Paulo', -23.55, -46.63, 210, 0.04e8, 0.3],
  ['CN', 'China', 'Beijing', 39.9, 116.4, 380, 0.02e8, 0.05],
  ['RU', 'Russia', 'Moscow', 55.76, 37.62, 290, 0.01e8, 0.02],
  ['AU', 'Australia', 'Sydney', -33.87, 151.21, 120, 0.05e8, 0.9],
  ['IN', 'India', 'Mumbai', 19.08, 72.88, 95, 0.02e8, 0.6],
  ['ZA', 'South Africa', 'Johannesburg', -26.2, 28.05, 40, 0.01e8, 0.5],
];

const ASNS = [[16509, 'Example Cloud Services'], [15169, 'Example Search LLC'], [13335, 'Example CDN Inc'], [8075, 'Example Software Corp'], [24940, 'Example Hosting GmbH'], [4134, 'Example Telecom Backbone'], [64500, 'Example Hosting BV']];

export function geoMap(Q) {
  const dir = Q.direction || 'both';
  const k = { '-1h': 1 / 24, '-24h': 1, '-7d': 7, '-30d': 30 }[Q.from || '-24h'] || 1;
  const narrow = (Q.protocol ? 0.3 : 1) * (Q.host ? 0.4 : 1) * (Q.sensor ? 0.8 : 1);
  const countries = COUNTRIES.map(([code, name, , , , conns, bytes, outShare]) => {
    const c = Math.round(conns * k * narrow);
    const b = Math.round(bytes * k * narrow);
    const co = Math.round(c * outShare), bo = Math.round(b * outShare);
    const row = { iso: code, name, conns_out: co, conns_in: c - co, bytes_out: bo, bytes_in: b - bo };
    if (dir === 'inbound') { row.conns_out = 0; row.bytes_out = 0; }
    if (dir === 'outbound') { row.conns_in = 0; row.bytes_in = 0; }
    row.conns = row.conns_out + row.conns_in;
    row.bytes = row.bytes_out + row.bytes_in;
    return row;
  }).filter((r) => r.conns > 0).sort((a, b) => b.conns - a.conns);
  const points = COUNTRIES.map(([code, , city, lat, lon]) => {
    const r = countries.find((c) => c.iso === code);
    return r && { lat, lon, iso: code, city, conns: r.conns, bytes: r.bytes, inbound: r.conns_in, outbound: r.conns_out };
  }).filter(Boolean);
  const total = countries.reduce((a, c) => a + c.conns, 0);
  const top_asns = ASNS.map(([number, organization], i) => ({ number, organization, conns: Math.round(total / (i + 2)), bytes: Math.round(countries.reduce((a, c) => a + c.bytes, 0) / (i + 2)) }));
  return {
    countries, points, top_asns, events: Math.round(total * 1.2), located: total,
    home: { lat: 47.61, lon: -122.33, country: 'US' }, truncated: false, databases: true,
    attribution: [{ text: 'IP geolocation by DB-IP', url: 'https://db-ip.com', license: 'CC BY 4.0' }],
  };
}

export function geoState(now) {
  const db = (slot, type, desc, days, size) => ({
    slot, edition: slot === 'asn' ? 'asn' : 'city', database_type: type, vendor: 'DB-IP', description: desc,
    built: iso(now - days * DAY), ip_version: 6, node_count: 1000, size,
    attribution: { text: 'IP geolocation by DB-IP', url: 'https://db-ip.com', license: 'CC BY 4.0' },
  });
  const inst = (d, days, origin) => ({ database_type: d.database_type, vendor: d.vendor, edition: d.edition, built: d.built, installed: iso(now - days * DAY), origin, size: d.size });
  const loc = db('location', 'DBIP-City-Lite', 'IP to City Lite', 75, 131000000);
  const asn = db('asn', 'DBIP-ASN-Lite (compat=GeoLite2-ASN)', 'IP to ASN Lite', 14, 8200000);
  return {
    slots: {
      location: { active: loc, installed: inst(loc, 70, 'inbox dbip-city-lite-2026-10.mmdb.gz'), previous: null },
      asn: { active: asn, installed: inst(asn, 13, 'upload dbip-asn-lite-2026-12.mmdb.gz by admin'), previous: { ...inst(asn, 40, 'inbox'), built: iso(now - 45 * DAY) } },
    },
  };
}

function status(g, now) {
  const databases = ['location', 'asn'].map((slot) => {
    const s = g.slots[slot];
    const age = s.active ? Math.floor((now - Date.parse(s.active.built)) / DAY) : null;
    return { slot, active: s.active, installed: s.installed, age_days: age, stale: age !== null && age > 60, previous: s.previous, error: null };
  });
  const warnings = databases.filter((d) => d.stale).map((d) => `The ${d.slot} database (${d.active.database_type}) was built ${d.age_days} days ago; refresh it monthly.`);
  return {
    databases, warnings, stale_days: 60, inbox: '/srv/airgap-secops/geo',
    attribution: [{ text: 'IP geolocation by DB-IP', url: 'https://db-ip.com', license: 'CC BY 4.0' }],
    enrich: { enabled: true, fields: ['src_ip', 'dst_ip', 'source.ip', 'destination.ip', 'client.ip', 'server.ip'], cache_size: 65536, lookups: 120400, cache_hits: 117900, internal: 64000, found: 55000 },
    home: { lat: 47.61, lon: -122.33, country: 'US' },
    fetch: { enabled: false, proxy: false, last: null },
    detect: { deny_countries: ['KP'], new_country_learning_days: 7, travel_max_speed_kmh: 900, travel_min_distance_km: 500, hosting_asns: 10, hosting_orgs: 5, hosting_watch: [] },
  };
}

const lookup = (ip) => {
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|fd|fe80)/i.test(ip)) return { ip, scope: 'internal', geo: null };
  if (!/^[0-9a-f:.]+$/i.test(ip)) return { ip, scope: 'invalid', geo: null };
  return { ip, scope: 'public', geo: PLACES[ip] || null };
};

// Answers one /api/geo/ request; returns false when the path is not geo's.
export function geoRoute({ p, method, Q, raw, ctype, send, admin, audit, st }) {
  if (!p.startsWith('/api/geo/')) return false;
  const now = st.now || Date.now();
  const g = (st.geo ||= geoState(now));
  if (p === '/api/geo/status' && method === 'GET') return send(200, status(g, now)), true;
  if (p === '/api/geo/lookup' && method === 'GET') {
    const ips = String(Q.ip || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (ips.length > 200) return send(400, { error: 'at most 200 addresses at once' }), true;
    return send(200, ips.map(lookup)), true;
  }
  if (p === '/api/geo/map' && method === 'GET') {
    if (Q.direction && !['both', 'inbound', 'outbound'].includes(Q.direction)) return send(400, { error: 'bad direction' }), true;
    return send(200, geoMap(Q)), true;
  }
  if (p === '/api/geo/fetch' && method === 'POST') {
    if (admin()) return true;
    return send(409, { error: 'fetching is off (geo.fetch_enabled); drop the files into the inbox or upload them' }), true;
  }
  let m = /^\/api\/geo\/databases\/([a-z]+)\/rollback$/.exec(p);
  if (m && method === 'POST') {
    if (admin()) return true;
    const s = g.slots[m[1]];
    if (!s) return send(404, { error: 'database slot not found' }), true;
    if (!s.previous) return send(400, { error: `no previous ${m[1]} database to roll back to` }), true;
    const prev = s.previous;
    s.previous = s.installed;
    s.installed = prev;
    s.active = { ...s.active, built: prev.built, database_type: prev.database_type };
    audit('geo.rollback', m[1], `${prev.database_type} built ${prev.built.slice(0, 10)}`);
    return send(200, { installed: prev, status: status(g, now) }), true;
  }
  if (p === '/api/geo/databases' && method === 'POST') {
    if (admin()) return true;
    const text = raw.toString('latin1');
    const name = (/filename="([^"]*)"/.exec(text) || [])[1] || 'upload';
    if (!ctype.includes('multipart/form-data') || !/name="file"/.test(text)) return send(400, { error: 'the form needs a file' }), true;
    if (!/\.mmdb(\.gz)?$/i.test(name) || !text.includes('MaxMind.com')) {
      audit('geo.refused', name, 'not a MaxMind DB file');
      return send(400, { error: 'not a MaxMind DB file (no metadata marker)' }), true;
    }
    const slot = /asn/i.test(name) ? 'asn' : 'location';
    const s = g.slots[slot];
    const built = iso(now - DAY);
    const type = slot === 'asn' ? 'DBIP-ASN-Lite (compat=GeoLite2-ASN)' : 'DBIP-City-Lite';
    const installed = { database_type: type, vendor: 'DB-IP', edition: slot === 'asn' ? 'asn' : 'city', built, installed: iso(now), origin: `upload ${name} by admin`, size: raw.length };
    s.previous = s.installed;
    s.installed = installed;
    s.active = { ...s.active, built, database_type: type, size: raw.length };
    audit('geo.install', name, `${type} built ${built.slice(0, 10)}`);
    return send(200, { installed, status: status(g, now) }), true;
  }
  return send(404, { error: `No route for ${method} ${p}.` }), true;
}

// Sample calls for the route coverage test in mock.test.mjs.
export const GEO_ROUTES = [
  ['GET', '/api/geo/status'], ['GET', '/api/geo/lookup?ip=203.0.113.7,10.0.0.1'],
  ['GET', '/api/geo/map?from=-24h&to=now&direction=both&host=&sensor=&protocol='],
  ['POST', '/api/geo/databases/asn/rollback', {}],
];
