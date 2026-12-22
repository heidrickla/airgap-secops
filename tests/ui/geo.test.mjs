// Geolocation in the UI: the projection, shapes, flags and event geo in Node;
// the Traffic map, its click-through, 390 px layout, the admin card and the
// address decorations in headless Chrome against the mock server.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  project, decodeRing, flag, prefixes, storedGeo, eventGeo, remoteGeo, countryQuery, shade, radius,
  setShapes, MAP_W, MAP_H, attributionHTML, locationHTML, eventGeoHTML,
} from '../../ui/geo-lib.js';
import { mapSVG, directionOf, panelMapHTML, countriesTable } from '../../ui/geo-map.js';
import { vizHTML, VIZ } from '../../ui/viz.js';
import { createMock } from './mock-server.mjs';
import { geoMap } from './mock-geo.mjs';
import { findChrome, launch, visit, evalJs, signIn } from './browser-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const UI = path.resolve(HERE, '../../ui');
const SHAPES = JSON.parse(fs.readFileSync(path.join(UI, 'geo/countries-110m.json'), 'utf8'));

test('the checked-in shapes name their source and licence and stay small', () => {
  assert.match(SHAPES.source, /Natural Earth 1:110m/);
  assert.match(SHAPES.license, /Public domain/);
  assert.match(SHAPES.simplified, /Douglas-Peucker/);
  assert.ok(fs.statSync(path.join(UI, 'geo/countries-110m.json')).size < 64 * 1024);
  const codes = SHAPES.countries.map((c) => c.iso);
  assert.ok(codes.length > 150, `${codes.length} countries`);
  assert.equal(new Set(codes).size, codes.length);
  for (const c of codes) assert.match(c, /^[A-Z]{2}$/);
  for (const want of ['US', 'FR', 'NO', 'DE', 'JP', 'BR', 'AU', 'RU', 'CN', 'IN', 'ZA', 'XK', 'CY', 'SO']) assert.ok(codes.includes(want), want);
  // Every ring decodes to plausible coordinates.
  for (const c of SHAPES.countries) {
    for (const r of c.rings) {
      for (const [lon, lat] of decodeRing(r)) assert.ok(lon >= -180 && lon <= 180 && lat >= -90 && lat <= 90, `${c.iso} ${lon},${lat}`);
    }
  }
  // France's mainland sits around 2E 46N.
  const fr = SHAPES.countries.find((c) => c.iso === 'FR');
  const pts = fr.rings.flatMap(decodeRing);
  assert.ok(pts.some(([lon, lat]) => Math.abs(lon - 2) < 6 && Math.abs(lat - 46) < 5));
});

test('the Equal Earth projection keeps the map inside its box, north up', () => {
  const [x0, y0] = project(0, 0);
  assert.equal(x0, MAP_W / 2);
  assert.ok(y0 > 0 && y0 < MAP_H);
  assert.ok(project(-180, 0)[0] <= 0.1 && project(180, 0)[0] >= MAP_W - 0.1);
  assert.ok(project(0, 60)[1] < project(0, 0)[1], 'north is up');
  assert.ok(project(0, -80)[1] <= MAP_H, 'clamped above Antarctica');
  assert.ok(project(10, 50)[0] > project(-10, 50)[0]);
});

test('flags come from regional indicator letters at run time, with the code beside', () => {
  assert.deepEqual([...flag('fr')].map((c) => c.codePointAt(0)), [0x1f1eb, 0x1f1f7]);
  assert.equal(flag('X'), '');
  assert.equal(flag('12'), '');
  assert.equal(flag(null), '');
});

test('geo field names follow the address field form, as enrich.rs writes them', () => {
  assert.deepEqual(prefixes('source.ip'), { geo: 'source.geo', as: 'source.as' });
  assert.deepEqual(prefixes('src_ip'), { geo: 'src_geo', as: 'src_as' });
  assert.deepEqual(prefixes('remote_addr'), { geo: 'remote_addr.geo', as: 'remote_addr.as' });
});

test('stored geo reads back from flat or nested event fields', () => {
  const ev = {
    src_ip: '10.0.0.5', dst_ip: '192.0.2.10',
    fields: {
      'src_geo.network': 'internal', 'dst_geo.country_iso_code': 'FR', 'dst_geo.country_name': 'France', 'dst_geo.city_name': 'Paris',
      'dst_as.number': '64496', 'dst_as.organization.name': 'Example Hosting SAS', 'remote_addr': '198.51.100.9', 'remote_addr.geo.country_iso_code': 'JP',
    },
  };
  assert.deepEqual(storedGeo(ev, 'src_ip'), { internal: true });
  assert.equal(storedGeo(ev, 'dst_ip').city_name, 'Paris');
  assert.equal(storedGeo(ev, 'source.ip'), null);
  assert.deepEqual(eventGeo(ev).map((x) => [x.field, x.ip]), [['dst_ip', '192.0.2.10'], ['remote_addr', '198.51.100.9'], ['src_ip', '10.0.0.5']]);
  assert.equal(remoteGeo(ev).country_iso_code, 'FR');
  const html = eventGeoHTML(ev);
  assert.match(html, /Paris, France/);
  assert.match(html, /AS64496 Example Hosting SAS/);
  assert.match(html, /internal/);
  assert.equal(eventGeoHTML({ host: 'x' }), '');
  // An inbound login: only the source is public.
  assert.equal(remoteGeo({ 'source.ip': '198.51.100.9', 'source.geo.country_iso_code': 'JP' }).country_iso_code, 'JP');
});

test('a country search covers both ends, or one per direction', () => {
  assert.equal(countryQuery('fr', 'inbound'), '(src_geo.country_iso_code=FR OR source.geo.country_iso_code=FR OR client.geo.country_iso_code=FR)');
  assert.equal(countryQuery('FR', 'outbound'), '(dst_geo.country_iso_code=FR OR destination.geo.country_iso_code=FR OR server.geo.country_iso_code=FR)');
  assert.equal(countryQuery('FR').split(' OR ').length, 6);
  assert.equal(directionOf(true, false), 'inbound');
  assert.equal(directionOf(false, true), 'outbound');
  assert.equal(directionOf(true, true), 'both');
  assert.equal(directionOf(false, false), 'both');
});

test('shading and point sizes grow with volume and stay bounded', () => {
  assert.equal(shade(0, 10), 0);
  assert.ok(shade(1, 1000) < shade(100, 1000) && shade(100, 1000) < shade(1000, 1000));
  assert.ok(shade(1000, 1000) <= 0.9);
  assert.ok(radius(1, 100) < radius(100, 100) && radius(100, 100) <= 10);
});

test('the map shades countries with traffic and links each to its search', () => {
  const r = geoMap({ from: '-24h' });
  const svg = mapSVG(SHAPES, r, { direction: 'outbound', from: '-7d', home: r.home });
  assert.equal((svg.match(/<a href=/g) || []).length, SHAPES.countries.length);
  assert.match(svg, /data-iso="US" aria-label="United States: [\d.]+k? connections"><path class="geo-land hot"/);
  assert.match(svg, /data-iso="FR" aria-label="France"><path class="geo-land"/);
  assert.match(svg, /href="#\/search\?q=[^"]*dst_geo.country_iso_code%3DDE[^"]*from=-7d/);
  assert.ok((svg.match(/class="geo-arc"/g) || []).length > 0, 'outbound arcs from home');
  assert.equal((svg.match(/class="geo-arc in"/g) || []).length, 0);
  assert.match(svg, /class="geo-home"/);
  assert.ok(!/https?:/.test(svg.replace('http://www.w3.org', '')), 'nothing external');
  const t = countriesTable(r, 'both', '-24h');
  for (const c of r.countries) assert.ok(t.includes(`>${c.name}<`), c.name);
});

test('a dashboard map panel draws a country column and keeps the values in a table', () => {
  assert.ok(VIZ.includes('map'));
  setShapes(null);
  assert.match(vizHTML('map', { columns: ['c', 'count'], rows: [{ c: 'FR', count: 3 }] }), /Loading the map/);
  setShapes(SHAPES);
  const h = vizHTML('map', { columns: ['dst_geo.country_iso_code', 'count'], rows: [{ 'dst_geo.country_iso_code': 'FR', count: 3 }, { 'dst_geo.country_iso_code': 'de', count: 1 }] });
  assert.match(h, /<svg class="geo-map"/);
  assert.match(h, /data-iso="FR" aria-label="France: 3 connections"/);
  assert.match(h, /<summary>Values<\/summary>/);
  assert.match(panelMapHTML({ columns: ['host', 'count'], rows: [{ host: 'web1', count: 2 }] }), /needs a country code column/);
});

test('attribution links come from the server, and the location card explains internal and unknown', () => {
  assert.equal(attributionHTML([{ text: 'IP geolocation by DB-IP', url: 'https://db-ip.com', license: 'CC BY 4.0' }]),
    '<a href="https://db-ip.com" rel="noreferrer noopener" target="_blank">IP geolocation by DB-IP</a> <span class="faint">(CC BY 4.0)</span>');
  assert.equal(attributionHTML([]), '');
  assert.match(locationHTML({ scope: 'internal' }), /internal address/);
  assert.match(locationHTML({ scope: 'public', geo: null }), /do not know this address/);
  assert.match(locationHTML({ scope: 'public', geo: { country_iso_code: 'NL', country_name: 'Netherlands', city_name: 'Amsterdam', as_number: 64500, as_organization: 'X', lat: 52.37, lon: 4.89 } }), /Amsterdam[\s\S]*52.37, 4.89[\s\S]*AS64500 X/);
});

test('the geo UI files use no external hosts, emoji or hard-coded colors', () => {
  for (const f of ['geo-lib.js', 'geo-map.js', 'geo-admin.js', 'geo/countries-110m.json']) {
    const s = fs.readFileSync(path.join(UI, f), 'utf8');
    assert.ok(!/https?:\/\/(?!www\.w3\.org)/.test(s), `${f}: external URL`);
    assert.ok(!/\p{Extended_Pictographic}|[\u{1F1E6}-\u{1F1FF}]/u.test(s), `${f}: emoji or flag literal`);
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(s.replace(/#\/[a-z]/g, '')), `${f}: hex color literal`);
  }
});

const chrome = findChrome();
const settle = (ms = 500) => `new Promise((r) => setTimeout(r, ${ms}))`;

test('the Traffic map renders offline, clicks through to a search and fits 390 px', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const urls = [];
  b.cdp.listeners.push((m) => { if (m.method === 'Network.requestWillBeSent') urls.push(m.params.request.url); });
  try {
    await signIn(b, base);
    for (const width of [1400, 390]) {
      b.errors.length = 0;
      urls.length = 0;
      await visit(b, `${base}/index.html#/network/map`, { width, height: 900 });
      assert.deepEqual(b.errors, [], `console at ${width}px`);
      const foreign = urls.filter((u) => !u.startsWith(base) && !u.startsWith('data:') && u !== 'about:blank');
      assert.deepEqual(foreign, [], `requests to other origins at ${width}px`);
      assert.ok(urls.some((u) => u.endsWith('/geo/countries-110m.json')), 'shapes from this server');
      const m = await evalJs(b, `({
        paths: document.querySelectorAll('svg.geo-map path.geo-land').length,
        hot: document.querySelectorAll('svg.geo-map path.geo-land.hot').length,
        arcs: document.querySelectorAll('svg.geo-map .geo-arc').length,
        w: document.querySelector('svg.geo-map').getBoundingClientRect().width,
        h: document.querySelector('svg.geo-map').getBoundingClientRect().height,
        side: document.documentElement.scrollWidth - innerWidth,
        tables: [...document.querySelectorAll('#gtables h2')].map((h) => h.textContent),
        rows: document.querySelectorAll('#gtables table')[0].querySelectorAll('tbody tr').length,
        note: document.querySelector('#gnote').innerText,
        attr: document.querySelector('#gnote a') && document.querySelector('#gnote a').getAttribute('href'),
      })`);
      assert.ok(m.paths > 150, `${m.paths} countries drawn`);
      assert.ok(m.hot >= 10, `${m.hot} countries shaded`);
      assert.ok(m.arcs > 0, 'arcs from home');
      assert.ok(m.w > 300 && m.w <= width && m.h > 100, `map ${m.w}x${m.h} at ${width}px`);
      assert.ok(m.side <= 0, `scrolls sideways at ${width}px`);
      assert.deepEqual(m.tables, ['Countriesall located countries', 'Top autonomous systems', 'Placespoints on the map']);
      assert.equal(m.rows, 12, 'every country is in the table');
      assert.match(m.note, /IP geolocation by DB-IP/);
      assert.equal(m.attr, 'https://db-ip.com');
    }
    // Outbound only: the request asks for it and the inbound arcs go.
    urls.length = 0;
    await evalJs(b, `document.querySelector('#ginb').click(); ${settle()}`);
    assert.ok(urls.some((u) => u.includes('/api/geo/map') && u.includes('direction=outbound')), urls.join(' '));
    assert.equal(await evalJs(b, 'document.querySelectorAll(".geo-arc.in").length'), 0);
    assert.ok(await evalJs(b, 'document.querySelectorAll(".geo-arc").length') > 0);
    assert.match(await evalJs(b, 'location.hash'), /direction=outbound/);
    // A protocol filter narrows the request.
    urls.length = 0;
    await evalJs(b, `const i = document.querySelector('#gproto'); i.value = 'dns'; i.dispatchEvent(new Event('input', { bubbles: true })); ${settle(900)}`);
    assert.ok(urls.some((u) => u.includes('/api/geo/map') && u.includes('protocol=dns')), urls.join(' '));
    // Clicking a country opens a search for its traffic in that direction.
    await evalJs(b, `document.querySelector('svg.geo-map a[data-iso="DE"] path').dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true })); ${settle(900)}`);
    const hash = decodeURIComponent(await evalJs(b, 'location.hash'));
    assert.match(hash, /^#\/search\?/);
    assert.match(hash, /dst_geo\.country_iso_code=DE/);
    assert.ok(!hash.includes('src_geo.country_iso_code=DE'), 'outbound only');
    assert.match(await evalJs(b, 'document.querySelector("#view").innerText'), /Search|matched|events/i);
  } finally {
    await b.close();
    await mock.close();
  }
});

test('the admin card shows attribution and the stale warning, uploads and rolls back', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/admin`, { width: 1400 });
    assert.deepEqual(b.errors, []);
    const card = await evalJs(b, `({
      text: document.querySelector('#geo-card').innerText,
      link: document.querySelector('#geo-card a[href="https://db-ip.com"]').textContent,
      fetchOff: document.querySelector('#geo-fetch').disabled,
      rollback: [...document.querySelectorAll('[data-geo-rollback]')].map((x) => x.dataset.geoRollback),
    })`);
    assert.equal(card.link, 'IP geolocation by DB-IP');
    assert.match(card.text, /CC BY 4\.0/);
    assert.match(card.text, /stale/);
    assert.match(card.text, /The location database \(DBIP-City-Lite\) was built 75 days ago/);
    assert.match(card.text, /off \(geo\.fetch_enabled\)/);
    assert.equal(card.fetchOff, true);
    assert.deepEqual(card.rollback, ['asn']);
    // A file that is not a database is refused with the reason.
    const upload = (name, body) => evalJs(b, `(async () => {
      const dt = new DataTransfer();
      dt.items.add(new File([${JSON.stringify(body)}], ${JSON.stringify(name)}));
      const input = document.querySelector('#geo-up input[type=file]');
      input.files = dt.files;
      document.querySelector('#geo-up button[type=submit]').click();
      await ${settle(800)};
      return document.querySelector('#geo-res').innerText;
    })()`);
    assert.match(await upload('notes.txt', 'hello'), /not a MaxMind DB/);
    assert.match(await upload('dbip-city-lite-2026-12.mmdb', 'data «ÍïMaxMind.com meta'), /Installed DBIP-City-Lite/);
    const after = await evalJs(b, 'document.querySelector("#geo-card").innerText');
    assert.ok(!/was built 75 days ago/.test(after), 'the stale warning cleared');
    assert.deepEqual(await evalJs(b, '[...document.querySelectorAll("[data-geo-rollback]")].map((x) => x.dataset.geoRollback)'), ['location', 'asn']);
    assert.match(await evalJs(b, `${settle(300)}.then(() => document.querySelector('#audit').innerText)`), /geo\.install/);
    // Rollback asks first, then swaps.
    await evalJs(b, `document.querySelector('[data-geo-rollback="location"]').click(); ${settle(300)}`);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle(800)}`);
    assert.match(await evalJs(b, 'document.querySelector("#geo-card").innerText'), /was built 75 days ago/);
    assert.deepEqual(b.errors.filter((e) => !/status of 400/.test(e)), []);
  } finally {
    await b.close();
    await mock.close();
  }
});

test('addresses on alerts, entities and indicators show where they are', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/alerts/0190a000-0000-7000-8000-000000000001`);
    const tag = await evalJs(b, `${settle(300)}.then(() => { const t = document.querySelector('a.ent[data-geo="public"] + .geo-tag'); return t && { text: t.innerText, title: t.title }; })`);
    assert.ok(tag, 'a country beside the address');
    assert.match(tag.text, /NL/);
    assert.match(tag.title, /Amsterdam, North Holland, Netherlands; AS64500 Example Hosting BV/);
    await visit(b, `${base}/index.html#/entities/ip:203.0.113.7`);
    const loc = await evalJs(b, '[...document.querySelectorAll(".card")].find((c) => c.querySelector("h2") && c.querySelector("h2").textContent.startsWith("Location")).innerText');
    assert.match(loc, /Netherlands/);
    assert.match(loc, /AS64500 Example Hosting BV/);
    await visit(b, `${base}/index.html#/intel?id=ioc1`);
    await evalJs(b, `(document.querySelector('[data-open="ioc1"]') || document.body).click(); ${settle(800)}`);
    assert.match(await evalJs(b, 'document.querySelector("#detail").innerText'), /Location[\s\S]*Netherlands/i);
    assert.deepEqual(b.errors, []);
  } finally {
    await b.close();
    await mock.close();
  }
});
