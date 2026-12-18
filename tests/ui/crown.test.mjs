import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { crownHTML, renderCrown, interval, stateBadge } from '../../ui/crown.js';
import { crownSources } from './mock-crown.mjs';

const UI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../ui');

test('ui/crown.js keeps to the UI rules: no external hosts, emoji or hex colours', () => {
  const s = fs.readFileSync(path.join(UI, 'crown.js'), 'utf8');
  assert.ok(!/https?:\/\//.test(s), 'external URL');
  assert.ok(!/\p{Extended_Pictographic}/u.test(s), 'emoji');
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(s), 'hex colour');
  assert.ok(!/style=/.test(s), 'inline style');
  assert.match(fs.readFileSync(path.join(UI, 'pages/sources.js'), 'utf8'), /renderCrown\(/);
});

test('intervals and state badges read plainly and use the theme badges', () => {
  assert.equal(interval(3600), '1 h');
  assert.equal(interval(86400), '24 h');
  assert.equal(interval(1800), '30 min');
  assert.equal(interval(45), '45 s');
  assert.equal(stateBadge('ok'), '<span class="badge ok">live</span>');
  assert.equal(stateBadge('silent'), '<span class="badge bad">silent</span>');
  assert.equal(stateBadge('waiting'), '<span class="badge warn">not yet heard</span>');
  assert.equal(stateBadge('<x>'), '<span class="badge ">&lt;x&gt;</span>');
});

test('the crown cards show every source, flag the silent one and link its dashboard', () => {
  const d = crownSources(Date.parse('2026-12-15T12:00:00Z'));
  const h = crownHTML(d);
  for (const s of d.sources) {
    assert.ok(h.includes(`data-crown="${s.id}"`), s.id);
    assert.ok(h.includes(`#/dashboards/${s.dashboard}`), s.dashboard);
    assert.ok(h.includes(`docs/CROWN.md#${s.setup}`), s.setup);
  }
  assert.match(h, /Crown-jewel source silent.*vCenter events/s);
  assert.match(h, /6 of 8 live/);
  assert.match(h, /<span class="badge bad">failing<\/span>/);
  assert.match(h, /<span class="badge">off<\/span>/);
  assert.match(h, /vCenter answered 503/);
});

test('no banner while every source is live, and text is escaped', () => {
  const d = crownSources();
  d.sources = d.sources.map((s) => ({ ...s, state: 'ok', label: s.id === 'forge' ? '<img src=x>' : s.label }));
  d.connectors = [];
  const h = crownHTML(d);
  assert.ok(!h.includes('banner'));
  assert.ok(!h.includes('<img'));
  assert.ok(h.includes('&lt;img src=x&gt;'));
  assert.ok(!h.includes('Crown pull connectors'));
});

test('renderCrown appends to the grid, and an older server without the route shows nothing', async () => {
  const el = { html: '', insertAdjacentHTML(_, s) { this.html += s; } };
  await renderCrown(el, { get: async (p) => { assert.equal(p, '/api/crown/sources'); return crownSources(); } });
  assert.match(el.html, /Crown-jewel sources/);
  const old = { html: '', insertAdjacentHTML(_, s) { this.html += s; } };
  await renderCrown(old, { get: async () => { throw Object.assign(new Error('Not found.'), { status: 404 }); } });
  assert.equal(old.html, '');
  const broken = { html: '', insertAdjacentHTML(_, s) { this.html += s; } };
  await renderCrown(broken, { get: async () => { throw Object.assign(new Error('the database is locked'), { status: 500 }); } });
  assert.match(broken.html, /banner error.*database is locked/s);
});

test('unused high-value integrations stay available without flagging first-run problems', () => {
  const d = crownSources(Date.now());
  d.connectors = [];
  for (const s of d.sources) { s.state = 'waiting'; s.last_seen = null; }
  assert.match(crownHTML(d), /<details.*Optional integrations/);
  d.sources[0].state = 'silent';
  assert.doesNotMatch(crownHTML(d), /<details/);
  assert.match(crownHTML(d), /Crown-jewel source silent/);
  d.sources[0].state = 'waiting';
  d.connectors = [{ enabled: true, name: 'active' }];
  assert.doesNotMatch(crownHTML(d), /<details/);
});
