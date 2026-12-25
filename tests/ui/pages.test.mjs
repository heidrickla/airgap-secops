import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { tableHTML, card, statCard, pageTitle } from '../../ui/ui.js';
import { shade } from '../../ui/pages/detections.js';
import { findingRows } from '../../ui/pages/entities.js';

const UI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../ui');
const pages = fs.readdirSync(path.join(UI, 'pages')).filter((f) => f.endsWith('.js'));

test('every page module loads without a DOM and exports render()', async () => {
  const expected = ['overview', 'search', 'alerts', 'incidents', 'endpoints', 'containment', 'entities', 'detections', 'playbooks', 'intel', 'network', 'deception', 'dashboards', 'sources', 'updates', 'admin', 'validation', 'hunt', 'noise', 'notifications'];
  assert.deepEqual(pages.map((p) => p.replace('.js', '')).sort(), expected.sort());
  for (const p of pages) assert.equal(typeof (await import(`../../ui/pages/${p}`)).render, 'function', p);
});

test('the shell routes to exactly the page files that exist', () => {
  const app = fs.readFileSync(path.join(UI, 'app.js'), 'utf8');
  for (const p of pages) assert.ok(app.includes(`./pages/${p}`), `${p} is not in the nav`);
});

test('index.html and login.html use the vendored theme and nothing external', () => {
  for (const f of ['index.html', 'login.html']) {
    const h = fs.readFileSync(path.join(UI, f), 'utf8');
    assert.match(h, /airgap-theme\/theme\.css/);
    assert.match(h, /airgap-theme\/theme\.js/);
    assert.ok(!/(?:src|href)="https?:\/\//.test(h), `${f} references an external URL`);
  }
  const theme = fs.readFileSync(path.join(UI, 'airgap-theme/theme.css'), 'utf8');
  assert.match(theme, /^\/\* airgap-theme \d+\.\d+\.\d+/);
  assert.equal(fs.readFileSync(path.join(UI, 'airgap-theme/VERSION'), 'utf8').trim(), theme.match(/airgap-theme (\S+)/)[1]);
});

test('pages carry no inline script, which the server CSP refuses', () => {
  for (const f of ['index.html', 'login.html']) {
    const h = fs.readFileSync(path.join(UI, f), 'utf8');
    for (const m of h.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
      assert.match(m[1], /\bsrc=/, `${f}: inline <script>`);
      assert.equal(m[2].trim(), '', `${f}: inline script body`);
    }
    assert.ok(!/\son[a-z]+=/.test(h), `${f}: inline event handler`);
  }
});

test('no UI source uses external hosts, emoji, or hard-coded colors outside the theme tokens', () => {
  const files = [...pages.map((p) => `pages/${p}`), 'app.js', 'analyst.js', 'crown.js', 'geo-admin.js', 'geo-lib.js', 'geo-map.js', 'integrity.js', 'api.js', 'util.js', 'ui.js', 'charts.js', 'network-lib.js', 'noise-lib.js', 'graph.js', 'intel-lib.js', 'hunt-lib.js', 'deception-lib.js', ...fs.readdirSync(path.join(UI, 'intel')).map((f) => `intel/${f}`), 'fleet.js', 'winlog.js', 'sigma.js', 'contain.js', 'storyline.js', 'query.js', 'viz.js', 'playbook-graph.js', 'updates-lib.js', 'notify-banner.js', 'app.css', 'index.html', 'login.html', 'login.js'];
  for (const f of files) {
    const s = fs.readFileSync(path.join(UI, f), 'utf8');
    assert.ok(!/https?:\/\/(?!10\.|127\.|localhost|ha\.example|x\b|bad\.example|www\.w3\.org)/.test(s.replace(/placeholder="[^"]*"/g, '')), `${f}: external URL`);
    assert.ok(!/\p{Extended_Pictographic}/u.test(s), `${f}: emoji`);
    assert.ok(!/(?:color|fill|stroke|background)\s*[:=]\s*["']?#[0-9a-fA-F]{3,8}\b/.test(s), `${f}: hex color literal`);
  }
});

test('tableHTML builds scrollable, labelled tables and an empty message', () => {
  const t = tableHTML({ head: ['A', 'B'], rows: [['x', { h: '<b>1</b>', c: 'n' }]] });
  assert.match(t, /^<div class="tw"><table class="stack-sm/);
  assert.match(t, /<td data-l="A">x<\/td><td class="n" data-l="B"><b>1<\/b><\/td>/);
  assert.match(tableHTML({ head: ['A'], rows: [], empty: 'None <here>' }), /class="empty">None &lt;here&gt;/);
});

test('card, stat and title helpers escape their text and use theme classes', () => {
  assert.match(card('A<b>', 'body', { cls: 's4' }), /class="card s4"><h2><i><\/i>A&lt;b&gt;/);
  assert.match(statCard('MTTR', '3h', '', 'label'), /class="card stat s3"/);
  assert.match(pageTitle('Alerts', 'sub'), /class="page-title card"/);
});

test('ATT&CK shading grows with rule count and is zero for uncovered techniques', () => {
  assert.equal(shade(0, 5), 0);
  assert.ok(shade(1, 5) < shade(3, 5) && shade(3, 5) < shade(5, 5));
  assert.ok(shade(5, 5) <= 0.6);
});

test('the entity page lists counting findings first and marks the explained ones', () => {
  const f = (id, time, explained, extra = {}) => ({ time, rule_id: 'r', title: `<${id}>`, risk: 40, score: explained ? 0 : 20, summary: '', alert_id: id, explained, ...extra });
  const rows = findingRows([
    f('new-explained', '2026-12-25T06:00:00Z', true),
    f('old', '2026-12-20T06:00:00Z', false),
    f('repeat', '2026-12-24T06:00:00Z', false, { repeat_of: 'first' }),
  ]);
  assert.deepEqual(rows.map((r) => /&lt;(.*)&gt;/.exec(r[1])[1]), ['repeat', 'old', 'new-explained']);
  assert.match(rows[0][1], /alerts\/first"/);
  assert.equal(rows[0][2].h, '20');
  assert.match(rows[2][2], /explained/);
  const many = Array.from({ length: 300 }, (_, i) => f(`e${i}`, '2026-12-25T06:00:00Z', true));
  const shown = findingRows([...many, f('counts', '2026-12-19T06:00:00Z', false)]);
  assert.equal(shown.length, 100);
  assert.match(shown[0][1], /counts/);
});
