// The Sigma library tab: the pure helpers of ui/sigma.js and the routes the tab calls,
// against the mock server.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMock } from './mock-server.mjs';
import { listQuery, parseExclusions, exclusionsText, tuningFrom, reportText, stateBadge, sigmaHref } from '../../ui/sigma.js';

const NETCAT = '7f734ed0-4f47-46c0-837f-6ee62505abd9';
const FIELDREF = 'f01d1f70-cd41-42ec-9c0b-26dd9c22bf29';

test('listQuery keeps only the known filters and pages by 100', () => {
  assert.deepEqual(listQuery({ tab: 'sigma', q: 'nc', level: 'high', rule: 'x', offset: '200', n: '5' }), { q: 'nc', level: 'high', offset: 200, limit: 100 });
  assert.deepEqual(listQuery({}), { limit: 100 });
  assert.equal(sigmaHref({ rule: 'a b' }), '#/detections?tab=sigma&rule=a+b');
});

test('exclusions read one per line and round-trip', () => {
  const list = parseExclusions('host equals build01\n\n  process.command_line contains  pentest box \n');
  assert.deepEqual(list, [{ field: 'host', op: 'equals', value: 'build01' }, { field: 'process.command_line', op: 'contains', value: 'pentest box' }]);
  assert.deepEqual(parseExclusions(exclusionsText(list)), list);
  assert.throws(() => parseExclusions('host is build01'), /line 1/);
  assert.deepEqual(parseExclusions(''), []);
});

test('the tuning form maps to the PATCH body, with null for the defaults', () => {
  assert.deepEqual(tuningFrom({ enabled: '', severity: '', exclusions: '' }), { enabled: null, severity: null, exclusions: [] });
  assert.deepEqual(tuningFrom({ enabled: 'off', severity: 'critical', exclusions: 'user equals svc' }), { enabled: false, severity: 'critical', exclusions: [{ field: 'user', op: 'equals', value: 'svc' }] });
  assert.equal(tuningFrom({ enabled: 'on' }).enabled, true);
});

test('import reports and states read in words', () => {
  assert.equal(reportText(null), 'Nothing imported yet.');
  assert.equal(reportText({ rules: 3302, source: 'sigma_all_rules.zip', added: 3302, updated: 0, unchanged: 0, compiled: 3299, mapped: 306, enabled: 266, failed: [] }),
    '3302 rules from sigma_all_rules.zip, 3302 added, 0 updated, 0 unchanged, 3299 compile, 306 mapped, 266 enabled.');
  assert.match(stateBadge('unsupported'), /badge warn/);
  assert.match(stateBadge('<x>'), /&lt;x&gt;/);
});

const mock = createMock();
const base = await mock.listen(0);
test.after(() => mock.close());

async function login(user = 'admin') {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  const me = await r.json();
  return { cookie: r.headers.get('set-cookie').split(';')[0], csrf: me.csrf };
}
const call = async (s, method, p, body) => {
  const headers = { Cookie: s.cookie };
  if (method !== 'GET') headers['X-CSRF-Token'] = s.csrf;
  let payload;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(base + p, { method, headers, body: payload });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};

test('the library lists, filters and counts in the documented shape', async () => {
  const s = await login();
  const all = (await call(s, 'GET', '/api/sigma/rules')).body;
  assert.deepEqual(Object.keys(all).sort(), ['facets', 'offset', 'rules', 'stats', 'total']);
  assert.deepEqual(Object.keys(all.stats).sort(), ['compiled', 'default_enabled', 'enabled', 'mapped', 'total', 'tuned']);
  assert.deepEqual(Object.keys(all.rules[0]).sort(), ['author', 'default_enabled', 'enabled', 'hits_24h', 'id', 'level', 'logsource', 'rule_id', 'severity', 'state', 'status', 'tactics', 'techniques', 'title', 'tuned']);
  assert.equal(all.facets.state.unsupported, 1);
  assert.equal((await call(s, 'GET', '/api/sigma/rules?state=ok&enabled=true')).body.total, 3);
  assert.equal((await call(s, 'GET', '/api/sigma/rules?q=netcat')).body.rules[0].id, NETCAT);
  assert.equal((await call(s, 'GET', '/api/sigma/rules?tactic=stealth')).body.total, 3);
  const d = (await call(s, 'GET', '/api/sigma/rules/' + NETCAT)).body;
  for (const k of ['yaml', 'compiled', 'attribution', 'license', 'tuning', 'problems', 'unmapped', 'kinds']) assert.ok(k in d, k);
  assert.equal((await call(s, 'GET', '/api/sigma/rules/nope')).status, 404);
});

test('tuning, the hit test and bulk switches follow the roles', async () => {
  const s = await login();
  const v = await login('viewer');
  const a = await login('analyst');
  assert.equal((await call(a, 'PATCH', '/api/sigma/rules/' + NETCAT, { enabled: false })).status, 403);
  assert.equal((await call(v, 'POST', `/api/sigma/rules/${NETCAT}/test`, { days: 7 })).status, 403);
  assert.equal((await call(a, 'POST', `/api/sigma/rules/${NETCAT}/test`, { days: 7 })).status, 200);

  const excl = [{ field: 'host', op: 'equals', value: 'web1' }];
  const before = (await call(s, 'POST', `/api/sigma/rules/${NETCAT}/test`, { days: 7 })).body;
  const after = (await call(s, 'POST', `/api/sigma/rules/${NETCAT}/test`, { days: 7, tuning: { exclusions: excl } })).body;
  assert.ok(after.sample.length < before.sample.length && after.sample.every((e) => e.host !== 'web1'));
  assert.equal((await call(s, 'POST', `/api/sigma/rules/${NETCAT}/test`, { days: 90 })).status, 400);

  const t = await call(s, 'PATCH', '/api/sigma/rules/' + NETCAT, { severity: 'critical', exclusions: excl });
  assert.equal(t.body.severity, 'critical');
  assert.equal(t.body.tuned, true);
  assert.equal((await call(s, 'PATCH', '/api/sigma/rules/' + NETCAT, { colour: 'red' })).status, 400);
  assert.equal((await call(s, 'PATCH', '/api/sigma/rules/' + FIELDREF, { enabled: true })).status, 400);

  const off = (await call(s, 'POST', '/api/sigma/bulk', { filter: { logsource: 'linux/process_creation' }, enabled: false })).body;
  assert.equal(off.changed, 3);
  assert.equal(off.stats.enabled, 1);
  const back = (await call(s, 'POST', '/api/sigma/bulk', { filter: {}, enabled: null })).body;
  assert.equal(back.stats.enabled, 3);
  assert.equal((await call(s, 'POST', '/api/sigma/bulk', { enabled: true })).status, 400);
  const audit = JSON.stringify((await call(s, 'GET', '/api/audit?limit=20')).body);
  assert.match(audit, /sigma\.tune/);
  assert.match(audit, /sigma\.bulk/);
});

test('an upload adds an import report; other files are refused', async () => {
  const s = await login();
  const fd = new FormData();
  fd.append('file', new Blob(['PK']), 'sigma_all_rules.zip');
  const r = await call(s, 'POST', '/api/sigma/import', fd);
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(r.body).sort(), ['added', 'author', 'compiled', 'duplicates', 'enabled', 'enabled_by_default', 'failed', 'files', 'id', 'mapped', 'rules', 'source', 'time', 'unchanged', 'unmapped_fields', 'unmapped_logsources', 'unsupported', 'updated']);
  const bad = new FormData();
  bad.append('file', new Blob(['x']), 'notes.txt');
  assert.equal((await call(s, 'POST', '/api/sigma/import', bad)).status, 400);
  const a = await login('analyst');
  assert.equal((await call(a, 'POST', '/api/sigma/import', fd)).status, 403);
  const list = (await call(s, 'GET', '/api/sigma/imports')).body;
  assert.equal(list[0].source, 'sigma_all_rules.zip');
  assert.equal(list[0].author, 'admin');
  const m = (await call(s, 'GET', '/api/sigma/mapping')).body;
  assert.ok(m.logsources.length && m.inbox);
});
