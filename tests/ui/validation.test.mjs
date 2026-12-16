// The Validation page's helpers, the validated overlay on the ATT&CK view,
// and the mock's validation routes keeping the shapes of docs/API.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMock } from './mock-server.mjs';
import { stateBadge, countsHTML, STATE_LABEL } from '../../ui/pages/validation.js';
import { validatedMap, validatedCell } from '../../ui/pages/detections.js';

const mock = createMock();
const base = await mock.listen(0);
test.after(() => mock.close());

async function login(user) {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  const me = await r.json();
  return { cookie: r.headers.get('set-cookie').split(';')[0], csrf: me.csrf };
}
const call = async (s, method, p, body) => {
  const headers = { Cookie: s.cookie };
  if (method !== 'GET') { headers['X-CSRF-Token'] = s.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
};

test('check states read as words in theme badges, and counts keep a fixed order', () => {
  assert.equal(stateBadge('detected'), '<span class="badge ok">detected</span>');
  assert.equal(stateBadge('no_rule'), '<span class="badge bad">no rule</span>');
  assert.match(stateBadge('<x>'), /&lt;x&gt;/);
  assert.equal(countsHTML({ missed: 1, detected: 2 }), '<span class="badge ok">2 detected</span> <span class="badge bad">1 missed</span>');
  assert.match(countsHTML({}), /no checks/);
  for (const s of ['queued', 'running', 'waiting', 'detected', 'partial', 'missed', 'no_rule', 'failed', 'skipped', 'unmapped']) assert.ok(STATE_LABEL[s], s);
});

test('the ATT&CK view marks validated techniques and the ones that stopped firing', () => {
  const cov = { techniques: [
    { id: 'T1059.004', state: 'validated', failing: false, validated: { at: '2026-12-15T12:00:00Z' } },
    { id: 'T1053.003', state: 'validated', failing: true, validated: { at: '2026-12-01T08:00:00Z' } },
    { id: 'T1110', state: 'covered', failing: false, validated: null },
  ] };
  const m = validatedMap(cov);
  assert.deepEqual([...m.keys()], ['T1059.004', 'T1053.003']);
  assert.deepEqual(validatedCell(m.get('T1059.004')), { cls: ' val', note: '; validated 2026-12-15' });
  assert.deepEqual(validatedCell(m.get('T1053.003')), { cls: ' val-fail', note: '; validated 2026-12-01, missed since' });
  assert.deepEqual(validatedCell(m.get('T1110')), { cls: '', note: '' });
  assert.equal(validatedMap(null).size, 0, 'an older server without validation still draws the matrix');
});

test('the mock validation routes answer in the documented shapes and roles', async () => {
  const admin = await login('admin');
  const viewer = await login('viewer');
  const lib = (await call(viewer, 'GET', '/api/validation/tests')).body;
  assert.deepEqual(Object.keys(lib).sort(), ['redteam_dir', 'sets', 'tests', 'window_minutes']);
  const cov = (await call(viewer, 'GET', '/api/validation/coverage')).body;
  assert.deepEqual(Object.keys(cov).sort(), ['gaps', 'summary', 'techniques']);
  assert.deepEqual(Object.keys(cov.summary).sort(), ['covered', 'failing', 'not_covered', 'techniques', 'validated']);
  assert.ok(cov.techniques.some((t) => t.state === 'validated' && t.failing));
  assert.equal(cov.gaps[0].reason, 'regressed');
  const runs = (await call(viewer, 'GET', '/api/validation/runs')).body.runs;
  assert.deepEqual(Object.keys(runs[0]).sort(), ['agent_id', 'author', 'counts', 'created', 'host', 'id', 'kind', 'name', 'schedule_id', 'state', 'window_secs']);
  const d = (await call(viewer, 'GET', '/api/validation/runs/' + runs[0].id)).body;
  assert.deepEqual(Object.keys(d.checks[0]).sort(), ['command_id', 'detail', 'evaluated', 'events', 'expected_rules', 'extras', 'finished', 'hosts', 'id', 'ips', 'kind', 'label', 'marker', 'missing', 'optional_rules', 'run_id', 'seen', 'seq', 'source', 'started', 'state', 'techniques', 'test_id']);
  assert.equal((await call(viewer, 'POST', '/api/validation/runs', { agent_id: 'x', set: 'all' })).status, 403);
  assert.equal((await call(viewer, 'POST', '/api/validation/schedules', { name: 'n' })).status, 403);
  const analyst = await login('analyst');
  assert.equal((await call(analyst, 'POST', '/api/validation/schedules', { name: 'n' })).status, 403, 'schedules are admin work');
  const s = (await call(admin, 'GET', '/api/validation/schedules')).body.schedules[0];
  assert.equal(s.enabled, false, 'schedules start off');
});
