import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RINGS, ringRows, currentRollout, confirmMatches, versionsText, safeLink, summaryLine, rolloutBody, settingsBody, shortSha, sortVulns, outcome,
} from '../../ui/updates-lib.js';
import { createMock } from './mock-server.mjs';

const mock = createMock();
const base = await mock.listen(0);
test.after(() => mock.close());

async function session(user) {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  return { cookie: r.headers.get('set-cookie').split(';')[0], csrf: (await r.json()).csrf };
}

async function call(s, method, path, body) {
  const headers = { Cookie: s.cookie };
  if (method !== 'GET') headers['X-CSRF-Token'] = s.csrf;
  let payload;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const r = await fetch(base + path, { method, headers, body: payload });
  return { status: r.status, body: r.status === 204 ? null : await r.json() };
}

test('ring rows follow the ring order and offer approval only where it is awaited', () => {
  const rollout = { status: 'active', rings: [
    { ring: 'server', status: 'pending', members: [] },
    { ring: 'canary', status: 'done', members: ['sensor1'], started: 1800000000 },
    { ring: 'graylog', status: 'awaiting_approval', members: ['graylog'] },
  ] };
  const rows = ringRows(rollout);
  assert.deepEqual(rows.map((r) => r.ring), RINGS);
  assert.deepEqual(rows.map((r) => r.canApprove), [false, false, true, false, false]);
  assert.equal(rows[0].started, '2027-01-15T08:00:00.000Z');
  assert.deepEqual([rows[0].label, rows[0].cls], ['Done', 'ok']);
  assert.equal(rows[1].label, 'Pending', 'a ring the server did not list yet is pending');
  assert.equal(ringRows({ ...rollout, status: 'halted' })[2].canApprove, false, 'a halted rollout approves nothing');
  assert.deepEqual(outcome('rollback_failed'), ['Rollback failed', 'bad']);
  assert.deepEqual(outcome('new-thing'), ['new-thing', 'unk']);
});

test('the page leads with the running rollout, else the newest', () => {
  assert.equal(currentRollout([{ id: 'a', status: 'done' }, { id: 'b', status: 'active' }]).id, 'b');
  assert.equal(currentRollout([{ id: 'a', status: 'halted' }, { id: 'b', status: 'done' }]).id, 'a');
  assert.equal(currentRollout([]), null);
});

test('patch now needs the exact box name typed back', () => {
  assert.ok(confirmMatches('sensor2', 'sensor2'));
  assert.ok(confirmMatches(' sensor2 ', 'sensor2'));
  for (const bad of ['sensor', 'Sensor2', '', 'sensor22', undefined]) assert.equal(confirmMatches(bad, 'sensor2'), false, String(bad));
  assert.equal(confirmMatches('', ''), false);
});

test('rollout and settings bodies are checked before they are sent', () => {
  assert.deepEqual(rolloutBody({ kind: 'os', target: ' 2026-12-14 ' }), { body: { kind: 'os', target: '2026-12-14', rollback: false } });
  assert.ok(rolloutBody({ kind: 'os', target: '14/12/2026' }).error);
  assert.deepEqual(rolloutBody({ kind: 'app', bundle: 'c'.repeat(64), rollback: true }), { body: { kind: 'app', bundle: 'c'.repeat(64), rollback: true } });
  assert.ok(rolloutBody({ kind: 'app', bundle: 'nope' }).error);
  assert.ok(rolloutBody({ kind: 'x' }).error);
  const modes = { canary: 'automatic', sensors: 'automatic', graylog: 'approve', agents: 'automatic', server: 'approve' };
  assert.deepEqual(settingsBody({ modes, soakOs: '24', soakApp: '2', canary: '' }).body, { modes, soak_os_hours: 24, soak_app_hours: 2, canary: null });
  assert.ok(settingsBody({ modes: { ...modes, server: 'yolo' }, soakOs: 24, soakApp: 2 }).error);
  assert.ok(settingsBody({ modes, soakOs: 'x', soakApp: 2 }).error);
  assert.ok(settingsBody({ modes, soakOs: 24, soakApp: 721 }).error);
});

test('small formatters', () => {
  assert.equal(versionsText({ sensor: '0.2.0' }), 'sensor 0.2.0');
  assert.equal(versionsText({}), '-');
  assert.equal(safeLink('https://archlinux.org/news/x/'), 'https://archlinux.org/news/x/');
  for (const bad of ['javascript:alert(1)', 'http://archlinux.org/', 'https://a" onclick="x', null]) assert.equal(safeLink(bad), null);
  assert.equal(summaryLine({ os_updates_available: 6, os_security_updates: 2 }), '6 OS updates available, 2 security');
  assert.equal(summaryLine({ os_updates_available: 1, os_security_updates: 0 }), '1 OS update available, 0 security');
  assert.equal(summaryLine({ os_updates_available: 0 }), 'No OS updates pending');
  assert.equal(shortSha('a'.repeat(64)), 'aaaaaaaaaaaa');
  const v = sortVulns([{ box: 'b', package: 'z', severity: 'low', kev: false }, { box: 'a', package: 'y', severity: 'high', kev: false }, { box: 'a', package: 'x', severity: 'low', kev: true }]);
  assert.deepEqual(v.map((x) => x.package), ['x', 'y', 'z']);
});

test('the mock answers the page the way the server does', async () => {
  const s = await session('admin');
  const sum = (await call(s, 'GET', '/api/updates/summary')).body;
  assert.equal(sum.os_updates_available, 8);
  assert.equal(sum.held_news, 1);
  const boxes = (await call(s, 'GET', '/api/updates/boxes')).body;
  assert.equal(boxes.canary, 'sensor1');
  assert.deepEqual(boxes.boxes.filter((b) => b.stale).map((b) => b.name), ['sensor4']);
  assert.equal((await call(s, 'POST', '/api/updates/boxes/sensor2/patch-now', { confirm: 'sensor' })).status, 400);
  assert.equal((await call(s, 'POST', '/api/updates/boxes/sensor2/patch-now', { confirm: 'sensor2' })).status, 200);
  const fd = new FormData();
  fd.append('file', new Blob([new Uint8Array([1, 2, 3])]), 'r.agb');
  const up = await call(s, 'POST', '/api/updates/bundles', fd);
  assert.equal(up.status, 201);
  assert.equal(up.body.bundle.version, '0.4.0');
  const news = (await call(s, 'GET', '/api/updates/news')).body.news;
  assert.equal((await call(s, 'POST', '/api/updates/news/ack', { link: news[0].link, title: news[0].title })).status, 200);
  assert.equal((await call(s, 'GET', '/api/updates/summary')).body.held_news, 0);
  const audit = (await call(s, 'GET', '/api/audit?limit=20')).body;
  const actions = audit.map((a) => a.action);
  for (const a of ['updates.patch_now', 'updates.bundle_accepted', 'updates.news_acknowledged']) assert.ok(actions.includes(a), a);
});

test('only admins change anything on the Updates page', async () => {
  const v = await session('viewer');
  assert.equal((await call(v, 'GET', '/api/updates/summary')).status, 200);
  assert.equal((await call(v, 'POST', '/api/updates/boxes/sensor2/patch-now', { confirm: 'sensor2' })).status, 403);
  assert.equal((await call(v, 'POST', '/api/updates/rollouts', { kind: 'os', target: '2026-12-14' })).status, 403);
  assert.equal((await call(v, 'PUT', '/api/updates/settings', {})).status, 403);
  const a = await session('analyst');
  assert.equal((await call(a, 'POST', '/api/updates/rollouts/r-os-1/approve', { ring: 'graylog' })).status, 403);
});
