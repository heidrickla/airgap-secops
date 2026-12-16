// The Hunt page's helpers and the mock's /api/hunts answers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMock } from './mock-server.mjs';
import { HUNT_RUN, HUNT_RUNNING, HUNT_SCHEDULE } from './mock-hunt.mjs';
import {
  tableOf, wordAt, suggest, markError, buildTargets, targetsText, progressText, progressPct, fmtMs, cellText, rowLine, csvHref, intervalText, parseTags, runStateClass,
} from '../../ui/hunt-lib.js';

const schema = { tables: [{ name: 'users', columns: [{ name: 'name' }, { name: 'uid' }, { name: 'login_shell' }, { name: 'shell' }] }, { name: 'processes', columns: [{ name: 'pid' }] }] };

test('the editor finds the table and suggests its columns', () => {
  assert.equal(tableOf('select name from USERS where uid = 0'), 'users');
  assert.equal(tableOf('select name -- from processes\nfrom users'), 'users', 'comments are not the FROM clause');
  assert.equal(tableOf('select name'), '');
  assert.equal(wordAt('select na', 9), 'na');
  assert.equal(wordAt('select name, ', 13), '');
  assert.deepEqual(suggest(schema, 'users', 'sh'), ['shell', 'login_shell'], 'prefix matches first, then the rest');
  assert.deepEqual(suggest(schema, '', ''), ['users', 'processes'], 'tables before FROM');
  assert.deepEqual(suggest(schema, 'nope', 'x'), []);
});

test('a parse error marks the token at its byte offset', () => {
  const q = "select name from users where uid > 'abc'";
  assert.equal(markError(q, q.indexOf("'abc'")), "select name from users where uid &gt; <span class=\"tk-err\">&#39;abc&#39;</span>");
  // Offsets are bytes: a multi-byte character before the error moves it.
  const u = "select name from users where name = 'zoë' and nope = 1";
  const at = new TextEncoder().encode(u.slice(0, u.indexOf('nope'))).length;
  assert.match(markError(u, at), /<span class="tk-err">nope<\/span>/);
  assert.match(markError('select', 99), /select<span class="tk-err"> <\/span>$/, 'an error at the end marks a gap');
});

test('targets, progress and cells read plainly', () => {
  assert.deepEqual(buildTargets('all', ['a'], ['t']), { all: true });
  assert.deepEqual(buildTargets('agents', ['a', 'a', 'b']), { agents: ['a', 'b'] });
  assert.deepEqual(buildTargets('tags', [], ['web']), { tags: ['web'] });
  assert.equal(targetsText({ all: true }), 'all agents');
  assert.equal(targetsText({ agents: ['x'], tags: ['web', 'dmz'] }, (id) => (id === 'x' ? 'web1' : id)), 'web1; tags web, dmz');
  const p = { agents: 4, pending: 1, done: 2, failed: 1, skipped: 0, rows: 1 };
  assert.equal(progressText(p), '2 of 4 answered, 1 waiting, 1 failed, 1 row');
  assert.equal(progressPct(p), 75);
  assert.equal(progressPct({ agents: 0, pending: 0 }), 0);
  assert.equal(fmtMs(184), '184 ms');
  assert.equal(fmtMs(2500), '2.5 s');
  assert.equal(fmtMs(null), '');
  assert.deepEqual([cellText(null), cellText(true), cellText(false), cellText(0)], ['', 'yes', 'no', '0']);
  assert.equal(rowLine({ agent: 'web1', agent_id: 'x', pid: 4102, exe: '/tmp/payload', user: null }), 'pid=4102 exe=/tmp/payload');
  assert.equal(csvHref('r 1', { agent: 'a', q: 'ssh d' }), '/api/hunts/runs/r%201/csv?agent=a&q=ssh+d');
  assert.equal(csvHref('r1'), '/api/hunts/runs/r1/csv');
  assert.deepEqual([intervalText(15), intervalText(60), intervalText(180), intervalText(1440), intervalText(2880)], ['every 15 minutes', 'every 1 hour', 'every 3 hours', 'every 1 day', 'every 2 days']);
  assert.deepEqual(parseTags('Web, dmz  web'), ['web', 'dmz']);
  assert.equal(runStateClass('skipped'), 'unk');
  assert.equal(runStateClass('done'), 'ok');
});

test('the mock answers hunts as docs/API.md describes them', async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  try {
    const login = async (user) => {
      const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
      const me = await r.json();
      return { cookie: r.headers.get('set-cookie').split(';')[0], csrf: me.csrf };
    };
    const call = async (s, method, p, body) => {
      const headers = { Cookie: s.cookie };
      if (method !== 'GET') headers['X-CSRF-Token'] = s.csrf;
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const r = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      const text = await r.text();
      return { status: r.status, headers: r.headers, text, body: r.headers.get('content-type')?.includes('json') && text ? JSON.parse(text) : null };
    };
    const a = await login('analyst');
    const v = await login('viewer');

    const bad = "select name from userz";
    const e = await call(a, 'POST', '/api/hunts/validate', { query: bad });
    assert.equal(e.status, 400);
    assert.equal(e.body.at, bad.indexOf('userz'));
    assert.deepEqual((await call(a, 'POST', '/api/hunts/validate', { query: 'select * from users' })).body.columns, ['name', 'uid', 'gid', 'home', 'shell', 'login_shell']);

    const run = await call(a, 'GET', '/api/hunts/runs/' + HUNT_RUN);
    assert.deepEqual(Object.keys(run.body).sort(), ['agents', 'author', 'columns', 'created', 'finished', 'id', 'max_rows', 'name', 'progress', 'query', 'saved_id', 'schedule_id', 'state', 'targets', 'timeout_secs']);
    assert.deepEqual(Object.keys(run.body.agents[0]).sort(), ['agent_id', 'command_id', 'elapsed_ms', 'error', 'finished', 'hostname', 'rows', 'scanned', 'state', 'timed_out', 'truncated']);
    assert.equal(run.body.progress.rows, 5);
    assert.equal((await call(a, 'GET', '/api/hunts/runs/' + HUNT_RUNNING)).body.state, 'running');

    const res = await call(a, 'GET', `/api/hunts/runs/${HUNT_RUN}/results?q=PAYLOAD`);
    assert.deepEqual(res.body.columns, ['agent', 'agent_id', 'port', 'process', 'user']);
    assert.equal(res.body.total, 1);
    assert.equal(res.body.rows[0].agent, 'web1');
    const page = await call(a, 'GET', `/api/hunts/runs/${HUNT_RUN}/results?limit=2&offset=2`);
    assert.equal(page.body.rows.length, 2);
    assert.equal(page.body.offset, 2);
    const csv = await call(a, 'GET', `/api/hunts/runs/${HUNT_RUN}/csv?q=nginx`);
    assert.match(csv.headers.get('content-type'), /^text\/csv/);
    assert.match(csv.headers.get('content-disposition'), /^attachment/);
    assert.equal(csv.text.split('\r\n')[0], 'agent,agent_id,port,process,user');
    assert.equal(csv.text.split('\r\n').length, 3);

    // Viewers read; analysts write; built-ins stay as shipped.
    assert.equal((await call(v, 'GET', '/api/hunts/saved')).status, 200);
    assert.equal((await call(v, 'POST', '/api/hunts/runs', { query: 'select name from users', targets: { all: true } })).status, 403);
    assert.equal((await call(a, 'PUT', '/api/hunts/saved/builtin-listening-ports', { name: 'x', query: 'select port from listening_ports' })).status, 409);
    const nobody = await call(a, 'POST', '/api/hunts/runs', { query: 'select name from users', targets: { tags: ['nope'] } });
    assert.equal(nobody.status, 400);
    const tagged = await call(a, 'POST', '/api/hunts/runs', { query: 'select name from users', targets: { tags: ['storage'] } });
    assert.equal(tagged.status, 201);
    assert.deepEqual(tagged.body.agents.map((x) => x.hostname), ['nas']);

    const sch = await call(a, 'POST', '/api/hunts/schedules', { saved_id: 'builtin-authorized-keys' });
    assert.equal(sch.status, 201);
    assert.equal(sch.body.severity, 'high');
    assert.equal((await call(a, 'POST', '/api/hunts/schedules', { saved_id: 'builtin-authorized-keys', interval_minutes: 5 })).status, 400);
    assert.equal((await call(a, 'PATCH', '/api/hunts/schedules/' + HUNT_SCHEDULE, { query: 'select pid from processes' })).status, 400);
    const now = await call(a, 'POST', `/api/hunts/schedules/${HUNT_SCHEDULE}/run`, {});
    assert.equal(now.body.schedule_id, HUNT_SCHEDULE);
    const diffs = await call(a, 'GET', '/api/hunts/diffs?schedule=' + HUNT_SCHEDULE);
    assert.deepEqual(diffs.body.map((d) => d.change), ['added', 'removed']);
    assert.equal((await call(a, 'PUT', '/api/hunts/tags/0190b000-0000-7000-8000-000000000001', { tags: ['has space'] })).status, 400);
  } finally {
    await mock.close();
  }
});
