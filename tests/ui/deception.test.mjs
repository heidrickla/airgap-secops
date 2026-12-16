import test from 'node:test';
import assert from 'node:assert/strict';
import * as L from '../../ui/deception-lib.js';
import { createMock } from './mock-server.mjs';

test('deception alerts are tagged by their rule id and nothing else is', () => {
  assert.ok(L.isDeceptionAlert({ rule_id: 'deception-decoy-service-touched' }));
  assert.ok(!L.isDeceptionAlert({ rule_id: 'edr-canary-touched' }));
  assert.ok(!L.isDeceptionAlert(null) && !L.isDeceptionAlert({}));
  assert.match(L.deceptionTag({ rule_id: 'deception-canary-name-or-url' }), /class="badge violet"[^>]*>deception</);
  assert.equal(L.deceptionTag({ rule_id: 'ssh-bruteforce' }), '');
});

test('listener status badges follow the status and escape the detail', () => {
  assert.match(L.listenerStatusBadge({ status: 'listening' }), /badge ok/);
  assert.match(L.listenerStatusBadge({ status: 'pending' }), /badge working/);
  assert.match(L.listenerStatusBadge({ status: 'agent offline' }), /badge warn/);
  const e = L.listenerStatusBadge({ status: 'error', status_detail: 'binding <0.0.0.0:80>: "in use"' });
  assert.match(e, /badge bad/);
  assert.match(e, /title="binding &lt;0\.0\.0\.0:80&gt;: &quot;in use&quot;"/);
  assert.match(L.listenerStatusBadge({}), /badge unk/);
});

test('a token says where it lives', () => {
  assert.equal(L.tokenPlace({ kind: 'aws', agent_id: 'a1', hostname: 'web1', path: '/root/.aws/credentials' }), 'web1:/root/.aws/credentials');
  assert.equal(L.tokenPlace({ kind: 'env', agent_id: 'a1', path: '/srv/.env' }), 'a1:/srv/.env');
  assert.equal(L.tokenPlace({ kind: 'dns', dns_name: 'x.canary.example' }), 'x.canary.example');
  assert.equal(L.tokenPlace({ kind: 'url', url: 'u' }), 'u');
  assert.match(L.tokenPlace({ kind: 'document' }), /not planted/);
  assert.equal(L.tokenPlace(null), '');
});

test('token kinds the server cannot make say which setting they need', () => {
  const o = { summary: { dns_zone: 'canary.example', url_base: null }, token_kinds: [{ kind: 'aws', needs: null }, { kind: 'dns', needs: 'dns_zone' }, { kind: 'url', needs: 'url_base' }] };
  const k = L.availableKinds(o);
  assert.deepEqual(k.map((x) => x.ok), [true, true, false]);
  assert.match(k[2].why, /url_base/);
  assert.deepEqual(L.availableKinds(undefined), []);
});

test('sources, facts and ports read the way the timeline shows them', () => {
  assert.equal(L.sourceText({ src_ip: '10.0.0.6', src_port: 5000 }), '10.0.0.6:5000');
  assert.equal(L.sourceText({ src_ip: 'fd00::6', src_port: 5000 }), '[fd00::6]:5000');
  assert.equal(L.sourceText({ src_ip: '10.0.0.6' }), '10.0.0.6');
  assert.equal(L.sourceText({}), '');
  const f = L.touchFacts({ detail: { 'deception.usernames': 'root,admin', 'ssh.client': 'SSH-2.0-x', 'file.path': '/a', 'deception.password_hashes': 'ff' } });
  assert.deepEqual(f.map((x) => x[0]), ['users tried', 'client', 'file']);
  assert.deepEqual(L.touchFacts({}), []);
  assert.equal(L.parsePort(''), null);
  assert.equal(L.parsePort(' 2222 '), 2222);
  for (const bad of ['0', '65536', 'ssh', '22.5', '-1']) assert.ok(Number.isNaN(L.parsePort(bad)), bad);
  assert.equal(L.protocolLabel('http'), 'Web admin login');
  assert.equal(L.kindLabel('ssh_key'), 'SSH private key');
});

test('the mock deception routes: roles, conflicts, downloads and the open canary URL', async () => {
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
      let json = null;
      try { json = text ? JSON.parse(text) : null; } catch { json = text; }
      return { status: r.status, body: json, headers: r.headers };
    };
    const admin = await login('admin');
    const viewer = await login('viewer');
    const analyst = await login('analyst');
    const o = (await call(viewer, 'GET', '/api/deception')).body;
    assert.deepEqual(Object.keys(o).sort(), ['enabled', 'protocols', 'summary', 'token_kinds']);
    assert.equal(o.protocols.length, 8);
    const ls = (await call(viewer, 'GET', '/api/deception/listeners')).body;
    assert.deepEqual(ls.map((l) => l.status).sort(), ['agent offline', 'disabled', 'error', 'listening']);
    const ag = ls[0].agent_id;
    assert.equal((await call(viewer, 'POST', '/api/deception/listeners', { agent_id: ag, protocol: 'redis' })).status, 403);
    assert.equal((await call(analyst, 'POST', '/api/deception/tokens', { kind: 'aws', label: 'x' })).status, 403);
    assert.equal((await call(admin, 'POST', '/api/deception/listeners', { agent_id: ag, protocol: 'ssh' })).status, 409);
    assert.equal((await call(admin, 'POST', '/api/deception/listeners', { agent_id: 'nope', protocol: 'ssh' })).status, 404);
    assert.equal((await call(admin, 'POST', '/api/deception/tokens', { kind: 'dns', label: 'x', agent_id: ag })).status, 400);
    const t = await call(admin, 'POST', '/api/deception/tokens', { kind: 'kubeconfig', label: 'ops kubeconfig', agent_id: ag });
    assert.equal(t.status, 201);
    assert.equal(t.body.path, '/root/.kube/config');
    assert.equal((await call(viewer, 'GET', `/api/deception/tokens/${t.body.id}/file`)).status, 403);
    const f = await call(analyst, 'GET', '/api/deception/tokens/dtk-1/file');
    assert.equal(f.status, 200);
    assert.match(f.headers.get('content-disposition'), /filename="credentials"/);
    const d = (await call(viewer, 'GET', '/api/deception/tokens/dtk-1')).body;
    assert.equal(d.touch_history.length, 1);
    const tl = (await call(viewer, 'GET', '/api/deception/touches?src=203.0.113.7')).body;
    assert.equal(tl.length, 1);
    assert.equal(tl[0].incidents[0].number, 41);
    // No session needed, and a pixel either way.
    const px = await fetch(base + '/api/deception/t/anything/logo.png');
    assert.equal(px.status, 200);
    assert.equal(px.headers.get('content-type'), 'image/gif');
    assert.equal((await px.arrayBuffer()).byteLength, 43);
  } finally {
    await mock.close();
  }
});
