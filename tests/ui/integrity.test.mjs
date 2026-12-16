import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMock } from './mock-server.mjs';
import { integrityHTML, verdictHTML } from '../../ui/integrity.js';

const UI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../ui');
const mock = createMock();
const base = await mock.listen(0);
test.after(() => mock.close());

async function session(user) {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  const me = await r.json();
  const cookie = r.headers.get('set-cookie').split(';')[0];
  return async (method, p, body) => {
    const headers = { Cookie: cookie, 'X-CSRF-Token': me.csrf };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(base + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
}

test('integrity routes have the documented shapes and are for admins only', async () => {
  const call = await session('admin');
  const st = (await call('GET', '/api/integrity')).body;
  assert.deepEqual(Object.keys(st).sort(), ['chains', 'checkpoint_minutes', 'enabled', 'key', 'last_checkpoint', 'last_verify', 'sweep_error', 'verify_minutes', 'witnesses']);
  assert.deepEqual(st.chains.map((c) => c.stream), ['audit', 'alerts', 'cases', 'incidents', 'partitions']);
  assert.deepEqual(Object.keys(st.key).sort(), ['error', 'key_id', 'present', 'public_key', 'public_key_file']);
  const cps = (await call('GET', '/api/integrity/checkpoints?stream=audit&limit=3')).body;
  assert.equal(cps.length, 3);
  assert.ok(cps.every((c) => c.stream === 'audit' && c.signature && c.witnesses));
  assert.equal((await call('GET', '/api/integrity/checkpoints?stream=nope')).status, 400);
  const r = (await call('POST', '/api/integrity/verify', { deep: true })).body;
  assert.deepEqual(Object.keys(r).sort(), ['first_break', 'issues', 'issues_total', 'key_id', 'ok', 'partitions_checked', 'streams', 'time', 'witnesses']);
  assert.equal((await call('GET', '/api/audit?limit=1')).body[0].action, 'integrity.verify');
  const viewer = await session('analyst');
  assert.equal((await viewer('GET', '/api/integrity')).status, 403);
});

test('the Integrity section shows the chains, the key, the witnesses and a break with its place', async () => {
  const call = await session('admin');
  const st = (await call('GET', '/api/integrity')).body;
  const html = integrityHTML(st);
  assert.match(html, /Verified: no tampering found, 1 warning/);
  assert.match(html, /ed25519 bW9jay/);
  assert.match(html, /10\.0\.10\.62:12201/);
  assert.match(html, />partitions</);
  const broken = {
    ...st,
    witnesses: [],
    key: { ...st.key, error: 'no integrity key at /etc/airgap-secops/integrity.key' },
    last_verify: { ...st.last_verify, ok: false, first_break: { level: 'critical', kind: 'altered', stream: 'audit', seq: 3, ref: '3', message: 'audit row 3 (chained at audit seq 3) was altered: detail differ from the chained copy' }, issues: [{ level: 'critical', kind: 'altered', stream: 'audit', seq: 3, ref: '3', message: 'audit row 3 <b>' }] },
  };
  const bad = integrityHTML(broken);
  assert.match(bad, /class="banner error"><div><b>Break found at audit seq 3 3<\/b><span>audit row 3 \(chained at audit seq 3\) was altered/);
  assert.match(bad, /No signing key/);
  assert.match(bad, /No witness is configured/);
  assert.match(bad, /audit row 3 &lt;b&gt;/, 'issue text is escaped');
  assert.match(verdictHTML(null), /Not verified yet/);
});

test('ui/integrity.js uses no external host, emoji or hard-coded color', () => {
  const s = fs.readFileSync(path.join(UI, 'integrity.js'), 'utf8');
  assert.ok(!/https?:\/\//.test(s));
  assert.ok(!/\p{Extended_Pictographic}/u.test(s));
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(s));
});
