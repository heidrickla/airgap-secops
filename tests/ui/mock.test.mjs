import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createMock } from './mock-server.mjs';
import { HUNT_ROUTES } from './mock-hunt.mjs';
import { GEO_ROUTES } from './mock-geo.mjs';
import { UPDATE_ROUTES } from './mock-updates.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const mock = createMock();
const base = await mock.listen(0);
test.after(() => mock.close());

async function login(user = 'admin') {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  assert.equal(r.status, 200);
  const me = await r.json();
  return { cookie: r.headers.get('set-cookie').split(';')[0], csrf: me.csrf, me };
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

test('session: login, /api/me, 401 without cookie, 403 without CSRF token', async () => {
  const bad = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'no' }) });
  assert.equal(bad.status, 401);
  assert.equal((await fetch(base + '/api/overview')).status, 401);
  const s = await login();
  assert.deepEqual(Object.keys(s.me).sort(), ['csrf', 'role', 'username']);
  assert.equal((await call(s, 'GET', '/api/me')).body.username, 'admin');
  const noCsrf = await fetch(base + '/api/saved', { method: 'POST', headers: { Cookie: s.cookie, 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(noCsrf.status, 403);
  assert.equal((await call(s, 'POST', '/api/logout')).status, 204);
});

test('roles: a viewer cannot write, only admins reach admin routes', async () => {
  const v = await login('viewer');
  assert.equal((await call(v, 'GET', '/api/users')).status, 403);
  assert.equal((await call(v, 'POST', '/api/intel', { type: 'ip', value: '1.1.1.1' })).status, 403);
  assert.equal((await call(v, 'GET', '/api/alerts')).status, 200);
});

test('search: syntax error carries the byte offset of the bad command', async () => {
  const s = await login();
  const q = 'host=web1 | frobnicate x';
  const r = await call(s, 'POST', '/api/search', { query: q, from: '-24h', to: 'now', limit: 10 });
  assert.equal(r.status, 400);
  assert.equal(r.body.at, q.indexOf('frobnicate'));
  assert.ok(r.body.error);
  const q2 = 'msg="open';
  assert.equal((await call(s, 'POST', '/api/search', { query: q2 })).body.at, q2.indexOf('"'));
});

test('search: events, stats and timechart have the QueryResult shape', async () => {
  const s = await login();
  const ev = (await call(s, 'POST', '/api/search', { query: 'host=web1' })).body;
  assert.ok(ev.rows.length > 0 && ev.columns.includes('_id') && typeof ev.matched === 'number' && typeof ev.truncated === 'boolean');
  assert.equal(ev.series_span_secs, undefined);
  const one = (await call(s, 'GET', '/api/events/' + ev.rows[0]._id)).body;
  assert.equal(one.host, 'web1');
  const st = (await call(s, 'POST', '/api/search', { query: 'action=login_failure | stats count, dc(user) as users by src_ip | sort -count' })).body;
  assert.deepEqual(st.columns, ['src_ip', 'count', 'users']);
  assert.ok(st.rows[0].count >= st.rows[st.rows.length - 1].count);
  const tc = (await call(s, 'POST', '/api/search', { query: 'action=login_failure | timechart span=1h count' })).body;
  assert.equal(tc.series_span_secs, 3600);
  assert.equal(tc.columns[0], '_time');
  assert.equal((await call(s, 'POST', '/api/search', { query: 'host=web1 | head 3' })).body.rows.length, 3);
});

// Every route in docs/API.md, with sample ids that exist in the mock data.
const A = '0190a000-0000-7000-8000-000000000001';
const INC = '0190a000-0000-7000-8000-000000000101';
const AG = '0190b000-0000-7000-8000-000000000001';
const SHA = 'a'.repeat(64);
const SIG = '7f734ed0-4f47-46c0-837f-6ee62505abd9';
const sigmaUpload = () => { const fd = new FormData(); fd.append('file', new Blob(['title: x\nid: y\n']), 'rule.yml'); return fd; };
const CID = '1:Q9ZBc/+4rXw2sL0mYhVn7aEo1Tg=';
const ROUTES = [
  ['POST', '/api/search', { query: 'host=web1' }], ['GET', '/api/events/0190a000-0000-7000-8000-000000001000'],
  ['GET', '/api/fields?query=&from=-24h&to=now'], ['GET', '/api/saved'], ['POST', '/api/saved', { name: 'n', query: 'q', range: '-24h' }], ['DELETE', '/api/saved/s1'],
  ['GET', '/api/overview'], ['GET', '/api/alerts?status=&severity=&rule=&entity=&limit=5'], ['GET', '/api/alerts/' + A],
  ['GET', '/api/incidents?status=all'], ['GET', '/api/incidents/' + INC], ['PATCH', '/api/incidents/' + INC, { status: 'contained' }],
  ['POST', `/api/incidents/${INC}/notes`, { text: 'hi' }], ['POST', `/api/incidents/${INC}/attach`, { query: 'host=web1 | head 2', from: '-24h', to: 'now' }], ['GET', '/api/kpis?days=30'],
  ['GET', '/api/entities/risk?limit=10'], ['GET', '/api/entities/ip:203.0.113.7'],
  ['GET', '/api/rules'], ['GET', '/api/rules/ssh-bruteforce'], ['PUT', '/api/rules/custom-x', { yaml: 'id: custom-x\ntitle: X\ndetection:\n  condition: a\n' }], ['POST', '/api/rules/test', { yaml: 'id: a\ndetection:\n  c: d\n', from: '-24h', to: 'now' }],
  ['PATCH', '/api/rules/ssh-bruteforce', { enabled: true }], ['DELETE', '/api/rules/custom-x'], ['GET', '/api/attack'],
  ['GET', '/api/playbooks'], ['GET', '/api/playbooks/brute-force-triage'], ['PUT', '/api/playbooks/brute-force-triage', { yaml: 'trigger: manual\n' }],
  ['POST', '/api/playbooks/brute-force-triage/run', { incident_id: INC, dry_run: true }], ['GET', '/api/runs?playbook=&incident='],
  ['POST', '/api/runs/0190a000-0000-7000-8000-000000000901/approve', { approve: true, comment: '' }],
  ['GET', '/api/intel?q=&type=&limit=10'], ['POST', '/api/intel', { type: 'ip', value: '9.9.9.9', confidence: 50, severity: 'low', tags: [], description: '', expires: null }], ['DELETE', '/api/intel/ioc2'], ['GET', '/api/intel/feeds'],
  ['GET', '/api/network/summary?from=-24h&to=now'], ['GET', '/api/network/assets?q=&new=&limit=50'], ['GET', '/api/network/assets/' + encodeURIComponent('b8:27:eb:44:55:66')],
  ['GET', '/api/network/beacons?min_score=0&limit=20'], ['GET', '/api/network/findings?limit=20'], ['GET', '/api/network/flow?id=' + encodeURIComponent(CID)],
  ['GET', '/api/intel/indicators?q=&type=&source=&status=all&min_score=&sort=score&limit=10'], ['GET', '/api/intel/indicators/ioc1'], ['POST', '/api/intel/rescore', {}],
  ['GET', '/api/intel/sightings?ioc=ioc1&hunt=&verdict=&limit=5'], ['PATCH', '/api/intel/sightings/sg3', { verdict: 'true_positive', note: 'confirmed' }], ['GET', '/api/intel/enrich?value=203.0.113.7'],
  ['GET', '/api/intel/subscriptions'], ['GET', '/api/intel/parsers'], ['POST', '/api/intel/subscriptions', { name: 'extra', url: 'https://feed.example/x', parser: 'list' }],
  ['PATCH', '/api/intel/subscriptions/extra', { enabled: true }], ['POST', '/api/intel/subscriptions/cisa-kev/run', {}], ['DELETE', '/api/intel/subscriptions/extra'],
  ['GET', '/api/intel/graph/objects?type=&q=bear&limit=5'], ['GET', '/api/intel/graph/neighbors?id=intrusion-set--0190a000-0000-7000-8000-000000000001&depth=2&limit=50'], ['GET', '/api/intel/graph/path?from=ip:203.0.113.7&to=intrusion-set--0190a000-0000-7000-8000-000000000001&max=6'], ['GET', '/api/intel/graph/indicator?value=203.0.113.7&type=ip'],
  ['GET', '/api/intel/actors?q='], ['GET', '/api/intel/actors/intrusion-set--0190a000-0000-7000-8000-000000000001'], ['GET', '/api/intel/malware?q='], ['GET', '/api/intel/attack'],
  ['GET', '/api/intel/hunts'], ['POST', '/api/intel/hunts/validate', { kind: 'pattern', conditions: [{ field: 'host', op: 'eq', value: 'web1' }] }], ['POST', '/api/intel/hunts/test', { kind: 'pattern', query: 'host=web1' }],
  ['GET', '/api/intel/reports?q='], ['GET', '/api/intel/warninglists'], ['GET', '/api/intel/warninglists/check?value=8.8.8.8'], ['GET', '/api/intel/kev?q=&limit=10'],
  ['POST', '/api/intel/vulns/match', { os_family: 'arch', packages: [['sudo', '1.9.15p5-1']] }], ['GET', '/api/intel/taxii/clients'], ['GET', '/api/intel/taxii/info'], ['GET', '/api/intel/export/misp'],
  ['GET', '/api/dashboards'], ['GET', '/api/dashboards/ssh'], ['PUT', '/api/dashboards/ssh', { id: 'ssh', name: 'SSH activity', panels: [] }],
  ['GET', '/api/sources'], ['GET', '/api/crown/sources'], ['GET', '/api/users'], ['POST', '/api/users', { username: 'new', password: 'pw', role: 'viewer' }], ['PATCH', '/api/users/new', { role: 'analyst' }], ['DELETE', '/api/users/new'],
  ['GET', '/api/connectors'], ['PUT', '/api/connectors/unifi', { url: 'https://x', enabled: true }], ['GET', '/api/audit?limit=5'],
  ['GET', '/api/fleet/agents?host=web1'], ['GET', '/api/fleet/agents/' + AG], ['POST', `/api/fleet/agents/${AG}/actions/triage`, { incident_id: INC }],
  ['GET', `/api/fleet/agents/${AG}/policy`], ['PUT', `/api/fleet/agents/${AG}/policy`, { policy: {} }], ['DELETE', `/api/fleet/agents/${AG}/policy`],
  ['GET', '/api/fleet/policy'], ['PUT', '/api/fleet/policy', { policy: { live: { allowed: ['ps'] } } }],
  ['GET', '/api/fleet/tokens'], ['POST', '/api/fleet/tokens', { label: 'sample' }], ['DELETE', '/api/fleet/tokens/tk1'],
  ['GET', `/api/fleet/commands?agent=${AG}&limit=10`], ['GET', '/api/fleet/commands/0190a000-0000-7000-8000-000000007003'], ['GET', '/api/fleet/files/' + SHA],
  ['GET', `/api/fleet/agents/${AG}/vulns`], ['GET', `/api/incidents/${INC}/xdr`],
  ['GET', '/api/edr/tree?entity_id=p-payload'], ['GET', '/api/edr/storyline?alert=' + A], ['GET', '/api/edr/storyline?incident=' + INC],
  ['GET', '/api/analyst/status'], ['POST', '/api/analyst/ask', { task: 'incident_summary', id: INC }], ['POST', '/api/analyst/query', { question: 'failed logins' }], ['GET', '/api/analyst/requests?limit=5'],
  ['GET', '/api/contain/status'], ['GET', '/api/contain?state=active&mac=&incident=&limit=10'], ['POST', '/api/contain', { mac: '52:54:00:12:34:56', alert_id: A, minutes: 60 }],
  ['GET', '/api/contain/0190c000-0000-7000-8000-000000000001'], ['POST', '/api/contain/0190c000-0000-7000-8000-000000000001/release', { reason: 'done' }],
  ['POST', '/api/contain/0190c000-0000-7000-8000-000000000002/approve', { approve: true }], ['GET', '/api/contain/check?mac=b8:27:eb:44:55:66&ip='],
  ['GET', '/api/contain/clients?q=&limit=5'], ['GET', '/api/contain/candidates?alert=' + A], ['GET', '/api/contain/asset/' + encodeURIComponent('b8:27:eb:44:55:66')],
  ['GET', '/api/contain/blackhole/check?target=203.0.113.7&wide=false'], ['POST', '/api/contain', { action: 'blackhole', target: '203.0.113.9', alert_id: A, minutes: 60 }],
  ['GET', `/api/fleet/commands?agent=${AG}&limit=10`], ['GET', '/api/fleet/commands/0190a000-0000-7000-8000-000000007003'], ['GET', '/api/fleet/files/' + SHA], ['GET', '/api/fleet/installers'],
  ['GET', '/api/edr/tree?entity_id=p-payload'], ['GET', '/api/edr/storyline?alert=' + A], ['GET', '/api/edr/storyline?incident=' + INC],  ['GET', '/api/sigma/rules?q=&status=&level=&tactic=&logsource=&enabled=&state=&offset=0&limit=50'], ['GET', '/api/sigma/rules/' + SIG], ['PATCH', '/api/sigma/rules/' + SIG, { severity: 'critical' }],
  ['POST', `/api/sigma/rules/${SIG}/test`, { days: 7 }], ['POST', '/api/sigma/bulk', { ids: [SIG], enabled: null }], ['POST', '/api/sigma/import', sigmaUpload()],
  ['GET', '/api/sigma/imports?limit=5'], ['GET', '/api/sigma/mapping'],
  ['GET', '/api/deception'], ['GET', '/api/deception/listeners?agent='], ['POST', '/api/deception/listeners', { agent_id: AG, protocol: 'redis' }],
  ['PATCH', '/api/deception/listeners/dl-1', { enabled: false }], ['DELETE', '/api/deception/listeners/dl-2'],
  ['GET', '/api/deception/tokens?agent=&kind='], ['POST', '/api/deception/tokens', { kind: 'aws', label: 'sample', agent_id: AG }], ['GET', '/api/deception/tokens/dtk-1'],
  ['DELETE', '/api/deception/tokens/dtk-3'], ['GET', '/api/deception/touches?token=&listener=&agent=&src=&limit=20'],
  ['GET', '/api/validation/tests'], ['GET', '/api/validation/runs'], ['POST', '/api/validation/runs', { agent_id: AG, set: 'persistence' }], ['GET', '/api/validation/runs/vr1'],
  ['POST', '/api/validation/runs/vr1/evaluate', {}], ['POST', '/api/validation/redteam', { files: [{ name: 'run.json', content: '{}' }] }], ['POST', '/api/validation/redteam/scan', {}], ['GET', '/api/validation/coverage'],
  ['GET', '/api/validation/schedules'], ['POST', '/api/validation/schedules', { name: 'n', agent_id: AG, set: 'persistence' }], ['PATCH', '/api/validation/schedules/vs1', { enabled: true }], ['DELETE', '/api/validation/schedules/vs2'],
  ['GET', '/api/noise/filters'], ['POST', '/api/noise/filters/dry-run', { name: 'ARP', match: { conditions: [{ field: 'kind', op: 'eq', value: 'ndr.arp' }] }, action: { type: 'drop' }, hours: 24 }],
  ['POST', '/api/noise/filters', { name: 'ARP', reason: 'noise', match: { conditions: [{ field: 'kind', op: 'eq', value: 'ndr.arp' }] }, action: { type: 'drop' } }],
  ['PUT', '/api/noise/filters/arp', { name: 'ARP', reason: 'noise', match: { conditions: [{ field: 'kind', op: 'eq', value: 'ndr.arp' }] }, action: { type: 'sample', every: 10 } }],
  ['PATCH', '/api/noise/filters/arp', { enabled: false }], ['GET', '/api/noise/filters/arp/hits?hours=48'], ['DELETE', '/api/noise/filters/arp'], ['POST', '/api/noise/flush', {}],
  ['GET', '/api/noise/suppressions'], ['POST', '/api/noise/suppressions/dry-run', { name: 'x', rule: 'ndr-beacon', conditions: [{ field: 'ip', op: 'eq', value: '10.0.0.5' }], hours: 168 }],
  ['POST', '/api/noise/suppressions', { name: 'Lab', rule: 'ndr-beacon', conditions: [{ field: 'ip', op: 'eq', value: '10.0.0.5' }], reason: 'lab' }],
  ['PUT', '/api/noise/suppressions/lab', { name: 'Lab', rule: 'ndr-beacon', conditions: [{ field: 'ip', op: 'eq', value: '10.0.0.6' }], reason: 'lab' }], ['PATCH', '/api/noise/suppressions/lab', { enabled: false }], ['DELETE', '/api/noise/suppressions/lab'],
  ['GET', '/api/noise/suppressed?rule=&suppression=&hours=168&limit=10'], ['GET', '/api/noise/throttles'],
  ['PUT', '/api/noise/throttles/ndr-port-scan', { window_secs: 3600, reason: 'one per hour' }], ['DELETE', '/api/noise/throttles/ndr-port-scan'],
  ['GET', '/api/noise/known-good?kind='], ['POST', '/api/noise/known-good', { kind: 'host', value: 'backup1', note: 'backups' }], ['DELETE', '/api/noise/known-good/3'],
  ['GET', '/api/noise/insight?window=24h'], ['GET', '/api/noise/edge'], ['PUT', '/api/noise/edge', { skip_kinds: ['ndr.arp'], ignore_ports: [5353] }],
  ['POST', '/api/noise/edge/check', { capture_filter: 'not arp' }], ['GET', '/api/noise/changes?limit=10'],
  ['GET', '/api/noise/baseline'], ['POST', '/api/noise/baseline/run', {}], ['POST', '/api/noise/baseline/bl-7c2b8e0f1a6d3954/approve', {}],
  ['POST', '/api/noise/baseline/bl-7c2b8e0f1a6d3954/revoke', { reason: 'test' }], ['DELETE', '/api/noise/baseline/bl-7c2b8e0f1a6d3954'],
  ['PUT', '/api/noise/baseline/rules/ueba.rare-process', { eligible: false }],
  ['GET', '/api/notify/settings'], ['PUT', '/api/notify/settings', { recipients: ['alice@example.org'] }], ['POST', '/api/notify/test', {}],
  ['GET', '/api/notify/log?status=&limit=20'], ['GET', '/api/notify/log/0190c000-0000-7000-8000-000000000101'],
  ['GET', '/api/notify/mutes?all=1'], ['POST', '/api/notify/mutes', { reason: 'testing', minutes: 30, scope: { rules: ['edr-*'] } }],
  ['PATCH', '/api/notify/mutes/0190c000-0000-7000-8000-000000000001', { minutes: 90 }], ['DELETE', '/api/notify/mutes/0190c000-0000-7000-8000-000000000001'],
  ['GET', '/api/notify/me'], ['PUT', '/api/notify/me', { email: 'admin@example.org', enabled: true, min_severity: 'high' }],
];
ROUTES.push(['GET', '/api/integrity'], ['GET', '/api/integrity/checkpoints?stream=audit&limit=10'], ['POST', '/api/integrity/verify', { deep: false }]);
ROUTES.push(...HUNT_ROUTES);
ROUTES.push(...GEO_ROUTES);
ROUTES.push(...UPDATE_ROUTES);

test('every route in docs/API.md is answered', async () => {
  const s = await login();
  for (const [m, p, b] of ROUTES) {
    const r = await call(s, m, p, b);
    assert.ok([200, 201, 204].includes(r.status), `${m} ${p} answered ${r.status} ${JSON.stringify(r.body)}`);
  }
  const fd = new FormData();
  fd.append('source', 'manual');
  fd.append('file', new Blob(['1.2.3.4\n5.6.7.8\n']), 'list.txt');
  const imp = await call(s, 'POST', '/api/intel/import', fd);
  assert.equal(imp.status, 200);
  assert.deepEqual(Object.keys(imp.body).sort(), ['added', 'skipped', 'updated']);
});

test('the mock covers every path named in docs/API.md', () => {
  const doc = fs.readFileSync(path.resolve(HERE, '../../docs/API.md'), 'utf8');
  const wanted = new Set([...doc.matchAll(/`(\/api\/[a-z/{}[\]]+)/g)].map((m) => m[1].replace(/\[.*$/, '').replace(/\/\{[a-z]+\}.*$/, '').replace(/\/\{kind\}.*$/, '').replace(/\/\{[^}]*$/, '')));
  const have = ROUTES.map(([, p]) => p.split('?')[0]);
  for (const w of wanted) {
    if (w.startsWith('/api/agent')) continue; // the agent protocol is the agent's, not the browser's
    if (w === '/api/login' || w === '/api/logout' || w === '/api/me' || w === '/api/intel/import' || w === '/api/network/pcap' || w === '/api/ingest' || w === '/api/users' || w === '/api/connectors' || w === '/api/geo/fetch') continue; // covered by their own tests
    assert.ok(have.some((h) => h === w || h.startsWith(w + '/') || h.startsWith(w)), `no sample call for ${w}`);
  }
});

test('shapes match docs/API.md on the aggregate routes', async () => {
  const s = await login();
  const o = (await call(s, 'GET', '/api/overview')).body;
  assert.deepEqual(Object.keys(o).sort(), ['incidents', 'ingest', 'recent_alerts', 'storage', 'top_entities']);
  assert.deepEqual(Object.keys(o.incidents).sort(), ['mtta_minutes', 'mttr_minutes', 'open_by_severity', 'overdue']);
  const inc = (await call(s, 'GET', '/api/incidents/' + INC)).body;
  assert.deepEqual(Object.keys(inc).sort(), ['alerts', 'graph', 'incident', 'timeline']);
  assert.ok(inc.graph.nodes.some((n) => n.type === 'alert') && inc.graph.nodes.some((n) => n.type === 'entity'));
  const ent = (await call(s, 'GET', '/api/entities/user:root')).body;
  assert.deepEqual(Object.keys(ent).sort(), ['alerts', 'entity', 'findings', 'first_seen', 'incidents', 'intel', 'last_seen', 'score', 'timeline']);
  assert.deepEqual(Object.keys(ent.timeline).sort(), ['events', 'per_hour']);
  const src = (await call(s, 'GET', '/api/sources')).body;
  assert.deepEqual(Object.keys(src).sort(), ['by_source', 'graylog', 'listeners', 'retention']);
  const atk = (await call(s, 'GET', '/api/attack')).body;
  assert.ok(atk.tactics[0].techniques[0].id && 'rules' in atk.tactics[0].techniques[0]);
});

test('rule YAML errors come back as 400 with a line', async () => {
  const s = await login();
  const r = await call(s, 'PUT', '/api/rules/x', { yaml: 'title: no id\n' });
  assert.equal(r.status, 400);
  assert.equal(r.body.line, 1);
});

test('fleet: installers are listed with their SHA-256 and download without a session', async () => {
  const v = await login('viewer');
  const l = (await call(v, 'GET', '/api/fleet/installers')).body;
  assert.equal(l.folder, 'agent-installers');
  for (const i of l.installers) assert.deepEqual(Object.keys(i).sort(), ['modified', 'name', 'platform', 'sha256', 'size']);
  const exe = l.installers.find((i) => i.name === 'airgap-agent.exe');
  const r = await fetch(base + '/api/agent/installers/airgap-agent.exe');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-sha256'), exe.sha256);
  assert.equal((await fetch(base + '/api/agent/installers/nope.exe')).status, 404);
});

test('fleet: agents list by host, one agent has its commands, inventory and policy', async () => {
  const v = await login('viewer');
  const all = (await call(v, 'GET', '/api/fleet/agents')).body;
  assert.equal(all.length, 4);
  assert.ok(all.some((a) => /windows/i.test(a.os) && Object.keys(a.stats.collectors).every((k) => k.startsWith('winlog:'))));
  for (const a of all) assert.deepEqual(['address', 'first_seen', 'hostname', 'id', 'isolated', 'isolated_until', 'kernel', 'last_seen', 'machine_id', 'online', 'os', 'policy_version', 'revoked', 'stats', 'uptime_s', 'version'], Object.keys(a).sort());
  assert.ok(all.some((a) => a.isolated && a.isolated_until) && all.some((a) => !a.online && Object.keys(a.stats.errors).length));
  assert.equal((await call(v, 'GET', '/api/fleet/agents?host=WEB1')).body.length, 1);
  assert.deepEqual((await call(v, 'GET', '/api/fleet/agents?host=nope')).body, []);
  const one = (await call(v, 'GET', '/api/fleet/agents/' + AG)).body;
  assert.deepEqual(Object.keys(one).sort(), ['agent', 'commands', 'inventory', 'policy']);
  assert.deepEqual(['queued', 'sent', 'done', 'failed', 'expired'].filter((s) => !one.commands.some((c) => c.state === s)), []);
  assert.ok(one.inventory.packages.length > 20 && one.inventory.collected);
  assert.ok(one.policy.policy.live.allowed.includes('ps'));
  assert.deepEqual(Object.keys(one.commands.find((c) => c.state === 'done' && c.file)).sort(), ['action', 'agent_id', 'args', 'author', 'created', 'file', 'finished', 'id', 'incident_id', 'output', 'sent', 'state']);
  assert.equal((await call(v, 'GET', '/api/fleet/agents/nope')).status, 404);
});

test('fleet: a viewer cannot queue an action or download a file, an analyst can and it lands on the timeline', async () => {
  const v = await login('viewer');
  assert.equal((await call(v, 'POST', `/api/fleet/agents/${AG}/actions/isolate`, { minutes: 30 })).status, 403);
  assert.equal((await fetch(base + '/api/fleet/files/' + SHA, { headers: { Cookie: v.cookie } })).status, 403);
  const an = await login('analyst');
  const r = await call(an, 'POST', `/api/fleet/agents/${AG}/actions/isolate`, { minutes: 30, incident_id: INC });
  assert.equal(r.status, 201);
  assert.equal(r.body.state, 'queued');
  assert.deepEqual(r.body.args, { minutes: 30 });
  assert.equal(r.body.incident_id, INC);
  assert.ok((await call(an, 'GET', '/api/incidents/' + INC)).body.timeline.some((t) => t.kind === 'action' && /isolate queued on web1/.test(t.text)));
  assert.equal((await call(an, 'POST', `/api/fleet/agents/${AG}/actions/kill`, { pid: 5 })).status, 400);
  assert.equal((await call(an, 'POST', `/api/fleet/agents/${AG}/actions/live`, { command: 'rm' })).status, 400);
  assert.equal((await call(an, 'POST', `/api/fleet/agents/${AG}/actions/frobnicate`, {})).status, 400);
  const file = await fetch(base + '/api/fleet/files/' + SHA, { headers: { Cookie: an.cookie } });
  assert.equal(file.status, 200);
  assert.equal(file.headers.get('content-type'), 'application/octet-stream');
  assert.match(file.headers.get('content-disposition'), /^attachment/);
  assert.equal((await call(an, 'DELETE', `/api/fleet/agents/${AG}`)).status, 403);
});

test('fleet: only an admin reads or creates enrollment tokens, and the secret is in the answer once', async () => {
  const an = await login('analyst');
  assert.equal((await call(an, 'GET', '/api/fleet/tokens')).status, 403);
  assert.equal((await call(an, 'POST', '/api/fleet/tokens', { label: 'x' })).status, 403);
  const ad = await login('admin');
  const made = await call(ad, 'POST', '/api/fleet/tokens', { label: 'lab', hours: 2, max_uses: 4 });
  assert.equal(made.status, 201);
  assert.deepEqual(Object.keys(made.body).sort(), ['created', 'created_by', 'expires', 'id', 'label', 'max_uses', 'revoked', 'token', 'uses', 'usable'].sort());
  assert.ok(made.body.token.length > 32);
  const listed = (await call(ad, 'GET', '/api/fleet/tokens')).body;
  assert.ok(listed.some((t) => t.id === made.body.id) && listed.every((t) => t.token === undefined));
  assert.equal((await call(ad, 'POST', '/api/fleet/tokens', { label: 'x', hours: 99999 })).status, 400);
  const gone = await call(ad, 'DELETE', '/api/fleet/tokens/' + made.body.id);
  assert.equal(gone.body.revoked, true);
  assert.equal(gone.body.usable, false);
});

test('storyline and tree: nodes of every kind, an alert linked to a process, empty for other alerts', async () => {
  const s = await login('viewer');
  const st = (await call(s, 'GET', '/api/edr/storyline?alert=' + A)).body;
  assert.deepEqual(Object.keys(st).sort(), ['community_ids', 'graph', 'hosts', 'links', 'processes', 'roots', 'truncated']);
  const types = new Set(st.graph.nodes.map((n) => n.type));
  assert.deepEqual([...types].sort(), ['alert', 'file', 'network', 'process']);
  assert.ok(st.graph.nodes.some((n) => n.root) && st.graph.nodes.some((n) => n.ended));
  const alert = st.graph.nodes.find((n) => n.type === 'alert');
  assert.ok(st.graph.edges.some((e) => e.from === alert.id && st.graph.nodes.some((n) => n.id === e.to && n.type === 'process')));
  assert.ok(st.graph.edges.every((e) => st.graph.nodes.some((n) => n.id === e.from) && st.graph.nodes.some((n) => n.id === e.to)));
  assert.ok((await call(s, 'GET', '/api/edr/storyline?incident=' + INC)).body.graph.nodes.filter((n) => n.type === 'alert').length >= 2);
  assert.equal((await call(s, 'GET', '/api/edr/storyline?alert=0190a000-0000-7000-8000-000000000003')).body.graph.nodes.length, 0);
  const t = (await call(s, 'GET', '/api/edr/tree?entity_id=p-payload')).body;
  assert.equal(t.root, 'p-bash');
  assert.ok(t.graph.nodes.find((n) => n.id === 'p-payload').target);
  assert.deepEqual(Object.keys(t.processes[0]).sort(), ['agent_id', 'command_line', 'end', 'entity_id', 'executable', 'exit_code', 'host', 'name', 'parent_entity_id', 'pid', 'ppid', 'sha256', 'start', 'user']);
  assert.deepEqual(Object.keys(t.links[0]).sort(), ['count', 'detail', 'entity_id', 'key', 'kind', 'time']);
  assert.equal((await call(s, 'GET', '/api/edr/tree?entity_id=nope')).status, 404);
});

test('network routes honor their filters and return the documented shapes', async () => {
  const s = await login();
  const sum = (await call(s, 'GET', '/api/network/summary?from=-1h')).body;
  assert.deepEqual(Object.keys(sum).sort(), ['bytes', 'protocols', 'top_dns', 'top_talkers', 'top_tls', 'totals']);
  assert.deepEqual(Object.keys(sum.totals).sort(), ['assets', 'beacons', 'bytes', 'conns', 'findings', 'new_assets']);
  assert.equal(sum.bytes.span_secs, 300);
  assert.equal((await call(s, 'GET', '/api/network/summary?from=-7d')).body.bytes.span_secs, 21600);
  const all = (await call(s, 'GET', '/api/network/assets')).body;
  const fresh = (await call(s, 'GET', '/api/network/assets?new=1')).body;
  assert.ok(fresh.length > 0 && fresh.length < all.length && fresh.every((a) => a.new));
  assert.equal((await call(s, 'GET', '/api/network/assets?q=synology')).body.length, 1);
  assert.equal((await call(s, 'GET', '/api/network/assets?limit=2')).body.length, 2);
  const one = (await call(s, 'GET', '/api/network/assets/' + encodeURIComponent('b8:27:eb:44:55:66'))).body;
  assert.deepEqual(Object.keys(one).sort(), ['alerts', 'asset', 'conns']);
  assert.ok(one.alerts.length > 0 && one.conns.length > 0);
  assert.equal((await call(s, 'GET', '/api/network/assets/nope')).status, 404);
  const all2 = (await call(s, 'GET', '/api/network/beacons')).body;
  const strong = (await call(s, 'GET', '/api/network/beacons?min_score=90')).body;
  assert.ok(strong.length > 0 && strong.length < all2.length && strong.every((b) => b.score >= 90));
  assert.ok(all2.every((b, i) => i === 0 || all2[i - 1].score >= b.score));
  const fnd = (await call(s, 'GET', '/api/network/findings')).body;
  assert.ok(fnd.length > 0 && fnd.every((a) => /^ndr[.-]/.test(a.rule_id)));
  assert.equal((await call(s, 'GET', '/api/alerts/' + fnd[0].id)).status, 200);
});

test('network flow lookup takes a community id with slash, plus and equals', async () => {
  const s = await login();
  const f = (await call(s, 'GET', '/api/network/flow?id=' + encodeURIComponent(CID))).body;
  assert.equal(f.community_id, CID);
  assert.deepEqual(Object.keys(f).sort(), ['alerts', 'community_id', 'conns', 'endpoint', 'pcap', 'records']);
  assert.ok(f.conns.length && f.records.length && f.endpoint.length && f.alerts.length);
  assert.equal(f.pcap.available, true);
  assert.equal(f.pcap.hostname, 'nas');
  const none = (await call(s, 'GET', '/api/network/flow?id=1%3Aunknown')).body;
  assert.deepEqual(none.conns, []);
});

test('network pcap: analysts upload, viewers get 403', async () => {
  const fd = () => { const f = new FormData(); f.append('file', new Blob([Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0])]), 'a.pcap'); return f; };
  const a = await login('analyst');
  const up = await call(a, 'POST', '/api/network/pcap', fd());
  assert.equal(up.status, 200);
  assert.deepEqual(Object.keys(up.body).sort(), ['events', 'flows', 'packets', 'skipped']);
  const v = await login('viewer');
  assert.equal((await call(v, 'POST', '/api/network/pcap', fd())).status, 403);
});

test('network pcap download: queued for the sensor agent, polled, then served; one command per flow', async () => {
  const a = await login('analyst');
  const q = await call(a, 'GET', '/api/network/pcap?id=' + encodeURIComponent(CID));
  assert.equal(q.status, 202);
  assert.deepEqual(Object.keys(q.body).sort(), ['agent_id', 'command_id', 'hostname', 'poll', 'state']);
  assert.equal(q.body.hostname, 'nas');
  assert.equal((await call(a, 'GET', '/api/network/pcap?id=' + encodeURIComponent(CID))).body.command_id, q.body.command_id);
  assert.equal((await call(a, 'GET', q.body.poll)).status, 202);
  const cmd = () => call(a, 'GET', '/api/fleet/commands/' + q.body.command_id);
  assert.equal((await cmd()).body.state, 'sent');
  const done = (await cmd()).body;
  assert.equal(done.state, 'done');
  assert.equal(done.action, 'pcap');
  assert.equal(done.args.community_id, CID);
  const dl = await fetch(base + q.body.poll, { headers: { Cookie: a.cookie } });
  assert.equal(dl.status, 200);
  assert.equal(dl.headers.get('content-type'), 'application/vnd.tcpdump.pcap');
  assert.deepEqual([...new Uint8Array(await dl.arrayBuffer()).slice(0, 4)], [0xd4, 0xc3, 0xb2, 0xa1]);
  const v = await login('viewer');
  assert.equal((await call(v, 'GET', q.body.poll)).status, 403);
  assert.equal((await call(a, 'GET', '/api/network/pcap?id=1%3Aunknown')).status, 404);
});

test('vulnerabilities per agent: KEV first, and an incident names what joined its alerts', async () => {
  const s = await login();
  const v = (await call(s, 'GET', `/api/fleet/agents/${AG}/vulns`)).body;
  assert.deepEqual(Object.keys(v).sort(), ['agent_id', 'checked', 'hits', 'kev', 'os', 'os_family', 'packages']);
  assert.equal(v.kev, v.hits.filter((h) => h.kev).length);
  assert.deepEqual(Object.keys(v.hits[0]).sort(), ['advisory', 'cves', 'fixed', 'installed', 'kev', 'kev_due', 'package', 'severity']);
  assert.equal((await call(s, 'GET', '/api/fleet/agents/nope/vulns')).status, 404);
  const x = (await call(s, 'GET', `/api/incidents/${INC}/xdr`)).body;
  assert.deepEqual(Object.keys(x).sort(), ['flows', 'keys', 'storylines', 'truncated']);
  assert.ok(x.keys.some((k) => k.kind === 'community_id') && x.keys.some((k) => k.kind === 'storyline'));
  assert.ok(x.flows[0].community_id && x.flows[0].dst_port);
});

const ACTOR = 'intrusion-set--0190a000-0000-7000-8000-000000000001';
const MAL = 'malware--0190a000-0000-7000-8000-000000000002';

test('indicator scores are the evidence sum held between 0 and 99, with a status and sources', async () => {
  const s = await login();
  const list = (await call(s, 'GET', '/api/intel/indicators?status=all&limit=50')).body;
  assert.ok(list.length >= 5);
  for (const i of list) {
    const sum = i.evidence.reduce((a, e) => a + e.points, 0);
    assert.equal(i.score, Math.max(0, Math.min(99, sum)), i.value);
    assert.ok(['active', 'below_floor', 'expired', 'warninglisted'].includes(i.status));
    assert.ok(i.sources.length >= 1 && i.sightings.total >= 0);
  }
  const wl = list.find((i) => i.status === 'warninglisted');
  assert.deepEqual(wl.warninglist, { list: 'Public DNS resolvers', entry: '8.8.8.8' });
  const active = (await call(s, 'GET', '/api/intel/indicators?status=active')).body;
  assert.ok(active.length && active.every((i) => i.status === 'active'));
  const byScore = (await call(s, 'GET', '/api/intel/indicators?sort=score')).body.map((i) => i.score);
  assert.deepEqual(byScore, [...byScore].sort((a, b) => b - a));
});

test('marking a sighting rescores its indicator and viewers cannot mark', async () => {
  const s = await login();
  const before = (await call(s, 'GET', '/api/intel/indicators/ioc1')).body;
  assert.ok(before.recent_sightings.length >= 3 && before.linked.malware.length === 1);
  const sg = before.recent_sightings.find((x) => !x.verdict);
  const r = await call(s, 'PATCH', '/api/intel/sightings/' + sg.id, { verdict: 'false_positive', note: 'our own scanner' });
  assert.equal(r.status, 200);
  assert.equal(r.body.verdict, 'false_positive');
  const after = (await call(s, 'GET', '/api/intel/indicators/ioc1')).body;
  assert.equal(after.score, before.score - 25);
  assert.equal((await call(s, 'PATCH', '/api/intel/sightings/' + sg.id, { verdict: 'maybe' })).status, 400);
  const v = await login('viewer');
  assert.equal((await call(v, 'PATCH', '/api/intel/sightings/' + sg.id, { verdict: 'true_positive' })).status, 403);
  assert.equal((await call(v, 'GET', '/api/intel/sightings?verdict=false_positive')).status, 200);
});

test('subscription runs answer 200, then 429 inside the minimum interval, and 409 when feeds are off', async () => {
  const s = await login('analyst');
  assert.equal((await call(s, 'POST', '/api/intel/subscriptions/mitre-attack/run', {})).status, 200);
  const again = await call(s, 'POST', '/api/intel/subscriptions/mitre-attack/run', {});
  assert.equal(again.status, 429);
  assert.match(again.body.error, /try again/);
  mock.state.intel.feedsEnabled = false;
  assert.equal((await call(s, 'POST', '/api/intel/subscriptions/urlhaus/run', {})).status, 409);
  mock.state.intel.feedsEnabled = true;
  assert.equal((await call(s, 'PATCH', '/api/intel/subscriptions/urlhaus', { enabled: true })).status, 200);
  assert.equal((await call(s, 'PATCH', '/api/intel/subscriptions/urlhaus', { title: 'x' })).status, 403, 'analysts change only enabled');
  assert.equal((await call(s, 'POST', '/api/intel/subscriptions', { name: 'n', url: 'u', parser: 'list' })).status, 403);
  const a = await login();
  assert.equal((await call(a, 'DELETE', '/api/intel/subscriptions/urlhaus')).status, 400, 'a shipped feed stays');
});

test('the graph answers neighbours by depth, shortest paths and indicator subgraphs', async () => {
  const s = await login();
  const one = (await call(s, 'GET', '/api/intel/graph/neighbors?id=' + encodeURIComponent(ACTOR) + '&depth=1')).body;
  const three = (await call(s, 'GET', '/api/intel/graph/neighbors?id=' + encodeURIComponent(ACTOR) + '&depth=3')).body;
  assert.ok(one.nodes.length >= 4 && three.nodes.length > one.nodes.length);
  assert.ok(one.edges.every((e) => one.nodes.some((n) => n.id === e.from) && one.nodes.some((n) => n.id === e.to)));
  const types = new Set(three.nodes.map((n) => n.type));
  for (const t of ['intrusion-set', 'malware', 'attack-pattern', 'indicator']) assert.ok(types.has(t), t);
  const path = (await call(s, 'GET', '/api/intel/graph/path?from=' + encodeURIComponent('ip:203.0.113.7') + '&to=' + encodeURIComponent(ACTOR))).body;
  assert.ok(path.nodes.length >= 2 && path.nodes[0] && path.edges.length === path.nodes.length - 1);
  assert.deepEqual((await call(s, 'GET', '/api/intel/graph/path?from=ip:203.0.113.7&to=nothing')).body, { nodes: [], edges: [] });
  assert.ok((await call(s, 'GET', '/api/intel/graph/indicator?value=203.0.113.7')).body.nodes.length >= 2);
});

test('actor and malware profiles carry techniques, coverage, software, used-by and indicators', async () => {
  const s = await login();
  const list = (await call(s, 'GET', '/api/intel/actors')).body;
  assert.deepEqual(Object.keys(list[0]).sort(), ['aliases', 'covered', 'external_id', 'id', 'indicators', 'name', 'techniques', 'type']);
  const p = (await call(s, 'GET', '/api/intel/actors/' + encodeURIComponent(ACTOR))).body;
  assert.deepEqual(Object.keys(p).sort(), ['aliases', 'coverage', 'description', 'external_id', 'id', 'indicators', 'name', 'reports', 'software', 'techniques', 'type', 'used_by']);
  assert.ok(p.techniques.some((t) => t.covered) && p.techniques.some((t) => !t.covered));
  assert.equal(p.coverage.total, p.techniques.length);
  assert.equal(p.software[0].label, 'ExampleRAT');
  const m = (await call(s, 'GET', '/api/intel/malware/' + MAL)).body;
  assert.equal(m.used_by[0].label, 'Example Bear');
  assert.equal((await call(s, 'GET', '/api/intel/actors/none')).status, 404);
});

test('the ATT&CK matrix has all four used and covered states and can report not loaded', async () => {
  const s = await login();
  const a = (await call(s, 'GET', '/api/intel/attack')).body;
  assert.equal(a.loaded, true);
  const all = a.tactics.flatMap((t) => t.techniques);
  assert.ok(all.some((t) => t.used_by && t.covered) && all.some((t) => t.used_by && !t.covered) && all.some((t) => !t.used_by && t.covered) && all.some((t) => !t.used_by && !t.covered));
  assert.deepEqual(Object.keys(a.stats).sort(), ['covered', 'techniques', 'used', 'used_covered']);
  assert.deepEqual(a.tactics[0].techniques[0].adversaries.length, a.tactics[0].techniques[0].used_by);
  mock.state.intel.attackLoaded = false;
  assert.equal((await call(s, 'GET', '/api/intel/attack')).body.loaded, false);
  mock.state.intel.attackLoaded = true;
});

test('hunts validate, test and save with analyst rights', async () => {
  const s = await login('analyst');
  assert.deepEqual((await call(s, 'POST', '/api/intel/hunts/validate', { kind: 'yara', source: 'rule a { condition: true }' })).body, { ok: true, error: '', rules: ['a'] });
  assert.equal((await call(s, 'POST', '/api/intel/hunts/validate', { kind: 'yara', source: 'nonsense' })).body.ok, false);
  assert.equal((await call(s, 'POST', '/api/intel/hunts/validate', { kind: 'pattern', conditions: [{ field: 'a', op: 'bogus', value: '1' }] })).body.ok, false);
  const t = (await call(s, 'POST', '/api/intel/hunts/test', { kind: 'pattern', conditions: [{ field: 'host', op: 'eq', value: 'web1' }] })).body;
  assert.ok(t.hits > 0 && t.sample.length && t.scanned >= t.hits);
  assert.deepEqual((await call(s, 'POST', '/api/intel/hunts/test', { kind: 'yara', source: 'rule a { condition: true }', sample: 'eval(x)' })).body, { matches: ['a'] });
  const made = await call(s, 'POST', '/api/intel/hunts', { name: 'tmp', kind: 'pattern', query: 'host=gw', severity: 'low', enabled: true });
  assert.equal(made.status, 201);
  assert.equal((await call(s, 'PATCH', '/api/intel/hunts/' + made.body.id, { enabled: false })).body.enabled, false);
  assert.equal((await call(s, 'DELETE', '/api/intel/hunts/' + made.body.id)).status, 204);
  const v = await login('viewer');
  assert.equal((await call(v, 'POST', '/api/intel/hunts', { name: 'x', kind: 'pattern', query: 'a=b' })).status, 403);
});

test('reports are created, read back, changed and deleted', async () => {
  const s = await login('analyst');
  const made = await call(s, 'POST', '/api/intel/reports', { title: 'Tmp', body: '# x', tlp: 'green', indicators: ['ip:203.0.113.7'], objects: [ACTOR], techniques: ['T1110'] });
  assert.equal(made.status, 201);
  const r = (await call(s, 'GET', '/api/intel/reports/' + encodeURIComponent(made.body.id))).body;
  assert.equal(r.indicators[0].ioc_id, 'ioc1');
  assert.equal(r.objects[0].label, 'Example Bear');
  assert.equal(r.techniques[0].name, 'Brute Force');
  assert.equal((await call(s, 'PUT', '/api/intel/reports/' + encodeURIComponent(made.body.id), { title: 'Tmp 2', body: '', tlp: 'red' })).body.tlp, 'red');
  assert.ok((await call(s, 'GET', '/api/intel/reports')).body.some((x) => x.title === 'Tmp 2' && x.indicators === 0));
  assert.equal((await call(s, 'DELETE', '/api/intel/reports/' + encodeURIComponent(made.body.id))).status, 204);
  assert.equal((await call(s, 'GET', '/api/intel/reports/' + encodeURIComponent(made.body.id))).status, 404);
});

test('warninglists check values, toggle and refuse to delete a built-in list', async () => {
  const s = await login('analyst');
  assert.deepEqual((await call(s, 'GET', '/api/intel/warninglists/check?value=8.8.8.8')).body.hits, [{ list: 'Public DNS resolvers', entry: '8.8.8.8/32' }]);
  assert.deepEqual((await call(s, 'GET', '/api/intel/warninglists/check?value=203.0.113.7')).body.hits, []);
  assert.equal((await call(s, 'GET', '/api/intel/warninglists/check?value=10.0.20.9')).body.hits.length, 1);
  assert.equal((await call(s, 'PATCH', '/api/intel/warninglists/wl2', { enabled: false })).body.enabled, false);
  assert.deepEqual((await call(s, 'GET', '/api/intel/warninglists/check?value=10.0.20.9')).body.hits, []);
  assert.equal((await call(s, 'DELETE', '/api/intel/warninglists/wl1')).status, 400);
  const made = await call(s, 'POST', '/api/intel/warninglists', { name: 'Mine', description: 'd', version: 1, type: 'string', list: ['a', 'b'] });
  assert.equal(made.status, 201);
  assert.equal((await call(s, 'GET', '/api/intel/warninglists/' + made.body.id)).body.values.length, 2);
  assert.equal((await call(s, 'DELETE', '/api/intel/warninglists/' + made.body.id)).status, 204);
});

test('TAXII clients are admin only and the token appears only in the create answer', async () => {
  const a = await login();
  const made = await call(a, 'POST', '/api/intel/taxii/clients', { name: 'splunk' });
  assert.equal(made.status, 201);
  assert.ok(made.body.token.length > 10);
  const listed = (await call(a, 'GET', '/api/intel/taxii/clients')).body;
  assert.ok(listed.some((c) => c.name === 'splunk') && listed.every((c) => !('token' in c)));
  assert.equal((await call(a, 'DELETE', '/api/intel/taxii/clients/' + made.body.id)).status, 204);
  const an = await login('analyst');
  assert.equal((await call(an, 'GET', '/api/intel/taxii/clients')).status, 403);
  assert.equal((await call(an, 'GET', '/api/intel/taxii/info')).status, 200);
});

test('vulnerability matches name KEV rows and unknown packages give an empty list', async () => {
  const s = await login('viewer');
  const hits = (await call(s, 'POST', '/api/intel/vulns/match', { os_family: 'arch', packages: [['openssl', '3.0.13-1'], ['sudo', '1.9.15p5-1'], ['nothing', '1']] })).body;
  assert.deepEqual(hits.map((h) => h.package).sort(), ['openssl', 'sudo']);
  assert.ok(hits.find((h) => h.package === 'sudo').kev);
  assert.deepEqual((await call(s, 'POST', '/api/intel/vulns/match', { os_family: 'arch', packages: [] })).body, []);
  assert.equal((await call(s, 'POST', '/api/intel/vulns/match', {})).status, 400);
  assert.ok((await call(s, 'GET', '/api/intel/kev?q=xz')).body.every((k) => /xz/i.test(k.product)));
});

test('enrichment names the indicator, the covering range, the linked actors and the warninglist', async () => {
  const s = await login();
  const e = (await call(s, 'GET', '/api/intel/enrich?value=203.0.113.7')).body;
  assert.equal(e.indicator.id, 'ioc1');
  assert.deepEqual(Object.keys(e).sort(), ['actors', 'covering', 'indicator', 'malware', 'reports', 'sightings', 'type', 'value', 'warninglist']);
  assert.equal(e.malware[0].label, 'ExampleRAT');
  await call(s, 'POST', '/api/intel', { type: 'cidr', value: '192.0.2.0/24', confidence: 50, severity: 'low', tags: [], description: '', expires: null });
  const c = (await call(s, 'GET', '/api/intel/enrich?value=192.0.2.99')).body;
  assert.equal(c.indicator, null);
  assert.equal(c.covering[0].value, '192.0.2.0/24');
  assert.equal((await call(s, 'GET', '/api/intel/enrich?value=8.8.8.8')).body.indicator.status, 'warninglisted');
});

test('notifications: mutes need a reason and an expiry, every change is audited, viewers only read the banner data', async () => {
  const s = await login();
  const v = await login('viewer');
  assert.equal((await call(v, 'GET', '/api/notify/settings')).status, 403);
  const banner = await call(v, 'GET', '/api/notify/mutes');
  assert.equal(banner.status, 200);
  assert.deepEqual(Object.keys(banner.body[0]).sort(), ['active', 'created', 'created_by', 'ended', 'ended_by', 'expires', 'held', 'id', 'reason', 'scope', 'scope_text', 'send_to', 'summary']);
  assert.equal((await call(s, 'POST', '/api/notify/mutes', { reason: '', minutes: 10 })).status, 400);
  assert.equal((await call(s, 'POST', '/api/notify/mutes', { reason: 'x', minutes: 5000 })).status, 400);
  const made = await call(s, 'POST', '/api/notify/mutes', { reason: 'trying a rule', scope: { hosts: ['lab*'] } });
  assert.equal(made.status, 201);
  assert.equal(made.body.scope_text, 'hosts lab*');
  const log = (await call(s, 'GET', '/api/notify/log?limit=5')).body;
  assert.equal(log[0].kind, 'tamper');
  assert.match(log[0].subject, /mute set/);
  const actions = (await call(s, 'GET', '/api/audit?limit=5')).body.map((a) => a.action);
  assert.ok(actions.includes('notify.mute.create'));
  const st = (await call(s, 'GET', '/api/notify/settings')).body;
  assert.equal(st.smtp.password, 'set');
  assert.ok(!JSON.stringify(st).includes('password_file'));
});
