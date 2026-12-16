import test from 'node:test';
import assert from 'node:assert/strict';
import { storylineSVG, nodeDetail, panelHTML, hasNodes, legendHTML } from '../../ui/storyline.js';
import { buildArgs, describeAction, argsSummary, errorList, health, fleetCounts, healthBadge, isolationBadge, stateBadge, tokenStatus, outputHTML, canRespond, listen, ACTIONS, vulnSort, vulnTable } from '../../ui/fleet.js';
import { createMock } from './mock-server.mjs';

const mock = createMock();
const S = mock.state.storylineFor(['0190a000-0000-7000-8000-000000000001', '0190a000-0000-7000-8000-000000000002']);

test('storylineSVG draws processes as circles, connections as squares, files as triangles, alerts as diamonds', () => {
  const svg = storylineSVG(S.graph);
  const count = (re) => (svg.match(re) || []).length;
  const procs = S.graph.nodes.filter((n) => n.type === 'process').length;
  assert.equal(count(/<g class="gnode k-process/g), procs);
  assert.equal(count(/class="shape" cx=/g), procs);
  assert.equal(count(/<rect class="shape"/g), S.graph.nodes.filter((n) => n.type === 'network').length);
  assert.equal(count(/<g class="gnode k-file/g), S.graph.nodes.filter((n) => n.type === 'file').length);
  assert.equal(count(/<g class="gnode k-alert/g), 2);
  assert.equal(count(/<line class="gedge/g), S.graph.edges.length);
  assert.match(svg, /^<svg viewBox="0 0 720 \d+" role="img"/);
});

test('storylineSVG colours alerts by severity and marks the root, the target and ended processes', () => {
  const svg = storylineSVG(S.graph);
  assert.match(svg, /k-alert[^>]*data-id="0190a000-0000-7000-8000-000000000002"[^>]*>.*?stroke:var\(--bad\)/);
  assert.match(svg, /<g class="gnode k-process root"[^>]*data-id="p-bash"/);
  assert.match(svg, /<circle class="ring"/);
  assert.match(svg, /k-process ended/);
  const g = { nodes: S.graph.nodes.map((n) => (n.id === 'p-payload' ? { ...n, target: true } : n)), edges: S.graph.edges };
  assert.match(storylineSVG(g), /k-process target"[^>]*data-id="p-payload"/);
});

test('storylineSVG escapes labels and ids, and cuts long labels', () => {
  const g = { nodes: [{ id: 'p"1', type: 'process', label: '<img src=x onerror=alert(1)>' + 'z'.repeat(60) }, { id: 'f', type: 'file', label: 'a&b' }], edges: [{ from: 'p"1', to: 'f' }] };
  const svg = storylineSVG(g);
  assert.ok(!svg.includes('<img'));
  assert.match(svg, /&lt;img src=x/);
  assert.match(svg, /data-id="p&quot;1"/);
  assert.match(svg, /a&amp;b/);
  assert.ok(!/z{27}/.test(svg));
});

test('storylineSVG dims what is not next to the selected node and survives edges to missing nodes', () => {
  const svg = storylineSVG(S.graph, 'p-payload');
  assert.match(svg, /gnode k-process sel"[^>]*data-id="p-payload"/);
  assert.match(svg, /class="gnode k-process dim/);
  assert.match(svg, /class="gedge dim"/);
  const odd = { nodes: [{ id: 'a', type: 'process', label: 'a' }], edges: [{ from: 'a', to: 'gone' }] };
  assert.ok(storylineSVG(odd).includes('<svg'));
  assert.ok(storylineSVG({ nodes: [], edges: [] }).includes('<svg'));
});

test('hasNodes is false for a missing or empty storyline', () => {
  assert.equal(hasNodes(null), false);
  assert.equal(hasNodes({ graph: { nodes: [], edges: [] } }), false);
  assert.equal(hasNodes(S), true);
  assert.match(legendHTML(), /process[\s\S]*connection[\s\S]*file[\s\S]*alert/);
});

const node = (id) => S.graph.nodes.find((n) => n.id === id);
const val = (d, k) => (d.rows.find((r) => r[0] === k) || [])[1];

test('nodeDetail for a process shows executable, command line, user, pid, times and hash', () => {
  const d = nodeDetail(S, node('p-curl'));
  assert.equal(d.kind, 'process');
  assert.equal(val(d, 'Executable'), '/usr/bin/curl');
  assert.match(val(d, 'Command line'), /^curl -o \/tmp\/payload\.sh/);
  assert.equal(val(d, 'User'), 'root');
  assert.equal(val(d, 'PID'), '4088');
  assert.match(val(d, 'Started'), /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/);
  assert.match(val(d, 'Ended'), /, exit code 0$/);
  assert.equal(val(d, 'SHA-256').length, 64);
  assert.equal(d.proc.running, false);
  assert.equal(nodeDetail(S, node('p-payload')).rows.find((r) => r[0] === 'Ended')[1], 'still running');
  assert.equal(nodeDetail(S, { id: 'p-unknown', type: 'process', label: 'x (1)' }).rows[0][1], 'p-unknown');
});

test('nodeDetail for a connection shows addresses, ports and protocol; for a file the path and action', () => {
  const net = nodeDetail(S, node('net:1:Qp2Vv9n7Lr5'));
  assert.equal(net.kind, 'network');
  assert.equal(val(net, 'Destination'), '203.0.113.7:4444');
  assert.equal(val(net, 'Source'), '10.0.10.31:51990');
  assert.equal(val(net, 'Transport'), 'tcp');
  assert.equal(val(net, 'Direction'), 'outbound');
  assert.equal(val(net, 'Times seen'), '14');
  const file = nodeDetail(S, node('file:/etc/cron.d/x'));
  assert.equal(file.kind, 'file');
  assert.equal(val(file, 'Path'), '/etc/cron.d/x');
  assert.equal(val(file, 'Action'), 'write');
  assert.equal(val(file, 'SHA-256').length, 64);
  assert.deepEqual(file.file, { path: '/etc/cron.d/x', agent_id: S.processes[0].agent_id, host: 'web1' });
  assert.equal(val(nodeDetail(S, node('file:/root/.ssh/authorized_keys')), 'SHA-256'), '-');
  const alert = nodeDetail(S, S.graph.nodes.find((n) => n.type === 'alert'));
  assert.equal(alert.kind, 'alert');
  assert.equal(nodeDetail(S, null), null);
});

test('panelHTML offers the tree to everyone and kill or quarantine only to responders, never for ended processes', () => {
  const live = nodeDetail(S, node('p-payload'));
  const view = panelHTML(live, { canAct: false });
  assert.match(view, /href="#\/endpoints\/tree\/p-payload">Open the process tree/);
  assert.ok(!/Kill this process/.test(view));
  assert.match(panelHTML(live, { canAct: true }), /data-sl="kill" data-id="p-payload">Kill this process/);
  assert.ok(!/Kill this process/.test(panelHTML(nodeDetail(S, node('p-curl')), { canAct: true })));
  const file = nodeDetail(S, node('file:/etc/cron.d/x'));
  assert.match(panelHTML(file, { canAct: true }), /data-sl="quarantine"[^>]*>Quarantine this file/);
  assert.ok(!/Quarantine/.test(panelHTML(file, { canAct: false })));
  assert.match(panelHTML(null), /Click a node/);
  assert.match(panelHTML(nodeDetail(S, S.graph.nodes.find((n) => n.type === 'alert'))), /Open alert/);
});

test('panelHTML escapes everything it prints', () => {
  const d = { kind: 'process', id: 'x"y', title: '<b>t</b>', rows: [['<k>', '<v & "q">']], proc: { running: true, pid: 1 } };
  const h = panelHTML(d, { canAct: true });
  assert.ok(!h.includes('<b>t</b>') && !h.includes('<v &'));
  assert.match(h, /&lt;v &amp; &quot;q&quot;&gt;/);
  assert.match(h, /data-id="x&quot;y"/);
});

test('buildArgs checks and converts what the dialogs collect', () => {
  assert.deepEqual(buildArgs('isolate', { minutes: '45' }), { args: { minutes: 45 } });
  assert.ok(buildArgs('isolate', { minutes: '0' }).error);
  assert.ok(buildArgs('isolate', { minutes: '10081' }).error);
  assert.ok(buildArgs('isolate', { minutes: '1.5' }).error);
  assert.deepEqual(buildArgs('kill', { pid: '4102', entity_id: ' p-x ' }), { args: { pid: 4102, entity_id: 'p-x' } });
  assert.ok(buildArgs('kill', { pid: '4102', entity_id: '' }).error);
  assert.ok(buildArgs('kill', { pid: 'abc', entity_id: 'p' }).error);
  assert.deepEqual(buildArgs('quarantine', { path: '/tmp/x' }), { args: { path: '/tmp/x' } });
  assert.deepEqual(buildArgs('collect_file', { path: 'C:\\Users\\x.exe' }), { args: { path: 'C:\\Users\\x.exe' } });
  assert.ok(buildArgs('collect_file', { path: 'relative/x' }).error);
  assert.deepEqual(buildArgs('yara_scan', { paths: '/tmp\n\n  /var/www \n' }), { args: { paths: ['/tmp', '/var/www'] } });
  assert.ok(buildArgs('yara_scan', { paths: '  \n' }).error);
  assert.ok(buildArgs('yara_scan', { paths: '/ok\nnope' }).error);
  assert.deepEqual(buildArgs('live', { command: 'ps' }), { args: { command: 'ps' } });
  assert.deepEqual(buildArgs('live', { command: 'ls', arg: ' /tmp ' }), { args: { command: 'ls', arg: '/tmp' } });
  assert.ok(buildArgs('live', { command: '' }).error);
  assert.ok(buildArgs('restore', {}).error);
  for (const a of ['release', 'triage', 'inventory']) assert.deepEqual(buildArgs(a), { args: {} });
  assert.ok(buildArgs('frobnicate').error);
  assert.deepEqual(Object.keys(ACTIONS).sort(), ['collect_file', 'inventory', 'isolate', 'kill', 'live', 'quarantine', 'release', 'restore', 'triage', 'yara_scan']);
});

test('describeAction says plainly what happens on which host', () => {
  assert.match(describeAction('isolate', { minutes: 60 }, 'web1'), /Cut web1 off the network for 60 minutes.*released by itself/);
  assert.match(describeAction('release', {}, 'web1'), /Lift the network isolation on web1/);
  assert.match(describeAction('kill', { pid: 4102, entity_id: 'p-payload' }, 'web1'), /Kill process 4102 on web1.*p-payload/);
  assert.match(describeAction('quarantine', { path: '/tmp/x' }, 'nas'), /file \/tmp\/x on nas into quarantine/);
  assert.match(describeAction('collect_file', { path: '/tmp/x' }, 'nas'), /Upload the file \/tmp\/x from nas/);
  assert.match(describeAction('live', { command: 'ls', arg: '/tmp' }, 'nas'), /command ls \/tmp on nas/);
  assert.match(describeAction('yara_scan', { paths: ['/a', '/b'] }, 'nas'), /2 path\(s\) on nas/);
  assert.match(describeAction('triage', {}, ''), /this host/);
});

test('argsSummary joins arguments and cuts long ones', () => {
  assert.equal(argsSummary({ minutes: 60 }), 'minutes=60');
  assert.equal(argsSummary({ pid: 5, entity_id: 'p-x' }), 'pid=5, entity_id=p-x');
  assert.equal(argsSummary({ paths: ['/a', '/b'] }), 'paths=/a /b');
  assert.equal(argsSummary({}), '');
  assert.equal(argsSummary(null), '');
  const long = argsSummary({ path: '/x'.repeat(100) });
  assert.equal(long.length, 80);
  assert.ok(long.endsWith('...'));
});

test('health separates online, offline and the warning for errors or dropped events', () => {
  const [web, nas, build] = mock.state.agents;
  assert.deepEqual(health(web), { online: true, warn: false, reasons: [] });
  assert.equal(health(nas).online, true);
  const b = health(build);
  assert.equal(b.online, false);
  assert.equal(b.warn, true);
  assert.deepEqual(b.reasons, ['1 collector error', '12 events dropped']);
  assert.equal(health({ online: true, stats: { dropped: 3, errors: {} } }).warn, true);
  assert.equal(health({ online: true, stats: { errors: { a: 'x' }, dropped: 0 } }).warn, true);
  assert.equal(health({ online: false }).warn, false);
  assert.deepEqual(errorList({ errors: { auditd: 'denied' } }), ['auditd: denied']);
  assert.deepEqual(errorList({ errors: ['a', { b: 1 }] }), ['a', '{"b":1}']);
  assert.deepEqual(errorList({ errors: 'boom' }), ['boom']);
  assert.deepEqual(errorList({}), []);
});

test('fleetCounts and the badges', () => {
  assert.deepEqual(fleetCounts(mock.state.agents), { agents: 4, online: 3, isolated: 1, offline: 1 });
  assert.deepEqual(fleetCounts([...mock.state.agents, { online: true, revoked: true }]).agents, 4);
  const [web, nas, build] = mock.state.agents;
  assert.match(healthBadge(web), /badge ok">online/);
  const off = healthBadge(build);
  assert.match(off, /badge bad">offline/);
  assert.match(off, /badge warn" title="1 collector error; 12 events dropped">warning/);
  assert.match(healthBadge({ revoked: true }), /revoked/);
  assert.match(isolationBadge(nas), /badge bad solid">isolated<\/span> <span[^>]*>until in \d+m/);
  assert.match(isolationBadge(web), /faint">no/);
  assert.match(stateBadge('done'), /badge ok">done/);
  assert.match(stateBadge('failed'), /badge bad/);
  assert.match(stateBadge('queued'), /badge unk/);
  assert.match(stateBadge('sent'), /badge working/);
  assert.match(stateBadge('expired'), /badge warn/);
  assert.match(stateBadge('<x>'), /&lt;x&gt;/);
});

test('token status, output views and roles', () => {
  assert.equal(tokenStatus({ usable: true }), 'usable');
  assert.equal(tokenStatus({ usable: false }), 'not usable');
  assert.equal(tokenStatus({ usable: true, revoked: true }), 'revoked');
  assert.match(outputHTML('a <b>'), /<details>.*<pre class="json">a &lt;b&gt;<\/pre>/);
  assert.match(outputHTML({ ok: true }), /<pre class="json">\{\n  &quot;ok&quot;: true\n\}<\/pre>/);
  assert.match(outputHTML(null), /none/);
  assert.equal(canRespond('viewer'), false);
  assert.equal(canRespond('analyst'), true);
  assert.equal(canRespond('admin'), true);
});

test('listen delegates by selector and returns its remover', () => {
  const handlers = [];
  const root = { contains: () => true, addEventListener: (t, h) => handlers.push(h), removeEventListener: (t, h) => handlers.splice(handlers.indexOf(h), 1) };
  const hits = [];
  const off = listen(root, 'click', '.b', (ev, t) => hits.push(t));
  handlers[0]({ target: { closest: (sel) => (sel === '.b' ? 'hit' : null) } });
  handlers[0]({ target: { closest: () => null } });
  assert.deepEqual(hits, ['hit']);
  off();
  assert.equal(handlers.length, 0);
});

test('vulnerability hits list known exploited ones first, then by severity, and say why a list is empty', () => {
  const hits = [
    { package: 'vim', severity: 'Low', kev: false, cves: ['CVE-3'] },
    { package: 'openssl', severity: 'High', kev: false, cves: ['CVE-2'] },
    { package: 'xz', severity: 'Medium', kev: true, kev_due: '2024-04-19', cves: ['CVE-2024-3094'], installed: '5.6.1-2', fixed: '5.6.1-3', advisory: 'AVG-2' },
  ];
  assert.deepEqual(vulnSort(hits).map((h) => h.package), ['xz', 'openssl', 'vim']);
  assert.equal(hits[0].package, 'vim', 'the input is not reordered');
  const t = vulnTable({ checked: '2026-12-15T10:00:00Z', os_family: 'arch', packages: 3, hits });
  assert.ok(t.indexOf('xz') < t.indexOf('openssl'));
  assert.match(t, /badge bad solid">KEV<\/span> <span class="t-bad small">due 2024-04-19/);
  assert.match(t, /no fix yet/);
  assert.match(vulnTable(null), /No inventory has been matched/);
  assert.match(vulnTable({ checked: 'x', os_family: null, os: 'Ubuntu 24.04', hits: [] }), /Ubuntu 24.04 has no vulnerability tracker/);
  assert.match(vulnTable({ checked: 'x', os_family: 'arch', packages: 812, hits: [] }), /None of the 812 packages/);
  assert.ok(!vulnTable({ checked: 'x', os_family: 'arch', hits: [{ package: '<i>p</i>', cves: [] }] }).includes('<i>'));
});
