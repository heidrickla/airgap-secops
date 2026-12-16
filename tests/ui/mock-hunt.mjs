// Mock answers for /api/hunts/* (docs/API.md "Live hunting"): a small schema, two runs
// (one finished, one waiting on an agent), saved hunts, a schedule with diff history, tags.
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const hid = (n) => `0190c000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const MIN = 60000, HOUR = 3600000, DAY = 86400000;

export const HUNT_RUN = hid(1);
export const HUNT_RUNNING = hid(2);
export const HUNT_SCHEDULE = hid(100);

const col = (name, ty, doc, extra = {}) => ({ name, ty, doc, costly: false, content: false, ...extra });
const TABLES = [
  { name: 'processes', doc: 'Running processes', required: null, example: "select pid, name, exe, user from processes where exe like '/tmp/%'", columns: [col('pid', 'int', 'Process id'), col('ppid', 'int', 'Parent pid'), col('name', 'text', 'Short name'), col('exe', 'text', 'Executable path'), col('cmdline', 'text', 'Command line'), col('user', 'text', 'Owner'), col('deleted', 'bool', 'Binary removed from disk'), col('sha256', 'text', 'Hash of the binary', { costly: true })] },
  { name: 'listening_ports', doc: 'Sockets accepting connections', required: null, example: 'select port, process from listening_ports', columns: [col('proto', 'text', 'tcp, tcp6, udp or udp6'), col('address', 'text', 'Bound address'), col('port', 'int', 'Port'), col('pid', 'int', 'Owner pid'), col('process', 'text', 'Owner name'), col('user', 'text', 'Owner user')] },
  { name: 'users', doc: 'Local accounts', required: null, example: 'select name, uid, shell from users where uid = 0', columns: [col('name', 'text', 'Account'), col('uid', 'int', 'User id'), col('gid', 'int', 'Group id'), col('home', 'text', 'Home'), col('shell', 'text', 'Shell'), col('login_shell', 'bool', 'Can log in')] },
  { name: 'authorized_keys', doc: 'SSH keys allowed to log in', required: null, example: 'select user, key_type, fingerprint, comment from authorized_keys', columns: [col('user', 'text', 'Account'), col('path', 'text', 'File'), col('key_type', 'text', 'Key type'), col('fingerprint', 'text', 'SHA256 fingerprint'), col('comment', 'text', 'Comment')] },
  { name: 'file', doc: 'Files by path or glob', required: 'path', example: "select path, size, sha256 from file where path glob '/etc/cron.d/*'", columns: [col('path', 'text', 'Path'), col('size', 'int', 'Bytes'), col('mtime', 'int', 'Modified'), col('sha256', 'text', 'Hash', { costly: true })] },
  { name: 'shell_history', doc: 'Shell history files', required: null, example: 'select user, path, line_count from shell_history', columns: [col('user', 'text', 'Account'), col('path', 'text', 'File'), col('line_count', 'int', 'Lines'), col('command', 'text', 'One command', { content: true })] },
];

export function huntSample(st) {
  const now = st.now;
  const [web, nas, build] = st.agents;
  const ra = (a, state, rows, extra = {}) => ({ agent_id: a.id, hostname: a.hostname, command_id: null, state, rows, truncated: false, timed_out: false, scanned: state === 'done' ? 412 : null, elapsed_ms: state === 'done' ? 184 : null, error: null, finished: state === 'queued' ? null : iso(now - 9 * MIN), ...extra });
  const runs = [
    { id: HUNT_RUN, name: 'Listening ports', query: 'select port, process, user from listening_ports', columns: ['port', 'process', 'user'], targets: { all: true }, saved_id: 'builtin-listening-ports', schedule_id: null, author: 'analyst', created: iso(now - 10 * MIN), finished: iso(now - 9 * MIN), state: 'done', max_rows: 1000, timeout_secs: 60,
      agents: [ra(build, 'expired', 0, { error: 'the agent did not answer in time', scanned: null, elapsed_ms: null }), ra(nas, 'done', 2), ra(web, 'done', 3, { truncated: false })] },
    { id: HUNT_RUNNING, name: 'Processes from /tmp', query: "select pid, exe, user from processes where exe like '/tmp/%'", columns: ['pid', 'exe', 'user'], targets: { tags: ['web'] }, saved_id: null, schedule_id: HUNT_SCHEDULE, author: 'scheduler', created: iso(now - 1 * MIN), finished: null, state: 'running', max_rows: 1000, timeout_secs: 60,
      agents: [ra(web, 'sent', 0, { finished: null })] },
  ];
  const rows = {
    [HUNT_RUN]: [
      [nas, [22, 'sshd', 'root']], [nas, [445, 'smbd', 'root']],
      [web, [22, 'sshd', 'root']], [web, [443, 'nginx', 'root']], [web, [4444, 'payload', 'www-data']],
    ],
    [HUNT_RUNNING]: [],
  };
  const saved = [
    { id: 'builtin-listening-ports', name: 'Listening ports', description: 'Every socket that accepts connections.', query: 'select proto, address, port, process, user from listening_ports', severity: 'medium', builtin: true, diff: true, interval_minutes: 60, techniques: ['T1571'], author: 'airgap-secops', updated: null },
    { id: 'builtin-authorized-keys', name: 'SSH authorized keys', description: 'Keys that let someone log in.', query: 'select user, path, key_type, fingerprint, comment from authorized_keys', severity: 'high', builtin: true, diff: true, interval_minutes: 60, techniques: ['T1098.004'], author: 'airgap-secops', updated: null },
    { id: 'builtin-uid-zero-accounts', name: 'Accounts with uid 0', description: 'Anything besides root with root rights.', query: "select name, uid, shell from users where uid = 0 and name != 'root'", severity: 'critical', builtin: true, diff: true, interval_minutes: 60, techniques: ['T1136.001'], author: 'airgap-secops', updated: null },
    { id: hid(50), name: 'Payload in /tmp', description: 'From INC-0101.', query: "select pid, exe from processes where exe like '/tmp/%'", severity: 'high', builtin: false, diff: false, interval_minutes: 60, techniques: [], author: 'analyst', updated: iso(now - 2 * DAY) },
  ];
  const schedules = [
    { id: HUNT_SCHEDULE, name: 'Processes from /tmp', query: "select pid, exe, user from processes where exe like '/tmp/%'", saved_id: null, targets: { tags: ['web'] }, interval_minutes: 60, diff: true, alert: true, severity: 'high', enabled: true, author: 'analyst', created: iso(now - 3 * DAY), next_due: iso(now + 59 * MIN), last_run: HUNT_RUNNING, last_run_time: iso(now - 1 * MIN), added_7d: 1 },
  ];
  const diffs = [
    { id: 2, schedule_id: HUNT_SCHEDULE, schedule: 'Processes from /tmp', run_id: HUNT_RUN, agent_id: web.id, hostname: 'web1', change: 'added', row: { pid: 4102, exe: '/tmp/payload', user: 'www-data' }, time: iso(now - 2 * HOUR), alert_id: '0190a000-0000-7000-8000-000000000001' },
    { id: 1, schedule_id: HUNT_SCHEDULE, schedule: 'Processes from /tmp', run_id: HUNT_RUN, agent_id: web.id, hostname: 'web1', change: 'removed', row: { pid: 3001, exe: '/tmp/build-helper', user: 'ci' }, time: iso(now - 30 * HOUR), alert_id: null },
  ];
  const tags = { [web.id]: ['dmz', 'web'], [nas.id]: ['storage'] };
  return { runs, rows, saved, schedules, diffs, tags, next: 200 };
}

const TABLE_NAMES = TABLES.map((t) => t.name);

// A small stand-in for the server's parser: enough to show an error with its offset.
function validate(query) {
  const s = String(query || '');
  const m = /^\s*select\s+(.+?)\s+from\s+([a-z_]+)/i.exec(s);
  if (!m) return { error: 'expected SELECT columns FROM table', at: 0 };
  const table = m[2].toLowerCase();
  if (!TABLE_NAMES.includes(table)) return { error: `there is no table ${table}`, at: s.toLowerCase().indexOf(table, m.index + m[0].length - table.length) };
  const t = TABLES.find((x) => x.name === table);
  const cols = m[1].trim() === '*' ? t.columns.filter((c) => !c.content).map((c) => c.name) : m[1].split(',').map((c) => c.trim().toLowerCase());
  for (const c of cols) if (!t.columns.some((x) => x.name === c)) return { error: `${table} has no column ${c}`, at: s.toLowerCase().indexOf(c) };
  const lim = /\blimit\s+(\d+)/i.exec(s);
  return { table, columns: cols, limit: lim ? Number(lim[1]) : null, content: cols.some((c) => t.columns.find((x) => x.name === c)?.content) };
}

const progress = (r) => ({
  agents: r.agents.length,
  pending: r.agents.filter((a) => ['queued', 'sent'].includes(a.state)).length,
  done: r.agents.filter((a) => a.state === 'done').length,
  failed: r.agents.filter((a) => ['failed', 'expired'].includes(a.state)).length,
  skipped: r.agents.filter((a) => a.state === 'skipped').length,
  rows: r.agents.reduce((n, a) => n + a.rows, 0),
});
const runView = (r, withAgents = true) => {
  const { agents, ...rest } = r;
  return { ...rest, progress: progress(r), ...(withAgents ? { agents } : {}) };
};

function merged(H, st, run, Q) {
  const columns = ['agent', 'agent_id', ...run.columns];
  const needle = (Q.q || '').toLowerCase();
  const rows = (H.rows[run.id] || [])
    .filter(([a]) => !Q.agent || a.id === Q.agent)
    .map(([a, cells]) => [a.hostname, a.id, ...cells])
    .filter((cells) => !needle || cells.some((c) => c !== null && String(c).toLowerCase().includes(needle)))
    .sort((x, y) => x[0].localeCompare(y[0]));
  return { columns, rows };
}

const csvField = (v) => {
  let s = v === null || v === undefined ? '' : String(v);
  if (typeof v !== 'number' && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

// Returns the answer, or false when the path is not a hunt route.
export function huntRoutes({ st, p, method, Q, body, send, analyst, audit, me, res }) {
  if (!p.startsWith('/api/hunts/')) return false;
  const H = (st.hunt ||= huntSample(st));
  const now = Date.now();
  const nextId = () => hid(H.next++);
  const agentsFor = (t) => st.agents.filter((a) => !a.revoked && (t.all || (t.agents || []).includes(a.id) || (t.tags || []).some((g) => (H.tags[a.id] || []).includes(g))));
  let m;

  if (p === '/api/hunts/schema' && method === 'GET') return send(200, { tables: TABLES, operators: ['=', '!=', '<', '<=', '>', '>=', 'like', 'not like', 'regex', 'not regex', 'glob', 'not glob', 'in', 'not in', 'is null', 'is not null'], max_rows: 10000 });
  if (p === '/api/hunts/validate' && method === 'POST') { const v = validate(body.query); return v.error ? send(400, v) : send(200, v); }

  if (p === '/api/hunts/runs' && method === 'GET') {
    return send(200, H.runs.filter((r) => !Q.schedule || r.schedule_id === Q.schedule).slice(0, Number(Q.limit) || 50).map((r) => runView(r, false)));
  }
  if (p === '/api/hunts/runs' && method === 'POST') {
    if (analyst()) return;
    const v = validate(body.query);
    if (v.error) return send(400, v);
    const t = body.targets || {};
    if (!t.all && !(t.agents || []).length && !(t.tags || []).length) return send(400, { error: 'choose the agents to ask: all, some by id, or some by tag' });
    const targets = agentsFor(t);
    if (!targets.length) return send(400, { error: 'no enrolled agent matches the targets' });
    const r = { id: nextId(), name: body.name || body.query.slice(0, 80), query: body.query, columns: v.columns, targets: t, saved_id: body.saved_id || null, schedule_id: null, author: me.username, created: iso(now), finished: null, state: 'running', max_rows: body.max_rows || 10000, timeout_secs: body.timeout_secs || 60,
      agents: targets.map((a) => ({ agent_id: a.id, hostname: a.hostname, command_id: null, state: 'queued', rows: 0, truncated: false, timed_out: false, scanned: null, elapsed_ms: null, error: null, finished: null })) };
    H.runs.unshift(r);
    H.rows[r.id] = [];
    audit('hunt.run', r.id, r.query);
    return send(201, runView(r));
  }
  if ((m = /^\/api\/hunts\/runs\/([^/]+)(\/results|\/csv)?$/.exec(p))) {
    const r = H.runs.find((x) => x.id === m[1]);
    if (!r) return send(404, { error: 'There is no such hunt run.' });
    if (!m[2] && method === 'GET') return send(200, runView(r));
    if (!m[2] && method === 'DELETE') { if (analyst()) return; H.runs = H.runs.filter((x) => x !== r); audit('hunt.run.delete', r.id); return send(204); }
    if (m[2] === '/results' && method === 'GET') {
      const { columns, rows } = merged(H, st, r, Q);
      const offset = Math.min(Number(Q.offset) || 0, rows.length);
      const limit = Math.min(Math.max(Number(Q.limit) || 500, 1), 5000);
      return send(200, { columns, rows: rows.slice(offset, offset + limit).map((cells) => Object.fromEntries(columns.map((c, i) => [c, cells[i]]))), total: rows.length, offset });
    }
    if (m[2] === '/csv' && method === 'GET') {
      const { columns, rows } = merged(H, st, r, Q);
      const text = [columns, ...rows].map((cells) => cells.map(csvField).join(',')).join('\r\n') + '\r\n';
      res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="hunt-${r.id}.csv"` });
      return res.end(text);
    }
  }

  if (p === '/api/hunts/saved' && method === 'GET') return send(200, H.saved);
  if (p === '/api/hunts/saved' && method === 'POST') {
    if (analyst()) return;
    const v = validate(body.query);
    if (v.error) return send(400, v);
    if (!String(body.name || '').trim()) return send(400, { error: 'give the hunt a name' });
    const s = { id: nextId(), name: body.name.trim(), description: body.description || '', query: body.query, severity: body.severity || 'medium', builtin: false, diff: false, interval_minutes: 60, techniques: [], author: me.username, updated: iso(now) };
    H.saved.push(s);
    audit('hunt.saved.create', s.id, s.name);
    return send(201, s);
  }
  if ((m = /^\/api\/hunts\/saved\/([^/]+)$/.exec(p))) {
    const s = H.saved.find((x) => x.id === m[1]);
    if (!s) return send(404, { error: 'There is no such saved hunt.' });
    if (method === 'GET') return send(200, s);
    if (analyst()) return;
    if (s.builtin) return send(409, { error: 'built-in hunts cannot be changed; save a copy' });
    if (method === 'PUT') {
      const v = validate(body.query);
      if (v.error) return send(400, v);
      Object.assign(s, { name: body.name, description: body.description || '', query: body.query, severity: body.severity || s.severity, updated: iso(now) });
      audit('hunt.saved.update', s.id, s.name);
      return send(200, s);
    }
    if (method === 'DELETE') { H.saved = H.saved.filter((x) => x !== s); audit('hunt.saved.delete', s.id); return send(204); }
  }

  if (p === '/api/hunts/schedules' && method === 'GET') return send(200, H.schedules);
  if (p === '/api/hunts/schedules' && method === 'POST') {
    if (analyst()) return;
    const saved = body.saved_id ? H.saved.find((x) => x.id === body.saved_id) : null;
    if (body.saved_id && !saved) return send(404, { error: 'There is no such saved hunt.' });
    const query = body.query || (saved && saved.query);
    if (!query) return send(400, { error: 'a schedule needs a query or a saved hunt' });
    const v = validate(query);
    if (v.error) return send(400, v);
    const interval = body.interval_minutes ?? (saved ? saved.interval_minutes : 60);
    if (interval < 15 || interval > 10080) return send(400, { error: 'a schedule runs every 15 to 10080 minutes' });
    const s = { id: nextId(), name: body.name || (saved ? saved.name : query.slice(0, 80)), query, saved_id: saved ? saved.id : null, targets: body.targets || { all: true }, interval_minutes: interval, diff: body.diff ?? true, alert: body.alert ?? true, severity: body.severity || (saved ? saved.severity : 'medium'), enabled: body.enabled ?? true, author: me.username, created: iso(now), next_due: iso(now), last_run: null, last_run_time: null, added_7d: 0 };
    H.schedules.push(s);
    audit('hunt.schedule.create', s.id, s.name);
    return send(201, s);
  }
  if ((m = /^\/api\/hunts\/schedules\/([^/]+)(\/run)?$/.exec(p))) {
    const s = H.schedules.find((x) => x.id === m[1]);
    if (!s) return send(404, { error: 'There is no such schedule.' });
    if (!m[2] && method === 'GET') return send(200, s);
    if (analyst()) return;
    if (m[2] && method === 'POST') {
      const targets = agentsFor(s.targets);
      const r = { id: nextId(), name: s.name, query: s.query, columns: validate(s.query).columns, targets: s.targets, saved_id: s.saved_id, schedule_id: s.id, author: me.username, created: iso(now), finished: null, state: 'running', max_rows: 10000, timeout_secs: 60,
        agents: targets.map((a) => ({ agent_id: a.id, hostname: a.hostname, command_id: null, state: 'queued', rows: 0, truncated: false, timed_out: false, scanned: null, elapsed_ms: null, error: null, finished: null })) };
      H.runs.unshift(r);
      H.rows[r.id] = [];
      Object.assign(s, { last_run: r.id, last_run_time: r.created, next_due: iso(now + s.interval_minutes * MIN) });
      audit('hunt.schedule.run', s.id, r.id);
      return send(201, runView(r));
    }
    if (method === 'PATCH') {
      if (body.query !== undefined || body.saved_id !== undefined) return send(400, { error: "a schedule's query does not change, so its diff history stays meaningful; make a new schedule" });
      for (const k of ['name', 'targets', 'interval_minutes', 'diff', 'alert', 'severity', 'enabled']) if (body[k] !== undefined) s[k] = body[k];
      audit('hunt.schedule.update', s.id, s.name);
      return send(200, s);
    }
    if (method === 'DELETE') { H.schedules = H.schedules.filter((x) => x !== s); H.diffs = H.diffs.filter((d) => d.schedule_id !== s.id); audit('hunt.schedule.delete', s.id); return send(204); }
  }

  if (p === '/api/hunts/diffs' && method === 'GET') return send(200, H.diffs.filter((d) => !Q.schedule || d.schedule_id === Q.schedule).slice(0, Number(Q.limit) || 200));
  if (p === '/api/hunts/tags' && method === 'GET') return send(200, st.agents.filter((a) => !a.revoked).map((a) => ({ agent_id: a.id, hostname: a.hostname, online: a.online, tags: H.tags[a.id] || [] })));
  if ((m = /^\/api\/hunts\/tags\/([^/]+)$/.exec(p)) && method === 'PUT') {
    if (analyst()) return;
    const a = st.agents.find((x) => x.id === m[1]);
    if (!a) return send(404, { error: 'There is no such agent.' });
    const tags = [...new Set((body.tags || []).map((t) => String(t).trim().toLowerCase()).filter(Boolean))].sort();
    if (tags.length > 50 || tags.some((t) => !/^[a-z0-9._@:-]{1,64}$/.test(t))) return send(400, { error: 'tags are up to 50 words of letters, digits and . _ - @ :, each at most 64 long' });
    H.tags[a.id] = tags;
    audit('hunt.tags', a.id, tags.join(','));
    return send(200, { agent_id: a.id, hostname: a.hostname, online: a.online, tags });
  }
  return send(404, { error: 'No such hunt route.' });
}

// One sample call per documented hunt route, for the mock coverage test.
const AG = '0190b000-0000-7000-8000-000000000001';
export const HUNT_ROUTES = [
  ['GET', '/api/hunts/schema'], ['POST', '/api/hunts/validate', { query: 'select port from listening_ports' }],
  ['GET', '/api/hunts/runs?limit=5'], ['POST', '/api/hunts/runs', { query: 'select name from users', targets: { all: true } }],
  ['GET', '/api/hunts/runs/' + HUNT_RUN], ['GET', `/api/hunts/runs/${HUNT_RUN}/results?agent=&q=&limit=10&offset=0`],
  ['GET', '/api/hunts/saved'], ['POST', '/api/hunts/saved', { name: 'Roots', query: 'select name from users where uid = 0' }], ['GET', '/api/hunts/saved/builtin-listening-ports'],
  ['PUT', '/api/hunts/saved/' + hid(50), { name: 'Payload in /tmp', query: "select pid, exe from processes where exe like '/tmp/%'" }],
  ['GET', '/api/hunts/schedules'], ['POST', '/api/hunts/schedules', { saved_id: 'builtin-authorized-keys', interval_minutes: 60 }], ['GET', '/api/hunts/schedules/' + HUNT_SCHEDULE],
  ['PATCH', '/api/hunts/schedules/' + HUNT_SCHEDULE, { enabled: true }], ['POST', `/api/hunts/schedules/${HUNT_SCHEDULE}/run`, {}],
  ['GET', `/api/hunts/diffs?schedule=${HUNT_SCHEDULE}&limit=10`], ['GET', '/api/hunts/tags'], ['PUT', '/api/hunts/tags/' + AG, { tags: ['web', 'dmz'] }],
  ['DELETE', '/api/hunts/saved/' + hid(50)], ['DELETE', '/api/hunts/runs/' + hid(2)],
];
