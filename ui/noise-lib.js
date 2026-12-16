// Pure helpers for the Noise page: condition text, actions, edge filter
// forms and the dry-run summaries. No DOM here, so tests run them directly.

export const VIEWS = [
  ['insight', 'Insight'], ['filters', 'Ingest filters'], ['suppressions', 'Suppressions'],
  ['baseline', 'Baseline'], ['known-good', 'Known good'], ['edge', 'Edge filters'], ['changes', 'Changes'],
];

export const OPS = ['eq', 'ne', 'contains', 'startswith', 'endswith', 'regex', 'cidr', 'in', 'in_list', 'exists'];
export const ACTIONS = ['aggregate', 'drop', 'sample', 'keep_fields', 'strip_fields', 'pass'];
export const LIST_KINDS = ['host', 'ip', 'domain', 'process', 'user', 'service'];

// One condition per line: `field op value`; `in` and `cidr` take a comma list.
export function parseConditions(text) {
  const conditions = [];
  const lines = String(text || '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  for (const [i, line] of lines.entries()) {
    const m = line.match(/^(\S+)\s+(\S+)(?:\s+(.*))?$/);
    if (!m) return { conditions: [], error: `line ${i + 1}: write field op value` };
    const [, field, op, rest = ''] = m;
    if (!OPS.includes(op)) return { conditions: [], error: `line ${i + 1}: ${op} is not one of ${OPS.join(', ')}` };
    if (op !== 'exists' && op !== 'ne' && op !== 'eq' && !rest.trim()) return { conditions: [], error: `line ${i + 1}: ${op} needs a value` };
    const c = { field, op };
    if (op === 'in' || op === 'cidr') c.values = rest.split(',').map((v) => v.trim()).filter(Boolean);
    else if (op !== 'exists') c.value = rest.trim();
    conditions.push(c);
  }
  return { conditions, error: '' };
}

export const formatConditions = (list) => (list || []).map((c) => {
  const v = c.values && c.values.length ? c.values.join(', ') : (c.value ?? '');
  return `${c.field} ${c.op}${v !== '' ? ' ' + v : ''}`;
}).join('\n');

const words = (s) => String(s || '').split(/[\s,]+/).map((w) => w.trim()).filter(Boolean);

// The action object the API takes, from the editor's fields.
export function actionFrom({ type, every, by, window_secs: windowSecs, fields }) {
  switch (type) {
    case 'sample': return { type, every: Number(every) || 10 };
    case 'aggregate': return { type, by: words(by).length ? words(by) : ['host', 'message'], window_secs: Number(windowSecs) || 900 };
    case 'keep_fields': case 'strip_fields': return { type, fields: words(fields) };
    default: return { type: type || 'drop' };
  }
}

export function actionText(a) {
  if (!a) return '';
  switch (a.type) {
    case 'sample': return `keep 1 in ${a.every}`;
    case 'aggregate': return `one per ${(a.by || []).join(' + ')} per ${fmtSecs(a.window_secs)}`;
    case 'keep_fields': return `keep only ${(a.fields || []).join(', ')}`;
    case 'strip_fields': return `strip ${(a.fields || []).join(', ')}`;
    case 'pass': return 'pass unchanged (protects from later filters)';
    default: return 'drop';
  }
}

export function fmtSecs(s) {
  const n = Number(s) || 0;
  if (n && n % 86400 === 0) return `${n / 86400} d`;
  if (n && n % 3600 === 0) return `${n / 3600} h`;
  if (n && n % 60 === 0) return `${n / 60} min`;
  return `${n} s`;
}

export const pct = (share) => `${((Number(share) || 0) * 100).toFixed(1)}%`;

// What a filter dry run means in one line.
export function filterDryText(d) {
  if (!d) return '';
  const parts = [`${d.matched} of ${d.scanned} stored events match`];
  if (d.dropped) parts.push(`${d.dropped} would not be stored`);
  if (d.aggregated_into) parts.push(`${d.aggregated_into} aggregates would be stored instead`);
  if (d.thinned) parts.push(`${d.thinned} would lose fields`);
  if (d.protected) parts.push(`${d.protected} security events left alone`);
  if (d.truncated) parts.push('the scan stopped at its cap, so these are the newest events only');
  return parts.join('; ') + '.';
}

export function suppressionDryText(d) {
  if (!d) return '';
  return `${d.matched} of ${d.in_scope} alerts of this scope (of ${d.scanned} in the queue) would have been suppressed`
    + (d.incidents ? `; ${d.incidents} incidents held only those.` : '.');
}

// The edge filter form: comma or space lists; ports as numbers.
export function edgeFrom({ skip_kinds: kinds, ignore_hosts: hosts, ignore_nets: nets, ignore_ports: ports, capture_filter: cap }) {
  const portList = words(ports);
  const bad = portList.find((p) => !/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535);
  if (bad) return { error: `${bad} is not a port` };
  return {
    filter: {
      skip_kinds: words(kinds), ignore_hosts: words(hosts), ignore_nets: words(nets),
      ignore_ports: portList.map(Number), capture_filter: String(cap || '').trim(),
    },
    error: '',
  };
}

// The body of a filter save from the editor's values.
export function filterBody(v) {
  const { conditions, error } = parseConditions(v.conditions);
  if (error) return { error };
  if (!conditions.length && !String(v.query || '').trim()) return { error: 'Give a query or at least one condition' };
  if (!String(v.name || '').trim()) return { error: 'Give the filter a name' };
  const body = {
    name: v.name.trim(), reason: String(v.reason || '').trim(),
    match: { query: String(v.query || '').trim(), conditions }, action: actionFrom(v),
  };
  if (v.expires) body.expires = new Date(v.expires).toISOString();
  return { body, error: '' };
}

export function suppressionBody(v) {
  const { conditions, error } = parseConditions(v.conditions);
  if (error) return { error };
  if (!conditions.length) return { error: 'A suppression needs at least one entity or field condition' };
  if (!String(v.rule || '').trim() && !String(v.tag || '').trim()) return { error: 'Scope it to a rule id or a tag' };
  if (!String(v.name || '').trim()) return { error: 'Give the suppression a name' };
  const body = { name: v.name.trim(), rule: String(v.rule || '').trim(), tag: String(v.tag || '').trim(), conditions, reason: String(v.reason || '').trim() };
  if (v.expires) body.expires = new Date(v.expires).toISOString();
  return { body, error: '' };
}

// A stable key of an editor's content: Save stays off until a dry run of this exact content.
export const contentKey = (body) => JSON.stringify(body);

// ---------- learned baseline ----------

// What a baseline group covers, in one line: its entities, then the port
// (network rules) or a note that the summary is matched too.
export function scopeText(scope) {
  if (!scope) return '';
  let t = (scope.entities || []).join(' ');
  if (scope.port) t += ` port ${scope.port}${scope.proto ? '/' + scope.proto : ''}`;
  else if (scope.summary) t += ' (same summary)';
  return t;
}

// How far a group is towards a candidate: hours and days seen against the settings.
export function progressText(evidence, settings) {
  const e = evidence || {};
  const s = settings || {};
  return `${e.hours || 0} hours on ${e.days || 0} day${e.days === 1 ? '' : 's'} (needs ${s.min_hours} on ${s.min_days})`;
}

// The mode in words for the page header: groups with a public address follow
// the lower of mode and public_mode.
const MODE_ORDER = { off: 0, propose: 1, auto: 2 };
const MODE_WORDS = { auto: 'made automatically', propose: 'proposed for approval', off: 'not learned' };
export function modeText(mode, publicMode) {
  if (mode === 'off') return 'Off: nothing is learned; active entries are still guarded.';
  const pub = (MODE_ORDER[publicMode] ?? 1) < MODE_ORDER[mode] ? publicMode : mode;
  return `Internal-only groups: ${MODE_WORDS[mode]}. Groups with a public address or a domain: ${MODE_WORDS[pub] || MODE_WORDS.propose}.`;
}

// The guard's last answer in a few words.
export function guardText(g) {
  if (!g) return 'not checked yet';
  if (!g.passed) return `failed: ${(g.reasons || []).join('; ')}`;
  return (g.warnings || []).length ? `passed, with ${g.warnings.length} check${g.warnings.length > 1 ? 's' : ''} inactive` : 'passed';
}

// Rule eligibility in a word, for the badge.
export const eligibilityLabel = (r) => (r.source === 'blocked' ? 'never' : r.eligible ? (r.opted_in ? 'opted in' : 'eligible') : (r.source === 'override' ? 'opted out' : 'not eligible'));
