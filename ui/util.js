// Small pure helpers shared by every page: escaping, formatting, hash routes.
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => (
  { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Entities arrive as {kind,value} on alerts and as "kind:value" strings on risk lists.
export const entStr = (e) => (typeof e === 'string' ? e : `${e.kind}:${e.value}`);
export const entityHref = (e) => '#/entities/' + encodeURIComponent(entStr(e));
export const incNumber = (n) => 'INC-' + String(n).padStart(4, '0');

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'debug'];
export const STATUSES = ['new', 'triage', 'active', 'contained', 'closed_true_positive', 'closed_false_positive', 'closed_benign'];
export const statusLabel = (s) => String(s || '').replace(/_/g, ' ');
export const isClosed = (s) => String(s).startsWith('closed');

const SEV_CLASS = { critical: 'bad solid', high: 'bad', medium: 'warn', low: 'violet', info: 'unk', debug: 'unk' };
export const sevClass = (s) => SEV_CLASS[s] || 'unk';
export const sevBadge = (s) => `<span class="badge ${sevClass(s)}">${esc(s)}</span>`;
export const sevColor = (s) => ({ critical: 'var(--bad)', high: 'var(--red)', medium: 'var(--warn)', low: 'var(--violet)' }[s] || 'var(--unknown)');

export function statusBadge(s) {
  const cls = isClosed(s) ? 'unk' : s === 'contained' ? 'ok' : s === 'new' ? 'warn' : 'working';
  return `<span class="badge ${cls}">${esc(statusLabel(s))}</span>`;
}

export function fmtNum(n) {
  n = Number(n);
  if (!Number.isFinite(n)) return '-';
  const a = Math.abs(n);
  if (a >= 1e9) return trim(n / 1e9) + 'G';
  if (a >= 1e6) return trim(n / 1e6) + 'M';
  if (a >= 1e4) return trim(n / 1e3) + 'k';
  return Number.isInteger(n) ? String(n) : trim(n);
}
const trim = (x) => String(Math.round(x * 10) / 10);

export function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? String(n) : n.toFixed(n >= 100 ? 0 : 1)) + ' ' + u[i];
}

// Minutes as "2h 05m" or "45m"; used for MTTA, MTTR and SLA gaps.
export function fmtMinutes(m) {
  m = Number(m);
  if (!Number.isFinite(m)) return '-';
  m = Math.round(m);
  if (m < 60) return m + 'm';
  const h = Math.floor(m / 60);
  if (h < 48) return h + 'h ' + String(m % 60).padStart(2, '0') + 'm';
  return Math.floor(h / 24) + 'd ' + (h % 24) + 'h';
}

export function fmtTime(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return '-';
  return d.toISOString().slice(0, 19).replace('T', ' ');
}

export function ago(iso, now = Date.now()) {
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  if (!Number.isFinite(s)) return '-';
  const a = Math.abs(s);
  const t = a < 90 ? a + 's' : a < 5400 ? Math.round(a / 60) + 'm' : a < 172800 ? Math.round(a / 3600) + 'h' : Math.round(a / 86400) + 'd';
  return s >= 0 ? t + ' ago' : 'in ' + t;
}

// SLA text: "due in 2h" or "1h 10m overdue".
export function dueText(iso, now = Date.now()) {
  const m = (new Date(iso).getTime() - now) / 60000;
  if (!Number.isFinite(m)) return '-';
  return m >= 0 ? 'due in ' + fmtMinutes(m) : fmtMinutes(-m) + ' overdue';
}

export const debounce = (fn, ms = 250) => {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
};

// "#/incidents/abc?x=1" -> {parts:['incidents','abc'], query:{x:'1'}}
export function parseHash(hash) {
  const h = String(hash || '').replace(/^#\/?/, '');
  const [path, q = ''] = h.split('?');
  const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
  return { parts, query: Object.fromEntries(new URLSearchParams(q)) };
}

export function buildHash(parts, query = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== null && v !== '') p.set(k, v);
  const s = p.toString();
  return '#/' + parts.map(encodeURIComponent).join('/') + (s ? '?' + s : '');
}

export const searchHref = (query, from = '-24h', to = 'now') => buildHash(['search'], { q: query, from, to });

// A value with spaces or operators needs quotes inside a query.
export function quoteValue(v) {
  v = String(v);
  return /^[\w.:@\/*-]+$/.test(v) ? v : '"' + v.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

// Click-to-filter: append field=value unless already present.
export function addFilter(query, field, value) {
  const term = `${field}=${quoteValue(value)}`;
  const q = String(query || '').trim();
  if (!q) return term;
  const i = q.indexOf('|');
  const head = (i < 0 ? q : q.slice(0, i)).trim();
  if (head.split(/\s+/).includes(term)) return q;
  return (head ? head + ' ' : '') + term + (i < 0 ? '' : ' ' + q.slice(i));
}

// Event ids as an OR query, so "show the events" works through the plain search page.
export const eventsQuery = (ids) => (ids || []).slice(0, 20).map((i) => `id=${i}`).join(' OR ');

// Keep Search events in Entities and Incidents aligned with the timeline's
// entity_query in secops-server/src/api/entities.rs.
export function entityQuery(s) {
  const [kind, ...rest] = String(s).split(':');
  const value = rest.join(':');
  const term = /^[\w.-]+$/.test(value) ? value : JSON.stringify(value);
  let fields = [kind];
  if (kind === 'ip') fields = ['src_ip', 'dst_ip'];
  if (kind === 'domain') fields = ['domain', 'dns.query', 'dns.question.name', 'url.domain', 'http.host', 'tls.client.server_name'];
  if (kind === 'hash') fields = ['hash', 'file.sha256', 'file.md5'];
  return fields.map(field => `${field}=${term}`).join(' OR ');
}
