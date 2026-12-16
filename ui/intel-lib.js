// Pure helpers for the threat intel pages (no DOM, so node:test can pin them):
// scores and evidence, ATT&CK cell classes, text forms of hunt conditions and
// package lists, feed schedule text, vulnerability ordering and safe Markdown.
import { esc, ago, buildHash } from './util.js';

const ROLE_RANK = { viewer: 0, analyst: 1, admin: 2 };
export const roleAtLeast = (role, min) => (ROLE_RANK[role] ?? -1) >= (ROLE_RANK[min] ?? 99);

// ---- scores and evidence ----

export const fmtPoints = (n) => { n = Number(n) || 0; return (n > 0 ? '+' : '') + n; };
export const evidenceTotal = (ev) => (ev || []).reduce((s, e) => s + (Number(e.points) || 0), 0);

// Biggest effect first, so the reason for a score reads top down.
export function evidenceRows(ev) {
  return (ev || []).map((e) => ({ rule: String(e.rule ?? ''), points: Number(e.points) || 0, detail: String(e.detail ?? ''), text: fmtPoints(e.points) }))
    .sort((a, b) => Math.abs(b.points) - Math.abs(a.points) || a.rule.localeCompare(b.rule));
}

export const SCORE_HIGH = 70;
export const SCORE_MEDIUM = 40;
export const SCORE_LOW = 20;
export const scoreClass = (s) => { s = Number(s) || 0; return s >= SCORE_HIGH ? 'bad' : s >= SCORE_MEDIUM ? 'warn' : s >= SCORE_LOW ? 'working' : 'unk'; };
export const scoreLabel = (s) => { s = Number(s) || 0; return s >= SCORE_HIGH ? 'high' : s >= SCORE_MEDIUM ? 'medium' : s >= SCORE_LOW ? 'low' : 'minimal'; };

const STATUS_TEXT = { active: 'active', below_floor: 'below floor', expired: 'expired', warninglisted: 'warninglisted' };
export const warninglistReason = (wl) => (wl ? `${wl.list}: ${wl.entry}` : '');
export function statusLabel(status, wl) {
  const base = STATUS_TEXT[status] || String(status || 'unknown').replace(/_/g, ' ');
  return status === 'warninglisted' && wl ? `${base} (${warninglistReason(wl)})` : base;
}
export const statusClass = (status) => ({ active: 'ok', warninglisted: 'violet', below_floor: 'unk', expired: 'unk' }[status] || 'unk');

const RELIABILITY = { A: 'completely reliable', B: 'usually reliable', C: 'fairly reliable', D: 'not usually reliable', E: 'unreliable', F: 'cannot be judged' };
export const reliabilityLabel = (r) => (RELIABILITY[r] ? `${r} (${RELIABILITY[r]})` : String(r || '-'));

export function sightingsText(s) {
  if (!s || !s.total) return '0';
  return `${s.total} (${s.true_positive || 0} true, ${s.false_positive || 0} false)`;
}

const VERDICTS = { true_positive: 'true positive', false_positive: 'false positive' };
export const verdictLabel = (v) => VERDICTS[v] || 'unmarked';
export const verdictClass = (v) => (v === 'true_positive' ? 'bad' : v === 'false_positive' ? 'ok' : 'unk');

export const indicatorRef = (i) => `${i.type}:${i.value}`;

// ---- ATT&CK matrix ----

// Four states the matrix has to tell apart; the class names are styled in app.css.
export function matrixCellClass(usedBy, covered) {
  const used = Number(usedBy) > 0;
  if (used && covered) return 'uc-both';
  if (used) return 'uc-gap';
  if (covered) return 'uc-cov';
  return 'uc-none';
}
export const MATRIX_LEGEND = [
  ['uc-both', 'used and covered'],
  ['uc-gap', 'used, not covered'],
  ['uc-cov', 'covered only'],
  ['uc-none', 'neither'],
];
export function matrixFilter(filter, usedBy, covered) {
  if (filter === 'used') return Number(usedBy) > 0;
  if (filter === 'gap') return Number(usedBy) > 0 && !covered;
  return true;
}
export function coverageText(cov) {
  if (!cov || !cov.total) return 'no techniques';
  return `${cov.covered} of ${cov.total} techniques covered (${Math.round(Number(cov.percent) || 0)}%)`;
}
export function attackStatsText(stats) {
  if (!stats) return '';
  const gaps = Math.max(0, (stats.used || 0) - (stats.used_covered || 0));
  return `${stats.techniques} techniques, ${stats.used} used by actors or malware, ${stats.covered} covered, ${gaps} used without a rule`;
}

// ---- hunt conditions and packages as text ----

export const HUNT_OPS = ['eq', 'ne', 'contains', 'startswith', 'endswith', 'regex', 'cidr'];
const OP_ALIASES = { '=': 'eq', '==': 'eq', '!=': 'ne', '~': 'regex' };

export const conditionsToText = (conds) => (conds || []).map((c) => `${c.field} ${c.op} ${c.value}`).join('\n');

// One condition per line: field op value (the value may hold spaces). Blank lines and # comments are skipped.
export function textToConditions(text) {
  const conditions = [];
  const errors = [];
  String(text || '').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = /^(\S+)\s+(\S+)\s+([\s\S]+)$/.exec(line);
    if (!m) { errors.push(`line ${i + 1}: expected "field op value"`); return; }
    const op = OP_ALIASES[m[2]] || m[2].toLowerCase();
    if (!HUNT_OPS.includes(op)) { errors.push(`line ${i + 1}: unknown operator ${m[2]}`); return; }
    conditions.push({ field: m[1], op, value: m[3] });
  });
  return { conditions, errors };
}

// "name version" per line, as `pacman -Q` and `dpkg-query -W` print them.
export function parsePackages(text) {
  const packages = [];
  const errors = [];
  String(text || '').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) return;
    const t = line.split(/\s+/);
    if (t.length !== 2) { errors.push(`line ${i + 1}: expected "name version"`); return; }
    packages.push([t[0], t[1]]);
  });
  return { packages, errors };
}

export const splitList = (text) => String(text || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
export const splitLines = (text) => String(text || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);

// ---- feeds ----

export function scheduleText(secs) {
  const s = Number(secs);
  if (!Number.isFinite(s) || s <= 0) return 'manual only';
  if (s === 3600) return 'hourly';
  if (s === 86400) return 'daily';
  if (s % 86400 === 0) return `every ${s / 86400}d`;
  if (s % 3600 === 0) return `every ${s / 3600}h`;
  if (s % 60 === 0) return `every ${s / 60}m`;
  return `every ${s}s`;
}
export function nextRunText(feed, now = Date.now()) {
  if (!feed || !feed.enabled) return 'disabled';
  if (!feed.next_run) return 'not scheduled';
  return new Date(feed.next_run).getTime() <= now ? 'due' : ago(feed.next_run, now);
}
export function feedStatus(feed) {
  const s = feed && feed.last_status;
  if (s === 'ok') return { label: 'ok', cls: 'ok' };
  if (s === 'not_modified') return { label: 'not modified', cls: 'unk' };
  if (s === 'error') return { label: 'error', cls: 'bad' };
  return { label: 'never run', cls: 'unk' };
}
export function countsText(c) {
  if (!c) return '-';
  let t = `${c.added || 0} added, ${c.updated || 0} updated, ${c.skipped || 0} skipped`;
  if (c.objects) t += `, ${c.objects} objects`;
  if (c.vulns) t += `, ${c.vulns} vulns`;
  return t;
}

// ---- vulnerabilities ----

const SEV_RANK = { critical: 0, high: 1, medium: 2, moderate: 2, low: 3 };
// Actively exploited first (soonest due date on top), then by severity, then by name.
export function sortVulnHits(hits) {
  return (hits || []).map((h, i) => [h, i]).sort(([a, i], [b, j]) => {
    if (!!a.kev !== !!b.kev) return a.kev ? -1 : 1;
    if (a.kev && a.kev_due !== b.kev_due) return String(a.kev_due || '9').localeCompare(String(b.kev_due || '9'));
    const ra = SEV_RANK[String(a.severity).toLowerCase()] ?? 9;
    const rb = SEV_RANK[String(b.severity).toLowerCase()] ?? 9;
    return ra - rb || String(a.package).localeCompare(String(b.package)) || i - j;
  }).map(([h]) => h);
}

// ---- reports ----

export const TLP_LEVELS = ['clear', 'green', 'amber', 'amber+strict', 'red'];
export const tlpLabel = (t) => 'TLP:' + String(t || 'clear').toUpperCase();
export const tlpClass = (t) => ({ clear: 'unk', green: 'ok', amber: 'warn', 'amber+strict': 'warn solid', red: 'bad solid' }[String(t || '').toLowerCase()] || 'unk');

const inlineMd = (escaped) => escaped.split(/(`[^`]+`)/).map((part, i) => (i % 2
  ? `<code>${part.slice(1, -1)}</code>`
  : part.replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>'))).join('');

// Headings, lists, fenced code and paragraphs. Every character of the source is
// escaped before any tag is added, and no link or image syntax is honoured.
export function renderMarkdown(src) {
  const lines = String(src ?? '').replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  let para = [];
  let list = null;
  let code = null;
  const flushPara = () => { if (para.length) { out.push(`<p>${inlineMd(esc(para.join(' ')))}</p>`); para = []; } };
  const flushList = () => { if (list) { out.push(`<${list.tag}>${list.items.join('')}</${list.tag}>`); list = null; } };
  for (const raw of lines) {
    if (code) {
      if (/^\s*```/.test(raw)) { out.push(`<pre><code>${esc(code.join('\n'))}</code></pre>`); code = null; } else code.push(raw);
      continue;
    }
    if (/^\s*```/.test(raw)) { flushPara(); flushList(); code = []; continue; }
    const line = raw.trimEnd();
    if (!line.trim()) { flushPara(); flushList(); continue; }
    let m = /^(#{1,6})\s+(.*)$/.exec(line);
    if (m) { flushPara(); flushList(); const h = Math.min(m[1].length + 2, 6); out.push(`<h${h}>${inlineMd(esc(m[2]))}</h${h}>`); continue; }
    m = /^\s*(?:([-*])|(\d+)[.)])\s+(.*)$/.exec(line);
    if (m) {
      flushPara();
      const tag = m[1] ? 'ul' : 'ol';
      if (!list || list.tag !== tag) { flushList(); list = { tag, items: [] }; }
      list.items.push(`<li>${inlineMd(esc(m[3]))}</li>`);
      continue;
    }
    flushList();
    para.push(line.trim());
  }
  if (code) out.push(`<pre><code>${esc(code.join('\n'))}</code></pre>`);
  flushPara(); flushList();
  return out.join('');
}

// ---- graph nodes ----

const KINDS = new Set(['intrusion-set', 'threat-actor', 'malware', 'tool', 'attack-pattern', 'report', 'campaign', 'vulnerability', 'identity', 'indicator']);
// A STIX object carries its kind in the id prefix; an indicator node is "<type>:<value>".
export function nodeKind(n) {
  const t = String((n && n.type) || '');
  if (KINDS.has(t)) return t;
  const id = String((n && n.id) || '');
  const pre = id.split('--')[0];
  if (id.includes('--') && KINDS.has(pre)) return pre;
  if (!id.includes('--') && /^[a-z0-9]+:/.test(id)) return 'indicator';
  return t || 'object';
}
export const kindLabel = (k) => ({ 'intrusion-set': 'actor', 'threat-actor': 'actor', 'attack-pattern': 'technique' }[k] || k);

// Where a node's own page is: actors and malware have profiles, reports have a view.
export function nodeHref(n) {
  const k = nodeKind(n);
  if (k === 'intrusion-set' || k === 'threat-actor') return buildHash(['intel'], { tab: 'actors', kind: 'actors', id: n.id });
  if (k === 'malware' || k === 'tool') return buildHash(['intel'], { tab: 'actors', kind: 'malware', id: n.id });
  if (k === 'report') return buildHash(['intel'], { tab: 'reports', id: n.id });
  if (k === 'indicator') return buildHash(['intel'], { tab: 'indicators', q: String(n.id).slice(String(n.id).indexOf(':') + 1) });
  return buildHash(['intel'], { tab: 'graph', id: n.id });
}

export const shortLabel = (s, n = 22) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '...' : s; };

// Entity kinds the enrichment panel can look up.
export const ENRICHABLE = ['ip', 'domain', 'hash', 'url'];
export const enrichable = (kind) => ENRICHABLE.includes(kind);
