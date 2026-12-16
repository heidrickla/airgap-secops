// Pure helpers for the Hunt page: no DOM and no fetch, so node tests cover them.
import { esc } from './util.js';

const RUN_STATE = { queued: 'unk', sent: 'working', done: 'ok', failed: 'bad', expired: 'warn', skipped: 'unk', running: 'working' };
export const runStateClass = (s) => RUN_STATE[s] || 'unk';
export const runStateBadge = (s) => `<span class="badge ${runStateClass(s)}">${esc(s)}</span>`;

// The table a query reads, from its FROM clause, or '' before one is typed.
export function tableOf(query) {
  const m = /\bfrom\s+([a-z_]+)/i.exec(String(query || '').replace(/--[^\n]*/g, ' '));
  return m ? m[1].toLowerCase() : '';
}

// The word being typed at the caret, for column hints.
export function wordAt(text, caret) {
  const before = String(text || '').slice(0, caret);
  const m = /[a-z_]*$/i.exec(before);
  return m ? m[0].toLowerCase() : '';
}

// Column names of a table that start with what is typed, then the rest that contain it.
export function suggest(schema, table, typed) {
  const t = (schema?.tables || []).find((x) => x.name === table);
  const cols = t ? t.columns.map((c) => c.name) : (schema?.tables || []).map((x) => x.name);
  if (!typed) return cols;
  return [...cols.filter((c) => c.startsWith(typed)), ...cols.filter((c) => !c.startsWith(typed) && c.includes(typed))];
}

// The query with the part at byte offset `at` marked, for a parse error.
export function markError(query, at) {
  const s = String(query || '');
  const bytes = new TextEncoder().encode(s);
  const head = new TextDecoder().decode(bytes.slice(0, Math.max(0, Math.min(at ?? 0, bytes.length))));
  const rest = s.slice(head.length);
  const m = /^(\s*)(\S*)/.exec(rest);
  const bad = m[2] || ' ';
  return `${esc(head)}${esc(m[1])}<span class="tk-err">${esc(bad)}</span>${esc(rest.slice(m[1].length + m[2].length))}`;
}

// Target sets as the API takes them, from the picker's choice.
export function buildTargets(mode, agents = [], tags = []) {
  if (mode === 'all') return { all: true };
  if (mode === 'tags') return { tags: [...new Set(tags)] };
  return { agents: [...new Set(agents)] };
}

export function targetsText(t, hostOf = (id) => id) {
  if (!t) return '';
  if (t.all) return 'all agents';
  const parts = [];
  if (t.agents?.length) parts.push(t.agents.map(hostOf).join(', '));
  if (t.tags?.length) parts.push('tags ' + t.tags.join(', '));
  return parts.join('; ') || 'nobody';
}

export function progressText(p) {
  if (!p) return '';
  const bits = [`${p.done} of ${p.agents} answered`];
  if (p.pending) bits.push(`${p.pending} waiting`);
  if (p.failed) bits.push(`${p.failed} failed`);
  if (p.skipped) bits.push(`${p.skipped} skipped by policy`);
  bits.push(`${p.rows} row${p.rows === 1 ? '' : 's'}`);
  return bits.join(', ');
}

export const progressPct = (p) => (p && p.agents ? Math.round(((p.agents - p.pending) / p.agents) * 100) : 0);

export function fmtMs(ms) {
  if (ms === null || ms === undefined) return '';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`;
}

// A cell as text: null shows empty, booleans as yes and no.
export function cellText(v) {
  if (v === null || v === undefined) return '';
  if (v === true) return 'yes';
  if (v === false) return 'no';
  return String(v);
}

// A row (object) as one line, for diff history and alert previews.
export function rowLine(row, skip = ['agent', 'agent_id']) {
  return Object.entries(row || {}).filter(([k, v]) => !skip.includes(k) && v !== null && v !== '').map(([k, v]) => `${k}=${cellText(v)}`).join(' ');
}

// The CSV export link for what the grid shows.
export function csvHref(runId, { agent = '', q = '' } = {}) {
  const p = new URLSearchParams();
  if (agent) p.set('agent', agent);
  if (q) p.set('q', q);
  const s = p.toString();
  return `/api/hunts/runs/${encodeURIComponent(runId)}/csv${s ? '?' + s : ''}`;
}

export function intervalText(min) {
  if (min % 1440 === 0) return `every ${min / 1440} day${min === 1440 ? '' : 's'}`;
  if (min % 60 === 0) return `every ${min / 60} hour${min === 60 ? '' : 's'}`;
  return `every ${min} minutes`;
}

// Tags typed as text: lower case, split on commas and spaces, no repeats.
export const parseTags = (s) => [...new Set(String(s || '').toLowerCase().split(/[\s,]+/).filter(Boolean))];
