// Query bar helpers: tokenizer, syntax highlighting and the error underline.
// All pure so they can be tested without a browser.
import { esc } from './util.js';

export const COMMANDS = new Set(['where', 'stats', 'timechart', 'sort', 'head', 'tail', 'table', 'fields', 'rename', 'eval', 'dedup', 'top', 'rare', 'lookup']);
const KEYWORDS = new Set(['AND', 'OR', 'NOT']);
const STAGE_WORDS = new Set(['as', 'by']);

// The server reports error offsets in UTF-8 bytes; JS strings index in UTF-16.
export function byteToCharIndex(str, byteOffset) {
  const enc = new TextEncoder();
  let bytes = 0;
  let i = 0;
  for (const ch of str) {
    if (bytes >= byteOffset) return i;
    bytes += enc.encode(ch).length;
    i += ch.length;
  }
  return str.length;
}

const OPS = ['!=', '>=', '<=', '=', '>', '<'];
const isDelim = (c) => /[\s|(),"=<>!]/.test(c);

export function tokenize(q) {
  const toks = [];
  let i = 0;
  let afterPipe = false;
  let stageStart = true; // first word of the query is part of the search stage, not a command
  const push = (type, start, end) => toks.push({ type, start, end, text: q.slice(start, end) });
  while (i < q.length) {
    const c = q[i];
    if (/\s/.test(c)) {
      let j = i;
      while (j < q.length && /\s/.test(q[j])) j++;
      push('ws', i, j); i = j; continue;
    }
    if (c === '|') { push('pipe', i, i + 1); i++; afterPipe = true; stageStart = false; continue; }
    if (c === '(' || c === ')' || c === ',') { push('punct', i, i + 1); i++; continue; }
    if (c === '"') {
      let j = i + 1;
      while (j < q.length && q[j] !== '"') j += q[j] === '\\' ? 2 : 1;
      j = Math.min(j + 1, q.length);
      push('string', i, j); i = j; continue;
    }
    const op = OPS.find((o) => q.startsWith(o, i));
    if (op) { push('op', i, i + op.length); i += op.length; continue; }
    let j = i;
    while (j < q.length && !isDelim(q[j])) j++;
    if (j === i) j = i + 1; // a lone "!" or similar: keep moving
    const word = q.slice(i, j);
    const prev = toks[toks.length - 1];
    let type = 'word';
    if (afterPipe && COMMANDS.has(word)) type = 'command';
    else if (KEYWORDS.has(word)) type = 'keyword';
    else if (!stageStart && STAGE_WORDS.has(word)) type = 'keyword';
    else if (OPS.some((o) => q.startsWith(o, j))) type = 'field';
    else if (prev && prev.type === 'op') type = /^-?\d+(\.\d+)?$/.test(word) ? 'number' : 'value';
    else if (q[j] === '(') type = 'func';
    else if (/^-?\d+(\.\d+)?$/.test(word)) type = 'number';
    afterPipe = false;
    push(type, i, j); i = j;
  }
  return toks;
}

// Returns {start,end} in characters for the error underline, or null.
export function errorRange(q, atByte) {
  if (atByte === undefined || atByte === null || !q) return null;
  const at = Math.min(byteToCharIndex(q, atByte), q.length);
  const toks = tokenize(q);
  const t = toks.find((x) => x.start <= at && at < x.end);
  if (t && t.type !== 'ws') return { start: t.start, end: t.end };
  if (at >= q.length) {
    const last = [...toks].reverse().find((x) => x.type !== 'ws');
    return last ? { start: last.start, end: last.end } : null;
  }
  return { start: at, end: at + 1 };
}

// Highlighted HTML for the layer behind the textarea. The text content is
// identical to q, so the caret lines up; an extra newline keeps the height equal.
export function highlight(q, atByte) {
  const err = errorRange(q, atByte);
  const out = [];
  for (const t of tokenize(q)) {
    const cls = t.type === 'ws' ? '' : 'tk-' + t.type;
    const cut = [t.start];
    if (err) for (const p of [err.start, err.end]) if (p > t.start && p < t.end) cut.push(p);
    cut.push(t.end);
    for (let k = 0; k < cut.length - 1; k++) {
      const a = cut[k];
      const b = cut[k + 1];
      const inErr = err && a >= err.start && b <= err.end;
      const c = [cls, inErr ? 'tk-err' : ''].filter(Boolean).join(' ');
      const text = esc(q.slice(a, b));
      out.push(c ? `<span class="${c}">${text}</span>` : text);
    }
  }
  return out.join('') + '\n';
}

// Time presets for the picker; custom uses explicit from/to.
export const PRESETS = [
  { id: '-15m', label: '15m' },
  { id: '-1h', label: '1h' },
  { id: '-24h', label: '24h' },
  { id: '-7d', label: '7d' },
  { id: '-30d', label: '30d' },
];

export function presetSeconds(id) {
  const m = /^-(\d+)([smhd])$/.exec(id || '');
  if (!m) return null;
  return Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2]];
}
