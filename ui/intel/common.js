// Markup shared by the intel tabs and the entity page: score buttons with their
// evidence popover, linked-object lists, key/value blocks and tab links.
import { esc, fmtTime, ago, buildHash } from '../util.js';
import { tableHTML } from '../ui.js';
import {
  scoreClass, scoreLabel, evidenceRows, evidenceTotal, fmtPoints, statusLabel, statusClass,
  warninglistReason, reliabilityLabel, nodeHref, nodeKind, kindLabel,
} from '../intel-lib.js';

// The default tab keeps the plain #/intel address.
export const tabHref = (tab, extra = {}) => buildHash(['intel'], { tab: tab === 'indicators' ? undefined : tab, ...extra });
export const indicatorHref = (id) => buildHash(['intel'], { id });

export const loading = '<p class="empty">Loading...</p>';
export const none = '<span class="faint">none</span>';

export function kv(pairs) {
  return `<div class="kv">${pairs.map(([k, v]) => `<span>${esc(k)}</span><b>${v}</b>`).join('')}</div>`;
}

export function evidenceTable(ev) {
  const rows = evidenceRows(ev);
  if (!rows.length) return '<p class="empty">No evidence recorded.</p>';
  return tableHTML({
    head: ['Rule', 'Points', 'Detail'],
    rows: [
      ...rows.map((r) => [{ h: esc(r.rule), c: 'm' }, { h: `<span class="${r.points < 0 ? 't-bad' : 't-ok'}">${esc(r.text)}</span>`, c: 'n' }, { h: esc(r.detail), c: 'wrap-any' }]),
      [{ h: '<b>Total</b>' }, { h: `<b>${esc(fmtPoints(evidenceTotal(ev)))}</b>`, c: 'n' }, { h: '<span class="faint small">the score is this sum held between 0 and 99</span>' }],
    ],
  });
}

// A native popover: no script, light dismiss, and it is not clipped by the scrolling table.
export function scoreCell(ind, uid) {
  const id = `ev-${uid}`;
  return `<button type="button" class="score-btn ${scoreClass(ind.score)}" popovertarget="${esc(id)}" aria-label="Score ${esc(ind.score)}, ${scoreLabel(ind.score)}. Show the evidence">${esc(ind.score)}</button>`
    + `<div popover id="${esc(id)}" class="evpop"><h4>Score ${esc(ind.score)}: ${scoreLabel(ind.score)}</h4>${evidenceTable(ind.evidence)}</div>`;
}

export const statusBadge = (ind) => `<span class="badge ${statusClass(ind.status)}">${esc(String(ind.status || 'unknown').replace(/_/g, ' '))}</span>`;
export const statusDetail = (ind) => (ind.status === 'warninglisted' && ind.warninglist ? `<div class="faint small wrap-any">${esc(warninglistReason(ind.warninglist))}</div>` : '');
export { statusLabel };

export const sourceBadges = (ind) => (ind.sources && ind.sources.length
  ? ind.sources.map((s) => `<span class="badge unk" title="${esc(reliabilityLabel(s.reliability))}, confidence ${esc(s.confidence)}, seen ${esc(s.count)} time${s.count === 1 ? '' : 's'}">${esc(s.source)} ${esc(s.reliability)}</span>`).join(' ')
  : `<span class="badge unk">${esc(ind.source || '-')}</span>`);

export function sourcesTable(sources) {
  return tableHTML({
    head: ['Source', 'Reliability', 'Confidence', 'First seen', 'Last seen', 'Seen'],
    empty: 'No sources recorded.',
    rows: (sources || []).map((s) => [esc(s.source), esc(reliabilityLabel(s.reliability)), { h: esc(s.confidence), c: 'n' }, { h: esc(fmtTime(s.first_seen)), c: 'm' }, { h: esc(ago(s.last_seen)), c: 'm' }, { h: esc(s.count), c: 'n' }]),
  });
}

// Graph nodes as links to their own page; "none" when there are no nodes.
export function nodeLinks(nodes) {
  if (!nodes || !nodes.length) return none;
  return nodes.map((n) => `<a class="badge violet" href="${esc(nodeHref(n))}" title="${esc(kindLabel(nodeKind(n)))} ${esc(n.external_id || '')}">${esc(n.label || n.name || n.id)}</a>`).join(' ');
}

export const tagBadges = (tags) => ((tags && tags.length) ? tags.map((t) => `<span class="badge unk">${esc(t)}</span>`).join(' ') : none);
