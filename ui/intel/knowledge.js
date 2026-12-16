// Graph tab: find an object, draw its neighbours (depth 1 to 3) and find the shortest path between two objects.
// The page state lives in the hash (id, depth, from, to), so a click on a node is a link and Back works.
import { api, qs } from '../api.js';
import { esc } from '../util.js';
import { card, tableHTML, errorBanner, on, $ } from '../ui.js';
import { layoutGraph, diamond } from '../graph.js';
import { nodeKind, kindLabel, nodeHref, shortLabel } from '../intel-lib.js';
import { tabHref, kv } from './common.js';

const W = 760;
const H = 440;
const OBJECT_TYPES = ['intrusion-set', 'threat-actor', 'malware', 'tool', 'attack-pattern', 'report', 'campaign', 'vulnerability'];

function shapeFor(kind, x, y, r) {
  if (kind === 'intrusion-set' || kind === 'threat-actor') return `<path class="shape" d="${diamond(x, y, r + 3)}"/>`;
  if (kind === 'malware' || kind === 'tool') return `<rect class="shape" x="${x - r}" y="${y - r}" width="${2 * r}" height="${2 * r}" rx="3"/>`;
  return `<circle class="shape" cx="${x}" cy="${y}" r="${r}"/>`;
}

export function graphSVG(g, center) {
  const pos = layoutGraph(g.nodes, g.edges, { width: W, height: H, padX: 90, padY: 40 });
  const labelled = g.nodes.length <= 14;
  const edges = g.edges.map((e) => {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) return '';
    const mid = labelled ? `<text class="gedge-l" x="${(a.x + b.x) / 2}" y="${(a.y + b.y) / 2 - 3}">${esc(e.rel)}</text>` : '';
    return `<line class="gedge" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"><title>${esc(e.rel)}</title></line>${mid}`;
  }).join('');
  const nodes = g.nodes.map((n) => {
    const p = pos.get(n.id);
    const kind = nodeKind(n);
    const r = n.id === center ? 11 : 8;
    return `<g class="gnode k-${esc(kind)}${n.id === center ? ' sel' : ''}" data-node="${esc(n.id)}" tabindex="0" role="button" aria-label="${esc(kindLabel(kind))} ${esc(n.label)}"><title>${esc(kindLabel(kind))}: ${esc(n.label)}</title>${shapeFor(kind, p.x, p.y, r)}<text x="${p.x}" y="${p.y + r + 13}">${esc(shortLabel(n.label))}</text></g>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Knowledge graph">${edges}${nodes}</svg>`;
}

const legend = (g) => `<div class="legend inline small">${[...new Set(g.nodes.map(nodeKind))].map((k) => `<div><span class="sw k-${esc(k)}"></span> ${esc(kindLabel(k))}</div>`).join('')}</div>`;

function nodePanel(n) {
  if (!n) return '';
  const kind = nodeKind(n);
  return `<div id="gpanel" style="margin-top:var(--sp-3)">${kv([['Selected', `<span class="wrap-any">${esc(n.label)}</span>`], ['Kind', esc(kindLabel(kind))], ['Id', `<span class="wrap-any">${esc(n.id)}</span>`], ['External id', esc(n.external_id || '-')]])}
    <div class="btns" style="margin-top:var(--sp-3)"><a class="btn" href="${esc(nodeHref(n))}">Open its page</a><button class="ghost" data-pick="pfrom" data-id="${esc(n.id)}">Use as path start</button><button class="ghost" data-pick="pto" data-id="${esc(n.id)}">Use as path end</button></div></div>`;
}

export async function render(ctx, root) {
  const q = ctx.route.query;
  const depth = Math.min(3, Math.max(1, Number(q.depth) || 1));
  const go = (extra) => { location.hash = tabHref('graph', { id: q.id, depth: depth > 1 ? depth : undefined, from: q.from, to: q.to, max: q.max, ...extra }); };
  root.innerHTML = `
    ${card('Find an object', `<form id="find" class="toolbar"><label class="field grow">Name, alias or id (an indicator is type:value, e.g. ip:203.0.113.7)<input id="fq" placeholder="APT, ExampleRAT, T1110" value=""></label>
        <label class="field">Type<select id="ftype"><option value="">any</option>${OBJECT_TYPES.map((t) => `<option>${t}</option>`).join('')}</select></label>
        <button class="primary" type="submit">Search</button></form><div id="found" style="margin-top:var(--sp-3)"></div>`, { cls: 's12' })}
    <div id="nbr" class="s12" hidden></div>
    ${card('Path finder', `<form id="path" class="toolbar"><label class="field grow">From (object id)<input id="pfrom" value="${esc(q.from || '')}" required></label><label class="field grow">To (object id)<input id="pto" value="${esc(q.to || '')}" required></label>
        <label class="field">Max hops<input id="pmax" type="number" min="1" max="12" value="${esc(q.max || 6)}"></label><button class="primary" type="submit">Find the path</button></form><div id="pres" style="margin-top:var(--sp-3)"></div>`, { cls: 's12' })}`;

  let selected = null;
  let nodeSet = new Map();
  const remember = (g) => { for (const n of g.nodes) nodeSet.set(n.id, n); };

  $('#find', root).onsubmit = async (e) => {
    e.preventDefault();
    const term = $('#fq', root).value.trim();
    const box = $('#found', root);
    try {
      const list = await api.get('/api/intel/graph/objects' + qs({ q: term, type: $('#ftype', root).value, limit: 30 }));
      const direct = /^[a-z0-9]+:\S+/.test(term) ? [{ id: term, name: term, type: 'indicator', external_id: '', source: 'typed' }] : [];
      box.innerHTML = tableHTML({
        head: ['Name', 'Kind', 'External id', 'Source', ''],
        empty: 'No object matches.',
        rows: [...direct, ...list].map((o) => [
          `<span class="wrap-any">${esc(o.name)}</span>`, `<span class="badge violet">${esc(kindLabel(nodeKind(o)))}</span>`, { h: esc(o.external_id || ''), c: 'm' }, esc(o.source || ''),
          `<div class="btns"><button class="ghost" data-center="${esc(o.id)}">Neighbours</button><button class="ghost" data-pick="pfrom" data-id="${esc(o.id)}">From</button><button class="ghost" data-pick="pto" data-id="${esc(o.id)}">To</button></div>`,
        ]),
      });
    } catch (err) { box.innerHTML = errorBanner(err.message); }
  };
  on(root, 'click', '[data-center]', (ev, b) => go({ id: b.dataset.center }));
  on(root, 'click', '[data-pick]', (ev, b) => { $('#' + b.dataset.pick, root).value = b.dataset.id; $('#' + b.dataset.pick, root).focus(); });
  const recentre = (ev, g) => go({ id: g.dataset.node });
  on(root, 'click', '.gnode', recentre);
  on(root, 'keydown', '.gnode', (ev, g) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); recentre(ev, g); } });
  on(root, 'change', '#depth', (ev, s) => go({ depth: s.value }));
  $('#path', root).onsubmit = (e) => { e.preventDefault(); go({ from: $('#pfrom', root).value.trim(), to: $('#pto', root).value.trim(), max: $('#pmax', root).value }); };

  if (q.id) {
    const box = $('#nbr', root);
    box.hidden = false;
    try {
      const g = await api.get('/api/intel/graph/neighbors' + qs({ id: q.id, depth }));
      remember(g);
      selected = nodeSet.get(q.id) || { id: q.id, label: q.id, type: '' };
      box.innerHTML = card('Neighbours', `<div class="toolbar"><label class="field">Depth<select id="depth">${[1, 2, 3].map((d) => `<option${d === depth ? ' selected' : ''}>${d}</option>`).join('')}</select></label>${legend(g)}</div>
          ${g.nodes.length ? `<div class="graph-box" style="margin-top:var(--sp-3)">${graphSVG(g, q.id)}</div>` : '<p class="empty">Nothing in the graph is linked to this object.</p>'}
          ${nodePanel(selected)}<p class="faint small">Click a node to centre the graph on it.</p>`, { right: `${g.nodes.length} nodes, ${g.edges.length} edges` });
    } catch (err) { box.innerHTML = errorBanner(err.message); }
  }
  if (q.from && q.to) {
    const box = $('#pres', root);
    try {
      const g = await api.get('/api/intel/graph/path' + qs({ from: q.from, to: q.to, max: q.max }));
      box.innerHTML = g.nodes.length
        ? `<p class="small">${esc(g.nodes.length - 1)} hop${g.nodes.length === 2 ? '' : 's'} from ${esc((g.nodes.find((n) => n.id === q.from) || { label: q.from }).label)} to ${esc((g.nodes.find((n) => n.id === q.to) || { label: q.to }).label)}.</p><div class="graph-box">${graphSVG(g, '')}</div>`
        : '<p class="empty">No path within that many hops.</p>';
    } catch (err) { box.innerHTML = errorBanner(err.message); }
  }
}
