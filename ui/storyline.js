// The storyline: the process tree around an alert with its connections and files.
// Pure builders (storylineSVG, nodeDetail, panelHTML) and one view that wires a page.
import { esc, sevBadge, sevColor, fmtTime, buildHash } from './util.js';
import { card } from './ui.js';
import { layoutGraph, diamond, neighbors } from './graph.js';
import { canRespond, actionDialog, listen } from './fleet.js';

const f1 = (n) => Number(n).toFixed(1);
const clip = (s, n = 26) => String(s ?? '').slice(0, n);

export const hasNodes = (story) => !!(story && story.graph && story.graph.nodes && story.graph.nodes.length);

// Circles are processes (a ring marks the storyline root, a fill the target), squares are
// connections, triangles are files, diamonds are alerts coloured by severity.
export function storylineSVG(graph, selected = null) {
  const n = graph.nodes.length;
  const W = 720;
  const H = n <= 12 ? 420 : n <= 60 ? 560 : 760;
  const pos = layoutGraph(graph.nodes, graph.edges, { width: W, height: H, padX: 80, padY: 44, iterations: n > 200 ? 100 : 250 });
  const near = selected ? neighbors(graph.edges, selected) : null;
  const edges = graph.edges.map((e) => {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) return '';
    const dim = near && e.from !== selected && e.to !== selected ? ' dim' : '';
    return `<line class="gedge${dim}" x1="${f1(a.x)}" y1="${f1(a.y)}" x2="${f1(b.x)}" y2="${f1(b.y)}"/>`;
  }).join('');
  const nodes = graph.nodes.map((nd) => {
    const p = pos.get(nd.id);
    const x = f1(p.x), y = f1(p.y);
    const cls = ['gnode', `k-${nd.type}`];
    if (nd.id === selected) cls.push('sel');
    if (near && nd.id !== selected && !near.has(nd.id)) cls.push('dim');
    if (nd.root) cls.push('root');
    if (nd.target) cls.push('target');
    if (nd.ended) cls.push('ended');
    let shape;
    let off = 30;
    if (nd.type === 'alert') {
      shape = `<path class="shape" d="${diamond(x, y, 17)}" style="stroke:${sevColor(nd.severity)}"/>`;
      off = 32;
    } else if (nd.type === 'network') {
      shape = `<rect class="shape" x="${f1(p.x - 8)}" y="${f1(p.y - 8)}" width="16" height="16" rx="3" style="stroke:var(--teal)"/>`;
      off = 24;
    } else if (nd.type === 'file') {
      shape = `<path class="shape" d="M${x},${f1(p.y - 10)} L${f1(p.x + 10)},${f1(p.y + 8)} L${f1(p.x - 10)},${f1(p.y + 8)} Z" style="stroke:var(--amber)"/>`;
      off = 26;
    } else {
      const ring = nd.root ? `<circle class="ring" cx="${x}" cy="${y}" r="19"/>` : '';
      shape = `${ring}<circle class="shape" cx="${x}" cy="${y}" r="13" style="stroke:var(--cyan)"/>`;
      off = nd.root ? 34 : 30;
    }
    const label = esc(clip(nd.label || nd.id));
    return `<g class="${cls.join(' ')}" data-id="${esc(nd.id)}" tabindex="0" role="button" aria-label="${esc(nd.type)} ${label}">${shape}<text x="${x}" y="${f1(p.y + off)}">${label}</text></g>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Storyline graph">${edges}${nodes}</svg>`;
}

export const legendHTML = () => `<div class="legend inline small">
  <div><svg width="14" height="14"><circle cx="7" cy="7" r="5.5" fill="none" stroke="var(--cyan)" stroke-width="1.5"/></svg> process</div>
  <div><svg width="14" height="14"><rect x="2" y="2" width="10" height="10" rx="2" fill="none" stroke="var(--teal)" stroke-width="1.5"/></svg> connection</div>
  <div><svg width="14" height="14"><path d="M7,1 L13,12 L1,12 Z" fill="none" stroke="var(--amber)" stroke-width="1.5"/></svg> file</div>
  <div><svg width="14" height="14"><path d="M7,0 L14,7 L7,14 L0,7 Z" fill="none" stroke="var(--warn)" stroke-width="1.5"/></svg> alert</div></div>`;

const v = (x) => (x === null || x === undefined || x === '' ? '-' : String(x));
const endpoint = (ip, port) => (ip ? (port ? `${ip}:${port}` : ip) : '-');

// What the side panel shows for one node: rows of label and plain text, plus the facts
// the response buttons need. Missing data (a node outside the lists) still gives a title.
export function nodeDetail(story, node) {
  if (!node) return null;
  const procs = story.processes || [];
  const links = story.links || [];
  if (node.type === 'alert') {
    return { kind: 'alert', id: node.id, title: node.label || node.id, severity: node.severity, rows: [['Severity', v(node.severity)]] };
  }
  if (node.type === 'process') {
    const p = procs.find((x) => x.entity_id === node.id);
    if (!p) return { kind: 'process', id: node.id, title: node.label || node.id, rows: [['Entity', node.id]] };
    const rows = [
      ['Host', v(p.host)], ['Executable', v(p.executable)], ['Command line', v(p.command_line)], ['User', v(p.user)],
      ['PID', v(p.pid)], ['Parent PID', v(p.ppid)], ['Started', p.start ? fmtTime(p.start) : '-'],
      ['Ended', p.end ? `${fmtTime(p.end)}${p.exit_code === null || p.exit_code === undefined ? '' : `, exit code ${p.exit_code}`}` : 'still running'],
      ['SHA-256', v(p.sha256)], ['Entity', p.entity_id],
    ];
    return { kind: 'process', id: node.id, title: node.label || p.name || node.id, rows, proc: { entity_id: p.entity_id, agent_id: p.agent_id, host: p.host, pid: p.pid, running: !p.end } };
  }
  const mine = links.filter((l) => l.kind === node.type && l.key === node.key);
  const l = mine[0];
  const by = l && procs.find((x) => x.entity_id === l.entity_id);
  const seen = mine.length > 1 ? [['Seen by', `${mine.length} processes`]] : [];
  if (node.type === 'network') {
    const d = (l && l.detail) || {};
    const rows = [
      ['Destination', endpoint(d.dst_ip, d['destination.port'])], ['Source', endpoint(d.src_ip, d['source.port'])],
      ['Transport', v(d.transport)], ['Direction', v(d.direction)], ['Action', v(d.action)],
      ['Last seen', l ? fmtTime(l.time) : '-'], ['Times seen', l ? v(l.count) : '-'], ...seen, ['Community ID', v(node.key || node.id)],
    ];
    return { kind: 'network', id: node.id, title: node.label || node.id, rows };
  }
  const d = (l && l.detail) || {};
  const path = node.key || String(node.id).replace(/^file:/, '');
  const rows = [
    ['Path', path], ['Action', v(d.action)], ['SHA-256', v(d.sha256)], ['Target path', v(d.target_path)],
    ['Last seen', l ? fmtTime(l.time) : '-'], ['Times seen', l ? v(l.count) : '-'], ...seen,
  ];
  return { kind: 'file', id: node.id, title: node.label || path, rows, file: by ? { path, agent_id: by.agent_id, host: by.host } : null };
}

const KIND = { process: 'Process', network: 'Connection', file: 'File', alert: 'Alert' };

// The panel as HTML. `canAct` shows the response buttons; the tree link is for everyone.
export function panelHTML(detail, { canAct = false } = {}) {
  if (!detail) return '<p class="empty small">Click a node to open it.</p>';
  const kv = `<div class="kv">${detail.rows.map(([k, val]) => `<span>${esc(k)}</span><b class="wrap-any">${esc(val)}</b>`).join('')}</div>`;
  const btns = [];
  if (detail.kind === 'alert') {
    btns.push(`<a class="btn" href="${buildHash(['alerts', detail.id])}">Open alert</a>`);
  }
  if (detail.kind === 'process') {
    btns.push(`<a class="btn" href="${buildHash(['endpoints', 'tree', detail.id])}">Open the process tree</a>`);
    if (canAct && detail.proc && detail.proc.running && detail.proc.pid) btns.push(`<button class="danger" data-sl="kill" data-id="${esc(detail.id)}">Kill this process</button>`);
  }
  if (detail.kind === 'file' && canAct && detail.file) btns.push(`<button class="danger" data-sl="quarantine" data-id="${esc(detail.id)}">Quarantine this file</button>`);
  const sev = detail.kind === 'alert' && detail.severity ? ' ' + sevBadge(detail.severity) : '';
  return `<div class="note info"><b>${KIND[detail.kind]}</b> ${esc(detail.title)}${sev}${kv}${btns.length ? `<div class="btns" style="margin-top:var(--sp-2)">${btns.join('')}</div>` : ''}</div>`;
}

// A storyline on a page: html() gives the card, bind(root) wires the clicks and returns
// the function that removes them. State stays here, so the page may redraw freely.
export function storylineView(story, { me, incidentId = '', title = 'Storyline', cls = 's12' } = {}) {
  let selected = null;
  const canAct = !!me && canRespond(me.role);
  const find = (id) => story.graph.nodes.find((n) => n.id === id);
  const panel = () => panelHTML(selected ? nodeDetail(story, find(selected)) : null, { canAct });
  const right = `${story.graph.nodes.length} nodes${story.truncated ? ', truncated' : ''}`;
  return {
    html: () => card(title, `<div class="graph-box" id="sl-graph">${storylineSVG(story.graph, selected)}</div>${legendHTML()}<div id="sl-panel">${panel()}</div>`, { cls, right }),
    bind(root) {
      const offs = [];
      const sel = (ev, g) => {
        selected = selected === g.dataset.id ? null : g.dataset.id;
        const gb = root.querySelector('#sl-graph'), pn = root.querySelector('#sl-panel');
        if (gb) gb.innerHTML = storylineSVG(story.graph, selected);
        if (pn) pn.innerHTML = panel();
      };
      const add = (type, selector, fn) => offs.push(listen(root, type, selector, fn));
      add('click', '#sl-graph .gnode', sel);
      add('keydown', '#sl-graph .gnode', (ev, g) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); sel(ev, g); } });
      add('click', '#sl-panel [data-sl]', async (ev, b) => {
        const d = nodeDetail(story, find(b.dataset.id));
        if (!d) return;
        if (b.dataset.sl === 'kill' && d.proc) await actionDialog({ id: d.proc.agent_id, hostname: d.proc.host }, 'kill', { preset: { pid: d.proc.pid, entity_id: d.proc.entity_id }, incidentId });
        if (b.dataset.sl === 'quarantine' && d.file) await actionDialog({ id: d.file.agent_id, hostname: d.file.host }, 'quarantine', { preset: { path: d.file.path }, incidentId });
      });
      return () => offs.forEach((f) => f());
    },
  };
}
