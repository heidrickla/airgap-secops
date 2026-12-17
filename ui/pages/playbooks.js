import { api, qs } from '../api.js';
import { esc, buildHash, incNumber } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { KINDS, STEP_KINDS, NODE_W, NODE_H, blankGraph, addNode, addEdge, removeNode, removeEdge, edgePath, autoLayout } from '../playbook-graph.js';

const RUN_CLASS = { running: 'working', waiting_approval: 'warn', done: 'ok', failed: 'bad' };
const STEP_CLASS = { done: 'ok', approved: 'ok', failed: 'bad', rejected: 'bad', running: 'working', waiting: 'warn', waiting_approval: 'warn', skipped: 'unk', pending: 'unk' };

function runsHTML(runs) {
  if (!runs.length) return '<p class="empty">No runs yet. Run a playbook from an incident, or wait for its trigger.</p>';
  return tableHTML({
    head: ['Run', 'Playbook', 'Incident', 'Status', 'Steps', ''],
    rows: runs.map((r) => [
      { h: esc(String(r.id).slice(0, 8)), c: 'm' },
      esc(r.playbook),
      r.incident ? `<a href="${buildHash(['incidents', r.incident])}">${esc(typeof r.incident === 'number' ? incNumber(r.incident) : String(r.incident).slice(0, 8))}</a>` : '<span class="faint">none</span>',
      `<span class="pill ${RUN_CLASS[r.status] || 'unk'}">${esc(r.status.replace('_', ' '))}</span>`,
      { h: `<div class="run-steps">${r.steps.map((s) => `<span class="badge ${STEP_CLASS[s.status] || 'unk'}" title="${esc(s.output || '')}">${esc(s.name)}: ${esc(s.status)}</span>`).join('')}</div>`, c: 'wrap-any' },
      r.status === 'waiting_approval' ? { h: `<div data-prompt>${esc(r.prompt || 'No question supplied')}</div><div class="btns"><button class="ok" data-appr="${esc(r.id)}" data-v="1">Approve</button><button class="danger" data-appr="${esc(r.id)}" data-v="0">Reject</button></div>`, c: 'wrap-any' } : '',
    ]),
  });
}

function bindApproval(el, reload) {
  on(el, 'click', '[data-appr]', (ev, b) => {
    const approve = b.dataset.v === '1';
    const prompt = b.closest('tr').querySelector('[data-prompt]').textContent;
    modal(`<h3>${approve ? 'Approve' : 'Reject'} this request</h3><p class="wrap-any">${esc(prompt)}</p><p>${approve ? 'The playbook will continue on its approved path.' : 'The playbook will follow its rejection path if configured, or stop here.'}</p><label class="field">Comment<input id="cm" placeholder="optional"></label><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="${approve ? 'ok' : 'danger'}" data-yes>${approve ? 'Approve' : 'Reject'}</button></div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      const submit = $('[data-yes]', m);
      submit.onclick = async () => {
        submit.disabled = true;
        if (await attempt(() => api.post(`/api/runs/${encodeURIComponent(b.dataset.appr)}/approve`, { approve, comment: $('#cm', m).value }), approve ? 'Approved' : 'Rejected')) { m.close(); reload(); }
        else submit.disabled = false;
      };
    });
  });
}

async function list(el) {
  el.innerHTML = pageTitle('Playbooks', 'Automation with analyst approval for anything that changes another system', '<a class="btn" href="#/playbooks/new">New playbook</a>')
    + '<div class="card" id="pbs"></div><div class="card" id="runs"></div>';
  const load = async () => {
    const [pbs, runs] = await Promise.all([api.get('/api/playbooks'), api.get('/api/runs')]);
    $('#pbs', el).innerHTML = `<h2><i></i>Playbooks</h2>` + tableHTML({
      head: ['Name', 'Trigger', 'Enabled', 'Runs 24h'],
      empty: 'No playbooks yet.',
      rows: pbs.map((p) => [`<a href="${buildHash(['playbooks', p.id])}">${esc(p.name)}</a>`, esc(p.trigger), p.enabled ? '<span class="badge ok">on</span>' : '<span class="badge unk">off</span>', { h: String(p.runs_24h), c: 'n' }]),
    });
    $('#runs', el).innerHTML = `<h2><i></i>Run history<span class="r">${runs.filter((r) => r.status === 'waiting_approval').length} waiting for approval</span></h2>` + runsHTML(runs);
  };
  bindApproval(el, load);
  await load();
}

async function builder(el, id) {
  const isNew = id === 'new';
  let pb = { playbook: { id: '', name: '' }, yaml: '', graph: blankGraph() };
  if (!isNew) pb = await api.get('/api/playbooks/' + encodeURIComponent(id));
  const g = autoLayout(JSON.parse(JSON.stringify(pb.graph && pb.graph.nodes && pb.graph.nodes.length ? pb.graph : blankGraph())));
  let sel = 'trigger';
  let name = (pb.playbook && pb.playbook.name) || '';
  const byId = (i) => g.nodes.find((n) => n.id === i);

  el.innerHTML = pageTitle(isNew ? 'New playbook' : name, isNew ? 'draw the steps, then save' : id, '<a class="btn" href="#/playbooks">All playbooks</a>')
    + `<div class="pb-layout">
      <div class="card"><div class="toolbar" style="margin-bottom:var(--sp-3)">
          <label class="field">Step kind<select id="kind">${STEP_KINDS.map((k) => `<option value="${k}">${KINDS[k].label}</option>`).join('')}</select></label>
          <div class="btns"><button id="addstep">Add step</button><button class="primary" id="save">Save graph</button></div>
        </div>
        <div class="pb-canvas"><svg id="cv" width="980" height="560" viewBox="0 0 980 560" role="img" aria-label="Playbook graph"></svg></div>
        <p class="faint small">Drag a step to place it. Select a step and pick a target in the side panel to link it.</p></div>
      <div class="card" id="side"></div>
    </div>
    ${isNew ? '' : card('Runs of this playbook', '<div id="runs"></div>')}`;
  const cv = $('#cv', el);

  const drawCanvas = () => {
    const maxX = Math.max(980, ...g.nodes.map((n) => n.x + NODE_W + 40));
    const maxY = Math.max(560, ...g.nodes.map((n) => n.y + NODE_H + 40));
    cv.setAttribute('width', maxX); cv.setAttribute('height', maxY); cv.setAttribute('viewBox', `0 0 ${maxX} ${maxY}`);
    const edges = g.edges.map((e) => { const a = byId(e.from), b = byId(e.to); return a && b ? `<path class="pedge" d="${edgePath(a, b)}"/>` : ''; }).join('');
    const nodes = g.nodes.map((n) => `<g class="pnode${n.id === sel ? ' sel' : ''}" data-id="${esc(n.id)}" transform="translate(${n.x},${n.y})" tabindex="0" role="button" aria-label="${esc(n.name)}"><rect width="${NODE_W}" height="${NODE_H}" rx="8"/><text class="k" x="10" y="16">${esc((KINDS[n.kind] || { label: n.kind }).label.toUpperCase())}</text><text class="n" x="10" y="35">${esc(String(n.name).slice(0, 26))}</text></g>`).join('');
    cv.innerHTML = `<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="var(--line2)"/></marker></defs>${edges.replace(/class="pedge"/g, 'class="pedge" marker-end="url(#arr)"')}${nodes}`;
  };
  const drawSide = () => {
    const n = byId(sel);
    const meta = isNew ? `<label class="field">Playbook name<input id="pbname" value="${esc(name)}" placeholder="Brute force triage"></label>` : '';
    if (!n) { $('#side', el).innerHTML = `<h2><i></i>Step</h2>${meta}<p class="empty">Select a step.</p>`; return; }
    const out = g.edges.filter((e) => e.from === n.id);
    const targets = g.nodes.filter((x) => x.id !== n.id && x.kind !== 'trigger' && !out.some((e) => e.to === x.id));
    $('#side', el).innerHTML = `<h2><i></i>${esc(KINDS[n.kind] ? KINDS[n.kind].label : n.kind)}</h2>${meta}<div class="stack">
      <label class="field">Name<input data-prop="name" value="${esc(n.name)}"></label>
      ${(KINDS[n.kind] ? KINDS[n.kind].props : []).map(([k, label]) => `<label class="field">${esc(label)}${k === 'code' || k === 'query' ? `<textarea rows="4" data-param="${k}">${esc((n.params || {})[k] || '')}</textarea>` : `<input data-param="${k}" value="${esc((n.params || {})[k] || '')}">`}</label>`).join('')}
      <div><div class="faint small">Flows to</div>${out.length ? out.map((e) => `<div class="row"><span class="mono">${esc((byId(e.to) || {}).name || e.to)}</span><div class="spacer"></div><button class="ghost" data-unlink="${esc(e.to)}">Remove</button></div>`).join('') : '<span class="dim small">nothing yet</span>'}</div>
      ${targets.length ? `<div class="row"><select id="lt" aria-label="Link target">${targets.map((x) => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join('')}</select><button id="link">Link</button></div>` : ''}
      ${n.kind === 'trigger' ? '' : '<button class="danger" id="rmnode">Delete step</button>'}
    </div>`;
  };
  const redraw = () => { drawCanvas(); drawSide(); };
  redraw();

  // Dragging: pointer coordinates are converted into the SVG's own space.
  let drag = null;
  cv.addEventListener('pointerdown', (e) => {
    const gn = e.target.closest('.pnode');
    if (!gn) return;
    const n = byId(gn.dataset.id);
    const pt = cv.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
    const p = pt.matrixTransform(cv.getScreenCTM().inverse());
    drag = { n, dx: p.x - n.x, dy: p.y - n.y, moved: false };
    cv.setPointerCapture(e.pointerId);
    if (sel !== n.id) { sel = n.id; redraw(); }
  });
  cv.addEventListener('pointermove', (e) => {
    if (!drag) return;
    const pt = cv.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
    const p = pt.matrixTransform(cv.getScreenCTM().inverse());
    drag.n.x = Math.max(0, Math.round(p.x - drag.dx)); drag.n.y = Math.max(0, Math.round(p.y - drag.dy));
    drag.moved = true;
    const gn = cv.querySelector(`.pnode[data-id="${CSS.escape(drag.n.id)}"]`);
    if (gn) gn.setAttribute('transform', `translate(${drag.n.x},${drag.n.y})`);
    cv.querySelectorAll('.pedge').forEach((x) => x.remove());
    const defs = cv.querySelector('defs');
    defs.insertAdjacentHTML('afterend', g.edges.map((ed) => { const a = byId(ed.from), b = byId(ed.to); return a && b ? `<path class="pedge" marker-end="url(#arr)" d="${edgePath(a, b)}"/>` : ''; }).join(''));
  });
  const end = () => { if (drag && drag.moved) redraw(); drag = null; };
  cv.addEventListener('pointerup', end);
  cv.addEventListener('pointercancel', end);
  cv.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target.closest('.pnode')) { sel = e.target.closest('.pnode').dataset.id; redraw(); } });

  $('#addstep', el).onclick = () => {
    const kind = $('#kind', el).value;
    const maxY = Math.max(...g.nodes.map((n) => n.y));
    sel = addNode(g, kind, 40 + (g.nodes.length % 3) * (NODE_W + 40), maxY + NODE_H + 40);
    redraw();
  };
  on(el, 'input', '[data-prop]', (e, i) => { const n = byId(sel); n[i.dataset.prop] = i.value; drawCanvas(); });
  on(el, 'input', '[data-param]', (e, i) => { const n = byId(sel); n.params = n.params || {}; n.params[i.dataset.param] = i.value; });
  on(el, 'input', '#pbname', (e, i) => { name = i.value; });
  on(el, 'click', '#link', () => { if (addEdge(g, sel, $('#lt', el).value)) redraw(); });
  on(el, 'click', '[data-unlink]', (e, b) => { removeEdge(g, sel, b.dataset.unlink); redraw(); });
  on(el, 'click', '#rmnode', async () => { if (await confirmDialog('Delete this step and its links?', 'Delete')) { removeNode(g, sel); sel = 'trigger'; redraw(); } });
  $('#save', el).onclick = async () => {
    const pid = isNew ? name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') : id;
    if (!pid) { toast('Give the playbook a name first', 'bad'); return; }
    const r = await attempt(() => api.put('/api/playbooks/' + encodeURIComponent(pid), { graph: { name, nodes: g.nodes, edges: g.edges } }), 'Playbook saved');
    if (r && isNew) location.hash = buildHash(['playbooks', pid]);
  };
  if (!isNew) {
    const load = async () => { $('#runs', el).innerHTML = runsHTML(await api.get('/api/runs' + qs({ playbook: id }))); };
    bindApproval(el, load);
    await load();
  }
}

export async function render(ctx) {
  try {
    if (ctx.route.parts[0]) await builder(ctx.el, ctx.route.parts[0]);
    else await list(ctx.el);
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
