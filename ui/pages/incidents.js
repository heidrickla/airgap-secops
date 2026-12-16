import { api, qs } from '../api.js';
import { esc, sevBadge, statusBadge, fmtTime, ago, dueText, entityHref, buildHash, searchHref, SEVERITIES, STATUSES, statusLabel, incNumber, sevColor, eventsQuery, entityQuery } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, toast, attempt, modal } from '../ui.js';
import { layoutGraph, diamond, neighbors } from '../graph.js';
import { storylineView, hasNodes } from '../storyline.js';
import { canRespond, listen, actionDialog, isolationBadge, healthBadge } from '../fleet.js';
import { flowHref, connLabel } from '../network-lib.js';
import { analystPanel, analystStatus } from '../analyst.js';
import { containDialog, blackholeDialog, blackholeTarget, blackholeButton } from '../contain.js';

const SLA = (i) => (i.overdue ? `<span class="badge bad solid">overdue</span> <span class="t-bad">${esc(dueText(i.due))}</span>` : `<span class="${new Date(i.due) - Date.now() < 3600000 ? 't-warn' : 'dim'}">${esc(dueText(i.due))}</span>`);

async function list(el, query) {
  const f = { status: query.status || 'open', severity: query.severity || '', assignee: query.assignee || '' };
  el.innerHTML = pageTitle('Incidents', 'Grouped alerts worked by an analyst')
    + `<div class="card"><div class="toolbar">
      <div class="chips" id="st" role="group" aria-label="Status">${['open', 'closed', 'all'].map((s) => `<button data-s="${s}" class="${f.status === s ? 'on' : ''}">${s}</button>`).join('')}</div>
      <label class="field">Severity<select id="sev"><option value="">any</option>${SEVERITIES.slice(0, 4).map((s) => `<option${f.severity === s ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
      <label class="field">Assignee<input id="asg" value="${esc(f.assignee)}" placeholder="username"></label>
    </div></div><div class="card" id="rows"></div>`;
  async function load() {
    try {
      const rows = await api.get('/api/incidents' + qs(f));
      $('#rows', el).innerHTML = tableHTML({
        head: ['ID', 'Title', 'Severity', 'Status', 'Assignee', 'Opened', 'SLA'],
        empty: 'No incidents match. Alerts that share an entity are grouped into one.',
        rows: rows.map((i) => [
          { h: `<a href="${buildHash(['incidents', i.id])}">${incNumber(i.number)}</a>`, c: 'm' },
          `<a href="${buildHash(['incidents', i.id])}">${esc(i.title)}</a>`,
          sevBadge(i.severity), statusBadge(i.status),
          i.assignee ? esc(i.assignee) : '<span class="faint">unassigned</span>',
          { h: esc(ago(i.opened)), c: 'm' },
          i.closed ? '<span class="faint">closed</span>' : SLA(i),
        ]),
      });
    } catch (e) { $('#rows', el).innerHTML = errorBanner(e.message); }
  }
  const refresh = () => { history.replaceState(null, '', buildHash(['incidents'], f)); load(); };
  on(el, 'click', '#st button', (ev, b) => { f.status = b.dataset.s; el.querySelectorAll('#st button').forEach((x) => x.classList.toggle('on', x === b)); refresh(); });
  $('#sev', el).onchange = (e) => { f.severity = e.target.value; refresh(); };
  let t;
  $('#asg', el).oninput = (e) => { f.assignee = e.target.value.trim(); clearTimeout(t); t = setTimeout(refresh, 300); };
  await load();
}

function graphSVG(graph, alertsById, selected) {
  const W = 640, H = 420;
  const pos = layoutGraph(graph.nodes, graph.edges, { width: W, height: H, padX: 90, padY: 44 });
  const near = selected ? neighbors(graph.edges, selected) : null;
  const edges = graph.edges.map((e) => {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) return '';
    const dim = near && e.from !== selected && e.to !== selected ? ' dim' : '';
    return `<line class="gedge${dim}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>`;
  }).join('');
  const nodes = graph.nodes.map((n) => {
    const p = pos.get(n.id);
    const sel = n.id === selected ? ' sel' : '';
    const dim = near && n.id !== selected && !near.has(n.id) ? ' dim' : '';
    const label = esc(String(n.label || n.id).slice(0, 26));
    const stroke = n.type === 'alert' ? sevColor(n.severity || (alertsById.get(n.id) || {}).severity) : 'var(--cyan)';
    const shape = n.type === 'alert' ? `<path class="shape" d="${diamond(p.x.toFixed(1), p.y.toFixed(1), 17)}" style="stroke:${stroke}"/>` : `<circle class="shape" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="13" style="stroke:${stroke}"/>`;
    return `<g class="gnode${sel}${dim}" data-id="${esc(n.id)}" tabindex="0" role="button" aria-label="${esc(n.type)} ${label}">${shape}<text x="${p.x.toFixed(1)}" y="${(p.y + 30).toFixed(1)}">${label}</text></g>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Attack story graph">${edges}${nodes}</svg>`;
}

function entryHTML(e) {
  let extra = '';
  if (e.kind === 'attachment' && e.data && e.data.columns) {
    const cols = e.data.columns;
    extra = tableHTML({ head: cols.map(esc), rows: (e.data.rows || []).slice(0, 20).map((r) => cols.map((c) => ({ h: esc(r[c] ?? ''), c: 'm' }))) });
  } else if (e.kind === 'playbook' && e.data && e.data.steps) {
    extra = `<div class="run-steps">${e.data.steps.map((s) => `<span class="badge ${s.status === 'done' ? 'ok' : s.status === 'failed' ? 'bad' : 'working'}">${esc(s.name)}: ${esc(s.status)}</span>`).join('')}</div>`;
  }
  return `<div class="entry ${esc(e.kind)}"><div class="meta">${esc(fmtTime(e.time))}<br>${esc(e.author)}<br><span class="badge unk">${esc(e.kind)}</span></div><div><div class="txt">${esc(e.text)}</div>${extra}</div></div>`;
}

// Endpoint data is optional: with EDR off these calls fail and the page shows no endpoint cards.
async function endpointData(d, id) {
  const hosts = [...new Set((d.incident.entities || []).filter((e) => e.kind === 'host').map((e) => e.value))];
  const [story, found, xdr] = await Promise.all([
    api.get('/api/edr/storyline' + qs({ incident: id })).catch(() => null),
    Promise.all(hosts.map((h) => api.get('/api/fleet/agents' + qs({ host: h })).catch(() => []))),
    api.get('/api/incidents/' + encodeURIComponent(id) + '/xdr').catch(() => null),
  ]);
  return { story: hasNodes(story) ? story : null, agents: found.flat().filter((a) => !a.revoked), xdr };
}

// What the XDR grouping joined this incident's alerts on: the network flows (Community IDs)
// and the process storylines (root processes) its endpoint and network alerts share.
export function xdrCardHTML(x) {
  if (!x || !((x.flows || []).length || (x.storylines || []).length)) return '';
  const flows = tableHTML({
    head: ['Flow', 'Connection', 'Protocol', 'Seen by', 'Time'], empty: 'No flow joins these alerts.',
    rows: (x.flows || []).map((f) => [
      { h: `<a href="${flowHref(f.community_id)}">${esc(f.community_id)}</a>`, c: 'm wrap-any' },
      { h: f.src_ip ? esc(connLabel({ src_ip: f.src_ip, dst_ip: f.dst_ip, fields: { 'source.port': f.src_port, 'destination.port': f.dst_port, 'network.transport': f.transport } })) : '<span class="faint">no connection record in retention</span>', c: 'm wrap-any' },
      esc(f.protocol || '-'), esc(f.sensor || '-'), { h: f.time ? esc(fmtTime(f.time)) : '-', c: 'm' },
    ]),
  });
  const stories = tableHTML({
    head: ['Root process', 'Host', 'Command line'], empty: 'No process storyline joins these alerts.',
    rows: (x.storylines || []).map((r) => [
      { h: `<a href="${buildHash(['endpoints', 'tree', r.root])}">${esc(r.name || r.root)}</a>`, c: 'm' }, esc(r.host || '-'), { h: esc(r.command_line || '-'), c: 'm wrap-any' },
    ]),
  });
  return card('Joined across endpoint and network', `${flows}<div style="margin-top:var(--sp-3)">${stories}</div>${x.truncated ? '<p class="faint small">More flows join this incident than are listed.</p>' : ''}`, { cls: 's12', right: 'alerts grouped by Community ID and storyline root' });
}

const respCard = (agents, act) => card('Response', tableHTML({
  head: ['Host', 'Health', 'Isolation', ...(act ? [''] : [])],
  rows: agents.map((a) => [
    `<a href="${buildHash(['endpoints', a.id])}">${esc(a.hostname)}</a>`, healthBadge(a), isolationBadge(a),
    ...(act ? [`<div class="btns"><button data-resp="isolate" data-agent="${esc(a.id)}">Isolate</button><button data-resp="release" data-agent="${esc(a.id)}"${a.isolated ? '' : ' disabled'}>Release</button><button data-resp="triage" data-agent="${esc(a.id)}">Triage</button><button data-resp="collect_file" data-agent="${esc(a.id)}">Collect file</button></div>`] : []),
  ]),
}), { cls: 's12', right: 'actions land on the timeline' });

async function detail(el, id, me) {
  let d = await api.get('/api/incidents/' + encodeURIComponent(id));
  let edr = await endpointData(d, id);
  const ap = analystPanel({ tasks: ['incident_summary'], id, status: await analystStatus() });
  let sl;
  const act = canRespond(me.role);
  let selected = null;
  const draw = () => {
    const i = d.incident;
    const alertsById = new Map(d.alerts.map((a) => [a.id, a]));
    el.innerHTML = pageTitle(`${incNumber(i.number)} ${i.title}`, `opened ${fmtTime(i.opened)}`, '<a class="btn" href="#/incidents">All incidents</a>')
      + `<div class="grid">
        ${card('Story graph', `<div class="graph-box" id="graph">${d.graph.nodes.length ? graphSVG(d.graph, alertsById, selected) : '<p class="empty">No graph yet.</p>'}</div>
          <div class="legend inline small"><div><svg width="12" height="12"><path d="M6,0 L12,6 L6,12 L0,6 Z" fill="none" stroke="var(--warn)" stroke-width="1.5"/></svg> alert</div><div><svg width="12" height="12"><circle cx="6" cy="6" r="5" fill="none" stroke="var(--cyan)" stroke-width="1.5"/></svg> entity</div></div>
          <div id="gpanel">${nodePanel(selected)}</div>`, { cls: 's8', right: `${d.graph.nodes.length} nodes` })}
        ${card('Incident', `<div class="stack">
            <div class="row">${sevBadge(i.severity)} ${statusBadge(i.status)} ${i.closed ? '' : SLA({ due: i.due, overdue: new Date(i.due) < new Date() })}</div>
            <label class="field">Status<select id="f-status">${STATUSES.map((s) => `<option value="${s}"${s === i.status ? ' selected' : ''}>${statusLabel(s)}</option>`).join('')}</select></label>
            <label class="field">Severity<select id="f-sev">${SEVERITIES.slice(0, 4).map((s) => `<option${s === i.severity ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
            <label class="field">Assignee<input id="f-asg" value="${esc(i.assignee || '')}" placeholder="unassigned"></label>
            <div class="btns"><button class="primary" id="save">Save changes</button></div>
          </div>`, { cls: 's4' })}
        ${card('War room', `<div class="timeline" id="tl">${d.timeline.length ? d.timeline.map(entryHTML).join('') : '<p class="empty">Nothing on the timeline yet.</p>'}</div>
          <label class="field" style="margin-top:var(--sp-4)">Add a note<textarea id="note" rows="3" placeholder="What did you find or do?"></textarea></label>
          <div class="btns" style="margin-top:var(--sp-2)"><button class="primary" id="addnote">Add note</button><button id="attach">Attach a query result</button><button id="runpb">Run a playbook</button>${act ? '<button class="danger" id="contain">Contain a device</button>' : ''}</div>`, { cls: 's8' })}
        ${card('Alerts', tableHTML({ head: ['Severity', 'Alert'], empty: 'No alerts.', rows: d.alerts.map((a) => [sevBadge(a.severity), `<a href="${buildHash(['alerts', a.id])}">${esc(a.title)}</a><div class="faint small">${esc(ago(a.time))}</div>`]) }), { cls: 's4' })}
        ${ap.html()}
        ${sl ? sl.html() : ''}
        ${xdrCardHTML(edr.xdr)}
        ${edr.agents.length ? respCard(edr.agents, act) : ''}
      </div>`;
  };
  const nodePanel = (nid) => {
    if (!nid) return '<p class="empty small">Click a node to open it.</p>';
    const n = d.graph.nodes.find((x) => x.id === nid);
    if (!n) return '';
    if (n.type === 'alert') {
      const a = d.alerts.find((x) => x.id === n.id);
      return `<div class="note info"><b>Alert</b> ${esc(n.label)} ${a ? sevBadge(a.severity) : ''}<div class="btns" style="margin-top:var(--sp-2)"><a class="btn" href="${buildHash(['alerts', n.id])}">Open alert</a>${a ? `<a class="btn" href="${searchHref(eventsQuery(a.event_ids), '-30d')}">Search its events</a>` : ''}</div></div>`;
    }
    const hole = act ? blackholeTarget(n.label) : '';
    return `<div class="note info"><b>Entity</b> ${esc(n.label)}<div class="btns" style="margin-top:var(--sp-2)"><a class="btn" href="${entityHref(n.label)}">Open entity</a><a class="btn" href="${searchHref(entityQuery(n.label), '-7d')}">Search events</a>${hole ? blackholeButton(hole, 'Blackhole') : ''}</div></div>`;
  };
  // The storyline view is made once and bound once; a reload refreshes only the agents' state.
  const reload = async () => { d = await api.get('/api/incidents/' + encodeURIComponent(id)); const e = await endpointData(d, id); edr = { story: edr.story, agents: e.agents, xdr: e.xdr }; draw(); };
  sl = edr.story ? storylineView(edr.story, { me, incidentId: id }) : null;
  draw();
  const offs = [ap.bind(el)];
  if (sl) offs.push(sl.bind(el));
  offs.push(listen(el, 'click', '[data-resp]', async (ev, b) => {
    const agent = edr.agents.find((a) => a.id === b.dataset.agent);
    if (agent && await actionDialog(agent, b.dataset.resp, { incidentId: id })) await reload();
  }));

  on(el, 'click', '#graph .gnode', (ev, g) => {
    selected = selected === g.dataset.id ? null : g.dataset.id;
    $('#graph', el).innerHTML = graphSVG(d.graph, new Map(d.alerts.map((a) => [a.id, a])), selected);
    $('#gpanel', el).innerHTML = nodePanel(selected);
  });
  on(el, 'click', '#save', async () => {
    const i = d.incident;
    const body = {};
    const st = $('#f-status', el).value, sv = $('#f-sev', el).value, as = $('#f-asg', el).value.trim();
    if (st !== i.status) body.status = st;
    if (sv !== i.severity) body.severity = sv;
    if (as !== (i.assignee || '')) body.assignee = as;
    if (!Object.keys(body).length) { toast('Nothing changed'); return; }
    if (await attempt(() => api.patch('/api/incidents/' + encodeURIComponent(id), body), 'Incident updated')) await reload();
  });
  on(el, 'click', '#addnote', async () => {
    const t = $('#note', el).value.trim();
    if (!t) return;
    if (await attempt(() => api.post(`/api/incidents/${encodeURIComponent(id)}/notes`, { text: t }), 'Note added')) await reload();
  });
  on(el, 'click', '#attach', () => {
    modal(`<h3>Attach a query result</h3><div class="stack"><label class="field">Query<textarea id="aq" rows="3">${esc('action=login_failure | stats count by src_ip')}</textarea></label><label class="field">From<input id="af" value="-24h"></label><label class="field">To<input id="at" value="now"></label></div><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Attach</button></div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      $('[data-yes]', m).onclick = async () => {
        const r = await attempt(() => api.post(`/api/incidents/${encodeURIComponent(id)}/attach`, { query: $('#aq', m).value, from: $('#af', m).value, to: $('#at', m).value }), 'Result attached');
        if (r) { m.close(); await reload(); }
      };
    });
  });
  on(el, 'click', '#contain', async () => {
    if (await containDialog({ incidentId: id })) await reload();
  });
  on(el, 'click', '[data-blackhole]', async (ev, b) => {
    if (await blackholeDialog({ target: b.dataset.blackhole, incidentId: id })) await reload();
  });
  on(el, 'click', '#runpb', async () => {
    const pbs = await attempt(() => api.get('/api/playbooks'));
    if (!pbs) return;
    modal(`<h3>Run a playbook</h3>${pbs.length ? `<div class="stack"><label class="field">Playbook<select id="pb">${pbs.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}</select></label><label class="check"><input type="checkbox" id="dry" checked>Dry run: show what each step would do, change nothing</label></div>` : '<p class="empty">No playbooks defined.</p>'}<div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button>${pbs.length ? '<button class="primary" data-yes>Run</button>' : ''}</div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      const y = $('[data-yes]', m);
      if (y) y.onclick = async () => {
        const run = await attempt(() => api.post(`/api/playbooks/${encodeURIComponent($('#pb', m).value)}/run`, { incident_id: id, dry_run: $('#dry', m).checked }), 'Playbook started');
        if (run) { m.close(); await reload(); }
      };
    });
  });
  return () => offs.forEach((f) => f());
}

export async function render(ctx) {
  try {
    if (ctx.route.parts[0]) return await detail(ctx.el, ctx.route.parts[0], ctx.me);
    await list(ctx.el, ctx.route.query);
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
