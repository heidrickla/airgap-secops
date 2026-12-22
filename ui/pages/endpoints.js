// Endpoints: the agent fleet, one agent's telemetry, inventory and commands, response
// actions, enrollment tokens (admins) and the process tree behind a storyline.
import { api, qs } from '../api.js';
import { esc, fmtTime, ago, fmtBytes, fmtNum, buildHash } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { ACTIONS, canRespond, listen, actionDialog, argsSummary, errorList, fleetCounts, healthBadge, isolationBadge, stateBadge, tokenStatus, outputHTML, vulnTable } from '../fleet.js';
import { storylineView } from '../storyline.js';
import { analystPanel, analystStatus } from '../analyst.js';
import { osIcon, isWindows, channelTable } from '../winlog.js';
import { KINDS, pick, obstacle, command, installerTable } from '../install.js';

const kv = (rows) => `<div class="kv">${rows.map(([k, val]) => `<span>${esc(k)}</span><b class="wrap-any">${val}</b>`).join('')}</div>`;
const link = (a) => `<a href="${buildHash(['endpoints', a.id])}">${esc(a.hostname)}</a>`;

// ---- fleet list ----

function tokenTable(tokens) {
  return tableHTML({
    head: ['Label', 'Uses', 'Expires', 'Status', ''],
    empty: 'No enrollment tokens. Create one to enroll an agent.',
    rows: tokens.map((t) => [
      esc(t.label),
      { h: `${esc(t.uses)} / ${esc(t.max_uses)}`, c: 'm' },
      { h: `<span title="${esc(fmtTime(t.expires))}">${esc(ago(t.expires))}</span>`, c: 'm' },
      `<span class="badge ${t.usable ? 'ok' : 'unk'}">${esc(tokenStatus(t))}</span>`,
      t.revoked ? '' : `<button class="danger" data-revoke-token="${esc(t.id)}" data-label="${esc(t.label)}">Revoke</button>`,
    ]),
  });
}

function tokenDialog(onDone) {
  modal(`<h3>New enrollment token</h3><div class="stack" id="tk-form">
      <label class="field">Label<input id="tk-label" placeholder="web servers, May"></label>
      <label class="field">Valid for (hours, up to 2160)<input id="tk-hours" type="number" value="24" min="1" max="2160"></label>
      <label class="field">Uses (up to 10000)<input id="tk-uses" type="number" value="1" min="1" max="10000"></label>
      <p id="tk-err" class="t-bad small"></p></div>
      <div id="tk-shown" hidden class="stack"><p>This token is shown once. It is not stored here and cannot be shown again; copy it now.</p>
        <label class="field">Token<input id="tk-value" readonly></label></div>
      <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Create token</button><button id="tk-copy" hidden>Copy</button></div>`, (m) => {
    const done = () => m.close(); // the close handler below reloads the list
    $('[data-no]', m).onclick = () => m.close();
    $('[data-yes]', m).onclick = async () => {
      if (m.dataset.made) { done(); return; }
      const label = $('#tk-label', m).value.trim();
      if (!label) { $('#tk-err', m).textContent = 'Give the token a label.'; return; }
      try {
        const t = await api.post('/api/fleet/tokens', { label, hours: Number($('#tk-hours', m).value), max_uses: Number($('#tk-uses', m).value) });
        m.dataset.made = '1';
        $('#tk-form', m).hidden = true;
        $('#tk-shown', m).hidden = false;
        $('#tk-value', m).value = t.token;
        $('[data-no]', m).hidden = true;
        $('[data-yes]', m).textContent = 'Done';
        $('#tk-copy', m).hidden = false;
        $('#tk-value', m).select();
      } catch (e) { $('#tk-err', m).textContent = e.message || 'The request failed'; }
    };
    $('#tk-copy', m).onclick = async () => {
      const input = $('#tk-value', m);
      try { await navigator.clipboard.writeText(input.value); toast('Token copied'); } catch { input.select(); toast('Press Ctrl+C to copy the selected token'); }
    };
    // Closing by Escape also ends the session of the secret: the dialog and its text are removed.
    m.addEventListener('close', () => { if (m.dataset.made) onDone(); });
  });
}

async function list(ctx) {
  const el = ctx.el;
  const admin = ctx.me.role === 'admin';
  el.innerHTML = pageTitle('Endpoints', 'Agents that report to airgap-secops')
    + `<div class="grid"><div id="sum" class="contents"></div>
      ${card('Agents', '<div id="fleet"></div>', { cls: 's12' })}
      ${card('Add a computer', `<div class="stack"><div class="btns" id="add-kinds">${Object.entries(KINDS).map(([k, v]) => `<button data-kind="${k}">${esc(v.label)}</button>`).join('')}</div><div id="add"></div></div>`, { cls: 's12' })}
      ${admin ? card('Enrollment tokens', '<div id="tokens"></div>', { cls: 's12', right: '<button class="primary" id="newtoken">New enrollment token</button>' }) : ''}</div>`;
  let known;
  const loadFleet = async () => {
    try {
      const agents = await api.get('/api/fleet/agents');
      const joined = agents.filter((a) => known && !known.has(a.id)).map((a) => a.hostname);
      known = new Set(agents.map((a) => a.id));
      if (joined.length && $('#add-seen', el)) $('#add-seen', el).innerHTML = `<b>${esc(joined.join(', '))}</b> is enrolled and listed above.`;
      const c = fleetCounts(agents);
      $('#sum', el).innerHTML = statCard('Agents', c.agents, '', 'enrolled') + statCard('Online', c.online, '', 'heartbeat in the last 3 minutes') + statCard('Isolated', c.isolated, '', 'cut off the network') + statCard('Offline', c.offline, '', 'no recent heartbeat');
      $('#fleet', el).innerHTML = tableHTML({
        head: ['Host', 'Health', 'Isolation', 'Last seen', 'OS and kernel', 'Agent', 'Policy'],
        empty: 'No agents are enrolled yet.',
        rows: agents.map((a) => [
          { h: link(a) + (a.sensor ? ' <span class="badge unk">network sensor</span>' : ''), c: 'wrap-any' }, healthBadge(a), isolationBadge(a),
          { h: `<span title="${esc(fmtTime(a.last_seen))}">${esc(ago(a.last_seen))}</span>`, c: 'm' },
          { h: `${osIcon(a)} ${esc([a.os, a.kernel].filter(Boolean).join(' '))}`, c: 'wrap-any' },
          { h: esc(a.version), c: 'm' }, { h: esc(a.policy_version), c: 'm' },
        ]),
      });
    } catch (e) { $('#fleet', el).innerHTML = errorBanner(e.message); }
  };
  const loadTokens = async () => {
    if (!admin) return;
    try { $('#tokens', el).innerHTML = tokenTable(await api.get('/api/fleet/tokens')); } catch (e) { $('#tokens', el).innerHTML = errorBanner(e.message); }
  };
  let offered = { installers: [], trust: '' };
  // The command and the token stay as they are while the list of agents refreshes.
  const drawAdd = (kind) => {
    for (const b of el.querySelectorAll('[data-kind]')) b.classList.toggle('primary', b.dataset.kind === kind);
    const k = KINDS[kind];
    const files = pick(kind, offered.installers);
    const block = obstacle(location, offered.trust);
    const cmd = files && !(block && block.stop) ? command(kind, location.origin, files) : '';
    const missing = files ? '' : `<p>This server has no program for ${esc(k.label)}. The server's packages bring it. On a server built from source, build it and put it in the agent-installers folder of the data directory as ${esc(Object.values(k.files).join(' or '))}.</p>`;
    $('#add', el).innerHTML = (block ? `<p class="t-bad">${esc(block.text)}</p>` : '') + missing + (cmd ? `<ol class="stack">
        <li>${esc(k.where)}<label class="field">Command<textarea id="add-cmd" rows="5" readonly spellcheck="false">${esc(cmd)}</textarea></label>
          <div class="btns"><button class="primary" id="add-copy">Copy command</button></div></li>
        <li>${admin ? 'When it asks for the enrollment token, paste this one. It works once, for a day.<div id="add-token"><div class="btns"><button id="add-make">Create a token</button></div></div>' : 'When it asks for the enrollment token, paste one that an administrator created for you here.'}</li>
        <li><span id="add-seen">The computer appears under Agents when it has reported, within a minute.</span></li></ol>
        <p class="faint small">The command holds no secret. It downloads ${esc(k.what)} from this server and refuses it unless its SHA-256 is the one below.${kind === 'windows' ? ' It is not signed by a publisher, so Windows may warn about it.' : ''}</p>` : '')
      + `<details><summary class="dim">Files this server offers</summary>${installerTable(offered.installers, tableHTML)}</details>`;
  };
  const loadInstallers = async () => {
    try { offered = await api.get('/api/fleet/installers'); drawAdd('windows'); } catch (e) { $('#add', el).innerHTML = errorBanner(e.message); }
  };
  const copy = async (id, what) => {
    const t = $(id, el);
    try { await navigator.clipboard.writeText(t.value); toast(`${what} copied`); } catch { t.select(); toast(`Press Ctrl+C to copy the selected ${what.toLowerCase()}`); }
  };
  await Promise.all([loadFleet(), loadTokens(), loadInstallers()]);
  const timer = setInterval(loadFleet, 5000);
  return [
    () => clearInterval(timer),
    listen(el, 'click', '[data-kind]', (ev, b) => drawAdd(b.dataset.kind)),
    listen(el, 'click', '#add-copy', () => copy('#add-cmd', 'Command')),
    listen(el, 'click', '#add-token-copy', () => copy('#add-token-value', 'Token')),
    listen(el, 'click', '#add-make', async (ev, b) => {
      const label = KINDS[$('[data-kind].primary', el).dataset.kind].label;
      b.disabled = true;
      try {
        const t = await api.post('/api/fleet/tokens', { label: `${label}, added from the console`, hours: 24, max_uses: 1 });
        $('#add-token', el).innerHTML = `<label class="field">Token, shown once<input id="add-token-value" readonly value="${esc(t.token)}"></label><div class="btns"><button id="add-token-copy">Copy token</button></div>`;
        loadTokens();
      } catch (e) { b.disabled = false; toast(e.message, 'bad'); }
    }),
    listen(el, 'click', '#newtoken', () => tokenDialog(loadTokens)),
    listen(el, 'click', '[data-revoke-token]', async (ev, b) => {
      if (await confirmDialog(`Revoke the enrollment token "${b.dataset.label}"? Agents cannot enroll with it any more; agents already enrolled keep working.`, 'Revoke')
        && await attempt(() => api.del('/api/fleet/tokens/' + encodeURIComponent(b.dataset.revokeToken)), 'Token revoked')) loadTokens();
    }),
  ];
}

// ---- one agent ----

const PKG_LIMIT = 300;

function pkgTable(pkgs, filter) {
  const f = filter.trim().toLowerCase();
  const hit = f ? pkgs.filter((p) => `${p.name} ${p.version}`.toLowerCase().includes(f)) : pkgs;
  return tableHTML({ head: ['Package', 'Version'], empty: 'No package matches.', rows: hit.slice(0, PKG_LIMIT).map((p) => [{ h: esc(p.name), c: 'm' }, { h: esc(p.version), c: 'm' }]) })
    + (hit.length > PKG_LIMIT ? `<p class="faint small">Showing ${PKG_LIMIT} of ${hit.length}; narrow the filter.</p>` : '');
}

function commandRows(d, canDownload) {
  return tableHTML({
    head: ['Action', 'Arguments', 'State', 'By', 'Created', 'Finished', 'Incident', 'Output'],
    empty: 'No commands have been sent to this agent.',
    rows: d.commands.map((c) => [
      esc(c.action), { h: esc(argsSummary(c.args)), c: 'wrap-any m' }, stateBadge(c.state), esc(c.author),
      { h: `<span title="${esc(fmtTime(c.created))}">${esc(ago(c.created))}</span>`, c: 'm' },
      { h: c.finished ? `<span title="${esc(fmtTime(c.finished))}">${esc(ago(c.finished))}</span>` : '<span class="faint">-</span>', c: 'm' },
      c.incident_id ? `<a href="${buildHash(['incidents', c.incident_id])}">incident</a>` : '<span class="faint">-</span>',
      outputHTML(c.output) + (c.file && canDownload ? `<div><a href="/api/fleet/files/${esc(c.file.sha256)}" download>Download file</a> <span class="faint small">${esc(fmtBytes(c.file.size))}</span></div>` : ''),
    ]),
  });
}

function telemetry(a) {
  const s = a.stats || {};
  const cols = Object.entries(s.collectors || {});
  const errs = errorList(s);
  return kv([
    ['CPU', s.cpu_percent === undefined ? '-' : `${esc(Number(s.cpu_percent).toFixed(1))} %`], ['Memory (rss)', s.rss_bytes === undefined ? '-' : esc(fmtBytes(s.rss_bytes))],
    ['Events sent', esc(fmtNum(s.events_sent))], ['Buffered on disk', esc(fmtNum(s.buffered))],
    ['Dropped', Number(s.dropped) > 0 ? `<span class="t-bad">${esc(fmtNum(s.dropped))}</span>` : esc(fmtNum(s.dropped))],
    ['Collectors', cols.length ? cols.map(([k, n]) => `${esc(k)} ${esc(fmtNum(n))}`).join(', ') : '-'],
    ['Collector errors', errs.length ? errs.map((e) => `<span class="t-bad">${esc(e)}</span>`).join('<br>') : 'none'],
  ]);
}

async function detail(ctx, id) {
  const el = ctx.el;
  const respond = canRespond(ctx.me.role);
  const admin = ctx.me.role === 'admin';
  let d = await api.get('/api/fleet/agents/' + encodeURIComponent(id));
  const vulns = () => api.get('/api/fleet/agents/' + encodeURIComponent(id) + '/vulns').catch(() => null);
  let v = await vulns();
  let filter = '';
  const allowed = () => ((((d.policy || {}).policy || {}).live || {}).allowed) || [];
  const draw = () => {
    const a = d.agent;
    const active = respond && !a.revoked;
    const btn = (act, extra = '') => `<button data-act="${act}"${extra}>${esc(ACTIONS[act].label)}</button>`;
    const inv = d.inventory;
    el.innerHTML = pageTitle(a.hostname, `${a.os || ''} ${a.kernel || ''}`.trim(), '<a class="btn" href="#/endpoints">All endpoints</a>')
      + `<div class="grid">
        ${card('Agent', kv([
          ['Health', healthBadge(a)], ['Isolation', isolationBadge(a)], ['Last seen', `${esc(ago(a.last_seen))} (${esc(fmtTime(a.last_seen))})`],
          ['First seen', esc(fmtTime(a.first_seen))], ['Address', esc(a.address || '-')], ['Agent version', esc(a.version)], ['Policy version', esc(a.policy_version)],
          ['Uptime', a.uptime_s === undefined ? '-' : esc(`${Math.floor(a.uptime_s / 3600)}h ${String(Math.floor(a.uptime_s / 60) % 60).padStart(2, '0')}m`)],
          ['Machine id', esc(a.machine_id)], ['Agent id', esc(a.id)],
        ]), { cls: 's5' })}
        ${card('Telemetry', telemetry(a), { cls: 's7', right: 'from the last heartbeat' })}
        ${isWindows(a) ? card('Event log channels', channelTable(a, tableHTML), { cls: 's12', right: 'average since the agent started' }) : ''}
        ${active && a.sensor ? card('Network sensor', `<p class="dim">This computer listens to the network. It has no endpoint agent, so nothing can be run on it from here; download a connection's packets from its flow under Network.</p>${admin ? '<div class="btns"><button class="danger" id="revoke">Revoke sensor</button></div>' : ''}`, { cls: 's12' }) : ''}
        ${active && !a.sensor ? card('Respond', `<div class="btns">${['isolate', 'release', 'kill', 'quarantine', 'restore', 'collect_file', 'triage', 'yara_scan', 'inventory'].map((x) => btn(x)).join('')}${btn('live', allowed().length ? '' : ' disabled title="The policy allows no live commands"')}</div>${admin ? '<div class="btns" style="margin-top:var(--sp-3)"><button class="danger" id="revoke">Revoke agent</button></div>' : ''}`, { cls: 's12', right: 'every action is audited' }) : ''}
        ${a.revoked ? card('Revoked', '<p class="dim">This agent was revoked. Its secret no longer works and its history stays.</p>', { cls: 's12' }) : ''}
        ${a.sensor ? '' : card('Inventory', inv ? `<label class="field">Filter<input id="pkgf" value="${esc(filter)}" placeholder="package name"></label><div id="pkgs">${pkgTable(inv.packages || [], filter)}</div>` : `<p class="empty">No inventory has been collected.</p>${active ? '<div class="btns"><button class="primary" data-act="inventory">Collect inventory</button></div>' : ''}`, { cls: 's12', right: inv ? `${(inv.packages || []).length} packages, collected ${esc(ago(inv.collected))}` : '' })}
        ${a.sensor ? '' : card('Vulnerabilities', vulnTable(v ? { ...v, os: a.os } : null), { cls: 's12', right: v && v.checked ? `${Number(v.kev) || 0} known exploited, ${(v.hits || []).length} in all, checked ${esc(ago(v.checked))}` : '' })}
        ${card('Commands', `<div id="cmds">${commandRows(d, respond)}</div>`, { cls: 's12', right: 'latest 50' })}
      </div>`;
  };
  const reload = async () => { d = await api.get('/api/fleet/agents/' + encodeURIComponent(id)); v = await vulns(); draw(); };
  draw();
  return [
    listen(el, 'input', '#pkgf', (ev, i) => { filter = i.value; $('#pkgs', el).innerHTML = pkgTable((d.inventory || {}).packages || [], filter); }),
    listen(el, 'click', '[data-act]', async (ev, b) => {
      const r = await actionDialog(d.agent, b.dataset.act, { allowed: allowed() });
      if (r) await reload();
    }),
    listen(el, 'click', '#revoke', async () => {
      if (await confirmDialog(`Revoke the agent on ${d.agent.hostname}? Its secret stops working and it can no longer report or take commands. Its history stays. The machine must enroll again with a new token.`, 'Revoke agent')
        && await attempt(() => api.del('/api/fleet/agents/' + encodeURIComponent(id)), 'Agent revoked')) ctx.go('#/endpoints');
    }),
  ];
}

// ---- process tree ----

async function tree(ctx, entityId) {
  const t = await api.get('/api/edr/tree' + qs({ entity_id: entityId }));
  const view = storylineView(t, { me: ctx.me, title: 'Process tree', cls: 's12' });
  const root = (t.processes || []).find((p) => p.entity_id === t.root);
  const ap = analystPanel({ tasks: ['explain_tree'], id: entityId, status: await analystStatus() });
  ctx.el.innerHTML = pageTitle('Process tree', root ? `${root.host}, from ${root.name || root.entity_id}` : entityId, '<a class="btn" href="#/endpoints">All endpoints</a>')
    + `<div class="grid">${t.graph.nodes.length ? view.html() : card('Process tree', '<p class="empty">No process data for this entity.</p>', { cls: 's12' })}${t.graph.nodes.length ? ap.html() : ''}</div>`
    + (t.truncated ? '<p class="faint small">The tree was cut at the server limit.</p>' : '');
  return [view.bind(ctx.el), ap.bind(ctx.el)];
}

export async function render(ctx) {
  const [a, b] = ctx.route.parts;
  try {
    const offs = a === 'tree' && b ? await tree(ctx, b) : a ? await detail(ctx, a) : await list(ctx);
    return () => offs.forEach((f) => f());
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
