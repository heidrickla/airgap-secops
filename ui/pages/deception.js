// Deception: decoy listeners per host with their status, honeytokens with where
// they are planted and when they were last touched, and the timeline of touches.
// Admins add and remove decoys and tokens; analysts may download a token's file.
import { api, qs } from '../api.js';
import { esc, fmtTime, ago, fmtNum, buildHash, incNumber, sevBadge } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, $, on, attempt, confirmDialog, modal, toast } from '../ui.js';
import { protocolLabel, kindLabel, listenerStatusBadge, tokenPlace, availableKinds, sourceText, touchFacts, parsePort } from '../deception-lib.js';

const when = (t) => (t ? `<span title="${esc(fmtTime(t))}">${esc(ago(t))}</span>` : '<span class="faint">never</span>');
const kv = (rows) => `<div class="kv">${rows.map(([k, v]) => `<span>${esc(k)}</span><b class="wrap-any">${v}</b>`).join('')}</div>`;

function touchTable(touches, { compact = false } = {}) {
  return tableHTML({
    head: compact ? ['Time', 'What', 'Source', 'Details'] : ['Time', 'What', 'Target', 'Host', 'Source', 'Details', 'Incident'],
    empty: 'Nothing has touched a decoy or a token yet.',
    rows: touches.map((t) => {
      const facts = touchFacts(t).map(([k, v]) => `<span class="faint">${esc(k)}</span> ${esc(v)}`).join('<br>');
      const what = `<span class="badge violet">${esc(t.kind.replace('deception.', ''))}</span> ${esc(t.action || '')}`;
      const src = t.src_ip ? `<a class="ent" href="${buildHash(['entities', 'ip:' + t.src_ip])}">${esc(sourceText(t))}</a>` : '<span class="faint">local</span>';
      const details = `<div class="wrap-any">${esc(t.summary)}</div>${facts ? `<div class="small">${facts}</div>` : ''}`;
      if (compact) return [{ h: when(t.time), c: 'm' }, what, src, details];
      const inc = (t.incidents || [])[0];
      return [
        { h: when(t.time), c: 'm' }, what, esc(t.target || t.token_id || t.listener_id || '-'), esc(t.host), src, details,
        inc ? `<a href="${buildHash(['incidents', inc.id])}" title="${esc(inc.title)}">${esc(incNumber(inc.number))}</a> ${sevBadge(inc.severity)}` : '<span class="faint">none open</span>',
      ];
    }),
  });
}

function listenerTable(list, admin) {
  return tableHTML({
    head: ['Host', 'Decoy', 'Service', 'Status', 'Touches', 'Last touched', ''],
    empty: 'No decoy listeners yet.' + (admin ? ' Add one to a host with an agent.' : ''),
    rows: list.map((l) => [
      l.hostname ? `<a href="${buildHash(['endpoints', l.agent_id])}">${esc(l.hostname)}</a>` : esc(l.agent_id),
      esc(l.name),
      { h: `${esc(protocolLabel(l.protocol))} on ${esc(l.bind)}:${esc(l.port)}`, c: 'm' },
      listenerStatusBadge(l),
      { h: fmtNum(l.touches), c: 'n' },
      when(l.last_touched),
      admin ? `<div class="btns"><button data-toggle="${esc(l.id)}" data-on="${l.enabled ? '' : '1'}">${l.enabled ? 'Disable' : 'Enable'}</button><button class="danger" data-del-listener="${esc(l.id)}" data-name="${esc(l.name)}">Remove</button></div>` : '',
    ]),
  });
}

function tokenTable(list, me) {
  const admin = me.role === 'admin';
  const canDownload = me.role !== 'viewer';
  return tableHTML({
    head: ['Label', 'Kind', 'Where', 'Touches', 'Last touched', ''],
    empty: 'No honeytokens yet.' + (admin ? ' Create one to plant on a host or hand out.' : ''),
    rows: list.map((t) => [
      `<a href="${buildHash(['deception', 'token', t.id])}">${esc(t.label)}</a>`,
      esc(kindLabel(t.kind)),
      { h: esc(tokenPlace(t)), c: 'wrap-any m' },
      { h: fmtNum(t.touches), c: 'n' },
      when(t.last_touched),
      `<div class="btns">${canDownload && t.kind !== 'dns' && t.kind !== 'url' ? `<a class="btn" href="/api/deception/tokens/${encodeURIComponent(t.id)}/file" download>Download</a>` : ''}${admin ? `<button class="danger" data-del-token="${esc(t.id)}" data-name="${esc(t.label)}">Remove</button>` : ''}</div>`,
    ]),
  });
}

function listenerDialog(overview, agents, onDone) {
  const protos = overview.protocols || [];
  modal(`<h3>New decoy listener</h3><div class="stack">
      <label class="field">Host<select id="dl-agent">${agents.map((a) => `<option value="${esc(a.id)}">${esc(a.hostname)}${a.online ? '' : ' (offline)'}</option>`).join('')}</select></label>
      <label class="field">Service<select id="dl-proto">${protos.map((p) => `<option value="${esc(p.protocol)}" data-port="${esc(p.default_port)}">${esc(protocolLabel(p.protocol))} (port ${esc(p.default_port)})</option>`).join('')}</select></label>
      <label class="field">Port (empty: the service's usual port)<input id="dl-port" inputmode="numeric" placeholder="22"></label>
      <label class="field">Bind address<input id="dl-bind" value="0.0.0.0"></label>
      <label class="field">Name<input id="dl-name" placeholder="backup-nas ssh"></label>
      <label class="field">Banner or version (optional)<input id="dl-banner" maxlength="200" placeholder="SSH-2.0-OpenSSH_9.6p1"></label>
      <label class="field">Host name it claims (optional)<input id="dl-hostname" placeholder="nas01"></label>
      <p class="small faint">The agent binds the port and then drops to an unprivileged user before reading from the network. Every connection becomes a high-severity alert.</p>
      <p id="dl-err" class="t-bad small"></p></div>
      <div class="btns"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Add decoy</button></div>`, (m) => {
    $('[data-no]', m).onclick = () => m.close();
    $('#dl-proto', m).onchange = (e) => { $('#dl-port', m).placeholder = e.target.selectedOptions[0].dataset.port; };
    $('[data-yes]', m).onclick = async () => {
      const port = parsePort($('#dl-port', m).value);
      if (Number.isNaN(port)) { $('#dl-err', m).textContent = 'The port is a number from 1 to 65535.'; return; }
      const opt = (id) => $(id, m).value.trim() || undefined;
      const body = { agent_id: $('#dl-agent', m).value, protocol: $('#dl-proto', m).value, port: port ?? undefined, bind: opt('#dl-bind'), name: opt('#dl-name'), banner: opt('#dl-banner'), hostname: opt('#dl-hostname') };
      try { await api.post('/api/deception/listeners', body); m.close(); onDone(); } catch (e) { $('#dl-err', m).textContent = e.message || 'The request failed'; }
    };
  });
}

function tokenDialog(overview, agents, onDone) {
  const kinds = availableKinds(overview);
  modal(`<h3>New honeytoken</h3><div class="stack">
      <label class="field">Kind<select id="tk-kind">${kinds.map((k) => `<option value="${esc(k.kind)}"${k.ok ? '' : ' disabled'} data-file="${k.file ? '1' : ''}" data-path="${esc(k.default_path || '')}">${esc(kindLabel(k.kind))}${k.why ? ` (${esc(k.why)})` : ''}</option>`).join('')}</select></label>
      <label class="field">Label<input id="tk-label" placeholder="billing server .env"></label>
      <div id="tk-file" class="stack">
        <label class="field">Plant on<select id="tk-agent"><option value="">nowhere; I will download and place it</option>${agents.map((a) => `<option value="${esc(a.id)}">${esc(a.hostname)}</option>`).join('')}</select></label>
        <label class="field">Path on the host<input id="tk-path"></label>
        <label class="field" id="tk-format-f" hidden>Document format<select id="tk-format"><option value="html">HTML page</option><option value="docx">Word document</option></select></label>
      </div>
      <p class="small faint">Every secret in a token is random and fake. A planted file alerts when anything opens, reads, copies or changes it; canary names and URLs alert when they are looked up or fetched.</p>
      <p id="tk-err" class="t-bad small"></p></div>
      <div class="btns"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Create token</button></div>`, (m) => {
    const sync = () => {
      const o = $('#tk-kind', m).selectedOptions[0];
      $('#tk-file', m).hidden = !o || !o.dataset.file;
      $('#tk-format-f', m).hidden = !o || o.value !== 'document';
      const docx = o && o.value === 'document' && $('#tk-format', m).value === 'docx';
      $('#tk-path', m).placeholder = o ? (docx ? o.dataset.path.replace(/\.html$/, '.docx') : o.dataset.path) : '';
    };
    const first = kinds.find((k) => k.ok);
    if (first) $('#tk-kind', m).value = first.kind;
    sync();
    $('#tk-kind', m).onchange = sync;
    $('#tk-format', m).onchange = sync;
    $('[data-no]', m).onclick = () => m.close();
    $('[data-yes]', m).onclick = async () => {
      const kind = $('#tk-kind', m).value;
      const label = $('#tk-label', m).value.trim();
      if (!label) { $('#tk-err', m).textContent = 'Give the token a label.'; return; }
      const body = { kind, label };
      const k = kinds.find((x) => x.kind === kind);
      if (k && k.file) {
        if ($('#tk-agent', m).value) { body.agent_id = $('#tk-agent', m).value; if ($('#tk-path', m).value.trim()) body.path = $('#tk-path', m).value.trim(); }
        if (kind === 'document') body.format = $('#tk-format', m).value;
      }
      try { await api.post('/api/deception/tokens', body); m.close(); onDone(); } catch (e) { $('#tk-err', m).textContent = e.message || 'The request failed'; }
    };
  });
}

async function tokenDetail(ctx, id) {
  const el = ctx.el;
  const t = await api.get('/api/deception/tokens/' + encodeURIComponent(id));
  el.innerHTML = pageTitle(t.label, kindLabel(t.kind), '<a class="btn" href="#/deception">Back to deception</a>')
    + `<div class="grid">${card('Token', kv([
      ['Kind', esc(kindLabel(t.kind))], ['Where', esc(tokenPlace(t))], ['Identifies as', esc(t.summary)],
      ['Canary name', t.dns_name ? esc(t.dns_name) : '-'], ['Canary URL', t.url ? esc(t.url) : '-'],
      ['Created', `${esc(fmtTime(t.created))} by ${esc(t.created_by)}`], ['Touches', fmtNum(t.touches)], ['Last touched', when(t.last_touched)],
    ]), { cls: 's4' })}${card('Touch history', touchTable(t.touch_history || [], { compact: true }), { cls: 's8' })}</div>`;
}

async function main(ctx) {
  const el = ctx.el;
  const admin = ctx.me.role === 'admin';
  const actions = admin ? '<button id="new-listener">New decoy</button><button class="primary" id="new-token">New honeytoken</button>' : '';
  el.innerHTML = pageTitle('Deception', 'Decoy services and honeytokens; every touch is a high-severity alert', actions)
    + `<div id="off"></div><div class="grid"><div id="sum" class="contents"></div>
      ${card('Decoy listeners', '<div id="listeners"></div>', { cls: 's12' })}
      ${card('Honeytokens', '<div id="tokens"></div>', { cls: 's12' })}
      ${card('Touches', '<div id="touches"></div>', { cls: 's12' })}</div>`;
  let overview = null;
  let agents = [];
  const load = async () => {
    try {
      const [o, ls, ts, tc] = await Promise.all([
        api.get('/api/deception'), api.get('/api/deception/listeners'), api.get('/api/deception/tokens'), api.get('/api/deception/touches' + qs({ limit: 100 })),
      ]);
      overview = o;
      const s = o.summary;
      $('#off', el).innerHTML = o.enabled ? '' : '<div class="banner stale"><div><b>Deception is off</b><span>The server configuration has [deception] enabled = false: agents get no decoys or tokens and nothing is recorded.</span></div></div>';
      $('#sum', el).innerHTML = statCard('Decoys', s.listeners_enabled, '', `${fmtNum(s.listeners)} defined`)
        + statCard('Honeytokens', s.tokens, '', 'files, names and URLs')
        + statCard('Touches', s.touches_24h ? `<span class="t-bad">${fmtNum(s.touches_24h)}</span>` : '0', '', 'in the last 24 hours')
        + statCard('Sources', s.sources_24h, '', s.last_touch ? `last touch ${esc(ago(s.last_touch))}` : 'no touches yet');
      $('#listeners', el).innerHTML = listenerTable(ls, admin);
      $('#tokens', el).innerHTML = tokenTable(ts, ctx.me);
      $('#touches', el).innerHTML = touchTable(tc);
    } catch (e) { $('#listeners', el).innerHTML = errorBanner(e.message); }
  };
  const fleet = async () => { try { agents = await api.get('/api/fleet/agents'); } catch { agents = []; } return agents; };
  if (admin) {
    $('#new-listener', el).onclick = async () => {
      if (!overview) return;
      if (!(await fleet()).length) { toast('Enroll an agent first: decoys run on agents.', 'bad'); return; }
      listenerDialog(overview, agents, () => { load(); toast('Decoy added; the agent picks it up with its next policy fetch'); });
    };
    $('#new-token', el).onclick = async () => {
      if (!overview) return;
      await fleet();
      tokenDialog(overview, agents, () => { load(); toast('Honeytoken created'); });
    };
  }
  on(el, 'click', '[data-toggle]', async (ev, b) => {
    if (await attempt(() => api.patch('/api/deception/listeners/' + encodeURIComponent(b.dataset.toggle), { enabled: !!b.dataset.on }), b.dataset.on ? 'Decoy enabled' : 'Decoy disabled')) load();
  });
  on(el, 'click', '[data-del-listener]', async (ev, b) => {
    if (!(await confirmDialog(`Remove the decoy ${b.dataset.name}? The agent stops it with its next policy fetch.`, 'Remove'))) return;
    if (await attempt(() => api.del('/api/deception/listeners/' + encodeURIComponent(b.dataset.delListener)), 'Decoy removed')) load();
  });
  on(el, 'click', '[data-del-token]', async (ev, b) => {
    if (!(await confirmDialog(`Remove the honeytoken ${b.dataset.name}? A planted file is taken back if nobody changed it; its touch history stays.`, 'Remove'))) return;
    if (await attempt(() => api.del('/api/deception/tokens/' + encodeURIComponent(b.dataset.delToken)), 'Honeytoken removed')) load();
  });
  await load();
  const timer = setInterval(load, 30000);
  return () => clearInterval(timer);
}

export async function render(ctx) {
  try {
    if (ctx.route.parts[0] === 'token' && ctx.route.parts[1]) return await tokenDetail(ctx, ctx.route.parts[1]);
    return await main(ctx);
  } catch (e) { ctx.el.innerHTML = errorBanner(e.message); }
}
