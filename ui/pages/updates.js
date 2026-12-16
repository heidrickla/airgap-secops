// Updates: OS and application patching across the appliances and the agents. Rollouts move
// through the rings (canary, sensors, Graylog, agents, server); each box shows its OS snapshot,
// versions, pending updates, last result and next window.
import { api } from '../api.js';
import { esc, fmtNum, fmtBytes, fmtTime, ago } from '../util.js';
import { $, on, card, statCard, tableHTML, pageTitle, errorBanner, modal, attempt, confirmDialog } from '../ui.js';
import {
  RINGS, RING_LABEL, MODES, ringRows, currentRollout, rolloutStatus, outcome, confirmMatches, versionsText,
  safeLink, summaryLine, rolloutBody, settingsBody, shortSha, sortVulns,
} from '../updates-lib.js';

const badge = ([label, cls]) => `<span class="badge ${cls}">${esc(label)}</span>`;

function newsCard(news, isAdmin) {
  const open = news.filter((n) => !n.acknowledged);
  if (!open.length) return '';
  return card('Held for Arch news', `<p class="small">OS updates on these boxes wait until someone has done what the news item asks and acknowledges it here. Nothing past it is applied automatically.</p>` + tableHTML({
    head: ['News item', 'Published', 'Boxes held', ''],
    rows: open.map((n) => {
      const link = safeLink(n.link);
      return [
        link ? `<a href="${esc(link)}" rel="noreferrer" target="_blank">${esc(n.title)}</a>` : esc(n.title),
        { h: esc(fmtTime(n.published)), c: 'm' },
        esc((n.boxes || []).join(', ')),
        isAdmin ? `<button class="ghost" data-ack="${esc(n.link)}" data-title="${esc(n.title)}">Acknowledge</button>` : '',
      ];
    }),
  }), { cls: 's12' });
}

function rolloutCard(rollouts, isAdmin) {
  const r = currentRollout(rollouts);
  if (!r) return card('Rollout', '<p class="empty">No rollouts yet. Start one to move an OS snapshot or a release through the rings.</p>', { cls: 's12' });
  const actions = isAdmin && r.status === 'active' ? `<button class="ghost" data-cancel="${esc(r.id)}">Cancel</button>`
    : isAdmin && r.status === 'halted' ? `<button class="ghost" data-retry="${esc(r.id)}">Retry</button> <button class="ghost" data-cancel="${esc(r.id)}">Cancel</button>` : '';
  const head = `<div class="kv"><span>Target</span><b>${esc(r.kind === 'os' ? 'OS snapshot ' : 'Release ')}${esc(r.target)}${r.rollback ? ' (rollback)' : ''}</b><span>Status</span><b>${badge(rolloutStatus(r.status))}${r.reason ? ` <span class="t-bad">${esc(r.reason)}</span>` : ''}</b><span>Started by</span><b>${esc(r.created_by)} ${esc(ago(new Date(r.created * 1000).toISOString()))}</b></div>`;
  const rows = ringRows(r).map((x) => [
    esc(x.name), badge([x.label, x.cls]), esc(x.members.join(', ') || '-'),
    { h: x.started ? esc(ago(x.started)) : '-', c: 'm' }, esc(x.note),
    x.canApprove && isAdmin ? `<button class="primary" data-approve="${esc(r.id)}" data-ring="${x.ring}">Approve</button>` : '',
  ]);
  return card('Rollout', head + tableHTML({ head: ['Ring', 'Status', 'Members', 'Released', 'Note', ''], rows }), { cls: 's12', right: actions });
}

function boxesCard(d, isAdmin) {
  return card('Appliances', tableHTML({
    head: ['Box', 'Role', 'Ring', 'OS snapshot', 'Versions', 'Pending', 'Reboot', 'Last result', 'Next window', 'Checked in', ''],
    empty: 'No appliance has checked in yet. Install airgap-update on each box (deploy/update/README.md).',
    rows: d.boxes.map((b) => [
      `<b>${esc(b.name)}</b>`, esc(b.role), esc(b.ring ? RING_LABEL[b.ring] : '-'), { h: esc(b.os_snapshot || '-'), c: 'm' },
      esc(versionsText(b.versions)),
      { h: b.pending_count ? `${fmtNum(b.pending_count)}${b.probe_snapshot ? ` <span class="faint">at ${esc(b.probe_snapshot)}</span>` : ''}` : '0', c: 'n' },
      b.reboot_required ? badge(['Needed', 'warn']) : '-',
      b.last_outcome ? `${badge(outcome(b.last_outcome))} <span class="small">${esc(b.last_result || '')}</span>` : '-',
      { h: esc(b.next_window ? fmtTime(b.next_window) : '-'), c: 'm' },
      { h: b.stale ? `<span class="t-bad">${esc(ago(b.last_checkin_at))}</span>` : esc(ago(b.last_checkin_at)), c: 'm' },
      isAdmin ? `<button class="ghost" data-patch="${esc(b.name)}">Patch now</button>` : '',
    ]),
  }), { cls: 's12' });
}

function agentsCard(d) {
  return card('Endpoint agents', tableHTML({
    head: ['Host', 'OS', 'Version', 'Online', 'Last update result'],
    empty: 'No agents are enrolled.',
    rows: d.agents.map((a) => [esc(a.hostname), esc(a.os), { h: esc(a.version), c: 'm' }, a.online ? badge(['Online', 'ok']) : badge(['Offline', 'bad']), esc(a.last_result ? `${a.last_result} ${ago(a.last_result_at)}` : '-')]),
  }), { cls: 's6' });
}

function vulnsCard(v) {
  return card('Vulnerable packages', tableHTML({
    head: ['Box', 'Package', 'Installed', 'Fixed in', 'Severity', 'Advisory', 'Fixed by snapshot'],
    empty: 'No installed package matches the Arch security tracker.',
    rows: sortVulns(v).slice(0, 200).map((x) => [
      esc(x.box), `<b>${esc(x.package)}</b>${x.kev ? ' <span class="badge bad">KEV</span>' : ''}`, { h: esc(x.installed), c: 'm' }, { h: esc(x.fixed || 'open'), c: 'm' },
      esc(x.severity), esc([x.advisory, ...(x.cves || [])].filter(Boolean).join(' ')), { h: esc(x.fixed_by_snapshot || '-'), c: 'm' },
    ]),
  }), { cls: 's6', right: `${v.length} findings` });
}

function settingsCard(s, boxes, isAdmin) {
  const sensors = boxes.filter((b) => b.role === 'sensor').map((b) => b.name);
  const dis = isAdmin ? '' : ' disabled';
  const modeSel = (r) => `<label class="field">${esc(RING_LABEL[r])}<select data-mode="${r}"${dis}>${MODES.map((m) => `<option${(s.modes || {})[r] === m ? ' selected' : ''}>${m}</option>`).join('')}</select></label>`;
  return card('Ring settings', `<form id="rings" class="stack">
      <div class="grid">${RINGS.map((r) => `<div class="s4">${modeSel(r)}</div>`).join('')}
      <div class="s4"><label class="field">Canary sensor<select name="canary"${dis}><option value="">First sensor by name</option>${sensors.map((n) => `<option${s.canary === n ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></label></div>
      <div class="s4"><label class="field">OS soak (hours)<input name="soak_os" type="number" min="0" max="720" step="0.5" value="${esc(String(s.soak_os_hours))}"${dis}></label></div>
      <div class="s4"><label class="field">Application soak (hours)<input name="soak_app" type="number" min="0" max="720" step="0.5" value="${esc(String(s.soak_app_hours))}"${dis}></label></div></div>
      ${isAdmin ? '<div class="btns"><button class="primary" type="submit">Save</button></div>' : ''}</form>
      <p class="faint small">A ring is released only after the one before it has soaked with no failures, crashes, missing check-ins, event-rate drops or new alerts on its members.</p>`, { cls: 's6' });
}

function bundlesCard(b, isAdmin) {
  const form = isAdmin ? `<form id="up" class="stack"><label class="field">Release bundle (.agb)<input type="file" name="file" accept=".agb" required></label>
      <div class="btns"><button class="primary" type="submit">Upload and verify</button></div><div id="upres" class="small" role="status"></div></form>` : '';
  return card('Release bundles', (b.key_id ? `<p class="small">Pinned release key <b>${esc(b.key_id)}</b>. Bundles signed by any other key are refused.</p>` : '<div class="banner error"><div><b>No release key pinned</b><span>Set updates.public_key_file; no bundle is accepted until then.</span></div></div>') + tableHTML({
    head: ['Version', 'sha256', 'Received', 'From', 'Size'],
    empty: 'No bundles yet. Upload one, or drop it in the inbox folder.',
    rows: b.bundles.map((x) => [`<b>${esc(x.version)}</b>`, { h: esc(shortSha(x.sha256)), c: 'm' }, { h: esc(ago(new Date(x.received * 1000).toISOString())), c: 'm' }, esc(x.source), { h: fmtBytes(x.size), c: 'n' }]),
  }) + form, { cls: 's6' });
}

function historyCard(h) {
  return card('Recent steps', tableHTML({
    head: ['When', 'Box', 'Kind', 'Target', 'Step', 'Result', 'Detail'],
    empty: 'No update steps reported yet.',
    rows: h.slice(0, 50).map((x) => [{ h: esc(ago(new Date(x.time * 1000).toISOString())), c: 'm' }, esc(x.box), esc(x.kind), { h: esc(x.target), c: 'm' }, esc(x.step), badge(outcome(x.outcome)), `<span class="small">${esc(x.detail)}</span>`]),
  }), { cls: 's6' });
}

function patchNowDialog(name, done) {
  modal(`<h3>Patch ${esc(name)} now</h3><p>The box applies its OS target at its next check-in and reboots straight away, outside its window and ahead of its ring. Type the box's name to confirm.</p>
    <label class="field">Box name<input id="pn" autocomplete="off"></label>
    <div class="btns"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes disabled>Patch now</button></div>`, (d) => {
    const input = $('#pn', d);
    const yes = $('[data-yes]', d);
    input.oninput = () => { yes.disabled = !confirmMatches(input.value, name); };
    $('[data-no]', d).onclick = () => d.close();
    yes.onclick = async () => {
      if (!confirmMatches(input.value, name)) return;
      const ok = await attempt(() => api.post(`/api/updates/boxes/${encodeURIComponent(name)}/patch-now`, { confirm: input.value.trim() }), `${name} patches at its next check-in`);
      if (ok) { d.close(); done(); }
    };
  });
}

function newRolloutDialog(bundles, done) {
  modal(`<h3>Start a rollout</h3><div class="stack">
    <label class="field">Kind<select id="nk"><option value="os">OS snapshot</option><option value="app">Application release</option></select></label>
    <label class="field" id="nt-f">Snapshot date<input id="nt" placeholder="YYYY-MM-DD"></label>
    <label class="field" id="nb-f" hidden>Release<select id="nb">${bundles.map((b) => `<option value="${esc(b.sha256)}">${esc(b.version)} (${esc(shortSha(b.sha256))})</option>`).join('')}</select></label>
    <label><input type="checkbox" id="nr"> This is a rollback to an older target</label>
    <div id="nerr" class="small t-bad" role="alert"></div></div>
    <div class="btns"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Start</button></div>`, (d) => {
    const kind = $('#nk', d);
    kind.onchange = () => { $('#nt-f', d).hidden = kind.value !== 'os'; $('#nb-f', d).hidden = kind.value !== 'app'; };
    $('[data-no]', d).onclick = () => d.close();
    $('[data-yes]', d).onclick = async () => {
      const r = rolloutBody({ kind: kind.value, target: $('#nt', d).value, bundle: $('#nb', d).value, rollback: $('#nr', d).checked });
      if (r.error) { $('#nerr', d).textContent = r.error; return; }
      const ok = await attempt(() => api.post('/api/updates/rollouts', r.body), 'Rollout started');
      if (ok) { d.close(); done(); }
    };
  });
}

export async function render(ctx) {
  const el = ctx.el;
  const isAdmin = ctx.me && ctx.me.role === 'admin';
  const draw = async () => {
    try {
      const [s, boxes, rollouts, settings, bundles, vulns, news, history] = await Promise.all([
        api.get('/api/updates/summary'), api.get('/api/updates/boxes'), api.get('/api/updates/rollouts'), api.get('/api/updates/settings'),
        api.get('/api/updates/bundles'), api.get('/api/updates/vulns'), api.get('/api/updates/news'), api.get('/api/updates/history?limit=50'),
      ]);
      const actions = isAdmin ? '<button class="primary" data-new>Start rollout</button>' : '';
      el.innerHTML = pageTitle('Updates', 'Patching for the appliances, the application and the agents', actions)
        + `<div class="grid">
          ${statCard('OS updates', fmtNum(s.os_updates_available), '', esc(summaryLine(s)))}
          ${statCard('Security fixes', fmtNum(s.os_security_updates), '', `${fmtNum(s.vulnerable_packages)} vulnerable packages installed`)}
          ${statCard('Failing', fmtNum(s.boxes_failing), '', `waiting for a reboot: ${fmtNum(s.reboot_required)}`)}
          ${statCard('Held for news', fmtNum(s.held_news), '', `rollouts running: ${fmtNum(s.active_rollouts)}`)}
          ${newsCard(news.news, isAdmin)}
          ${rolloutCard(rollouts.rollouts, isAdmin)}
          ${boxesCard(boxes, isAdmin)}
          ${vulnsCard(vulns.vulns)}
          ${agentsCard(boxes)}
          ${settingsCard(settings, boxes.boxes, isAdmin)}
          ${bundlesCard(bundles, isAdmin)}
          ${historyCard(history.history)}
        </div>`;
      wire(bundles.bundles, boxes.boxes);
    } catch (e) { el.innerHTML = errorBanner(e.message); }
  };
  const wire = (bundleList) => {
    const rings = $('#rings', el);
    if (rings && isAdmin) {
      rings.onsubmit = async (e) => {
        e.preventDefault();
        const modes = {};
        for (const r of RINGS) modes[r] = $(`[data-mode="${r}"]`, rings).value;
        const r = settingsBody({ modes, soakOs: rings.soak_os.value, soakApp: rings.soak_app.value, canary: rings.canary.value });
        if (r.error) { await attempt(() => Promise.reject(new Error(r.error))); return; }
        if (await attempt(() => api.put('/api/updates/settings', r.body), 'Ring settings saved')) draw();
      };
    }
    const up = $('#up', el);
    if (up) {
      up.onsubmit = async (e) => {
        e.preventDefault();
        const res = $('#upres', el);
        res.textContent = 'Uploading and verifying...';
        try {
          const r = await api.post('/api/updates/bundles', new FormData(e.target));
          res.innerHTML = `<span class="t-ok">Release ${esc(r.bundle.version)} verified and stored.</span>`;
          draw();
        } catch (err) { res.innerHTML = `<span class="t-bad">${esc(err.message || String(err))}</span>`; }
      };
    }
    const nb = $('[data-new]', el);
    if (nb) nb.onclick = () => newRolloutDialog(bundleList, draw);
  };
  on(el, 'click', '[data-patch]', (_, t) => patchNowDialog(t.dataset.patch, draw));
  on(el, 'click', '[data-approve]', async (_, t) => {
    if (!(await confirmDialog(`Release ${RING_LABEL[t.dataset.ring]} for this rollout?`, 'Approve'))) return;
    if (await attempt(() => api.post(`/api/updates/rollouts/${encodeURIComponent(t.dataset.approve)}/approve`, { ring: t.dataset.ring }), 'Ring approved')) draw();
  });
  on(el, 'click', '[data-cancel]', async (_, t) => {
    if (!(await confirmDialog('Cancel this rollout? Boxes already updated stay on its target.', 'Cancel rollout'))) return;
    if (await attempt(() => api.post(`/api/updates/rollouts/${encodeURIComponent(t.dataset.cancel)}/cancel`), 'Rollout cancelled')) draw();
  });
  on(el, 'click', '[data-retry]', async (_, t) => {
    if (await attempt(() => api.post(`/api/updates/rollouts/${encodeURIComponent(t.dataset.retry)}/retry`), 'Rollout resumed')) draw();
  });
  on(el, 'click', '[data-ack]', async (_, t) => {
    if (!(await confirmDialog(`Acknowledge "${t.dataset.title}"? Do what it asks on the held boxes first: their updates go on at the next check-in.`, 'Acknowledge'))) return;
    if (await attempt(() => api.post('/api/updates/news/ack', { link: t.dataset.ack, title: t.dataset.title }), 'Acknowledged')) draw();
  });
  await draw();
}
