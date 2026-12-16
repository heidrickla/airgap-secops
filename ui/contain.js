// Network containment through UniFi, shared by the alert, incident, asset, flow and intel pages
// and the Containment page: the Contain and Blackhole dialogs, where a client is connected, time
// left and badges. The server decides what is protected; the UI shows its reason and never offers
// a block it refuses.
import { api, qs } from './api.js';
import { esc, fmtTime, fmtMinutes, ago } from './util.js';
import { modal, toast, $ } from './ui.js';

export const canContain = (role) => role === 'analyst' || role === 'admin';

// 60 -> "1 hour", 4320 -> "3 days", 90 -> "90 minutes".
export function durationText(min) {
  const m = Number(min);
  if (!Number.isFinite(m) || m <= 0) return '-';
  const unit = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  if (m % 1440 === 0) return unit(m / 1440, 'day');
  if (m % 60 === 0) return unit(m / 60, 'hour');
  return unit(m, 'minute');
}

// Seconds until the containment lifts itself, as the Containment page shows it.
export function timeLeftText(seconds) {
  if (seconds === null || seconds === undefined) return '-';
  const s = Number(seconds);
  if (!Number.isFinite(s)) return '-';
  if (s <= 0) return 'lifting now';
  return fmtMinutes(Math.ceil(s / 60)) + ' left';
}

const STATE_CLASS = { pending: 'warn', active: 'bad', released: 'ok', expired: 'ok', rejected: 'unk', failed: 'bad', lapsed: 'unk' };
export const stateBadge = (s) => `<span class="badge ${STATE_CLASS[s] || 'unk'}${s === 'active' ? ' solid' : ''}">${esc(s)}</span>`;
export const actionLabel = (a) => (a === 'quarantine' ? 'Quarantine' : a === 'blackhole' ? 'Blackhole' : 'Block');

// Where UniFi sees the client: "Wi-Fi via U6 Pro - Office (FBI)", "switch Rack switch port 7".
export function whereText(c) {
  if (!c) return 'not known to UniFi';
  const up = c.uplink;
  let where;
  if (up && up.kind === 'ap') where = `Wi-Fi via ${up.name || up.mac}${up.ssid ? ` (${up.ssid})` : ''}`;
  else if (up && up.kind === 'switch') where = `switch ${up.name || up.mac}${up.port ? ` port ${up.port}` : ''}`;
  else where = c.wired ? 'wired' : 'Wi-Fi';
  const net = c.network ? `, network ${c.network}` : '';
  return c.online ? where + net : `offline${net}${c.last_seen ? `, last seen ${ago(new Date(c.last_seen * 1000).toISOString())}` : ''}`;
}

export const clientLabel = (c) => (c ? c.label || c.name || c.hostname || c.ip || c.mac : '');

// The dialog's choice list from /api/contain/candidates: protected or already contained
// clients are listed but cannot be chosen, with the reason beside them.
export function candidateOptions(cands) {
  return (cands || []).filter((x) => x.client).map((x) => {
    const c = x.client;
    const open = c.containment && ['active', 'pending'].includes(c.containment.state);
    const why = c.protected ? c.reason : open ? `already ${c.containment.state === 'pending' ? 'waiting for approval' : 'contained'}` : '';
    return { mac: c.mac, ip: c.ip || '', name: clientLabel(c), label: `${clientLabel(c)} (${c.mac}${c.ip ? ', ' + c.ip : ''})`, where: whereText(c), disabled: !!why, why, entity: `${x.entity.kind}:${x.entity.value}` };
  });
}

// What the confirm text says before anything happens.
export function describeContain({ action = 'block', label = 'this client', minutes, quarantineIp } = {}) {
  const t = durationText(minutes);
  return action === 'quarantine'
    ? `Move ${label} to the quarantine network${quarantineIp ? ` at ${quarantineIp}` : ''} for ${t}. UniFi disconnects it so it rejoins there; its old settings are put back afterwards.`
    : `Block ${label} at the UniFi gateway for ${t}. It loses all network access, wired and Wi-Fi, and is unblocked automatically when the time is up.`;
}

// The Contain dialog. `target` is {mac?, ip?, label?} for a known client (asset page), with
// `alerts` naming it to choose from, since every containment names its alert or incident;
// otherwise the dialog lists the alert's or incident's devices. Resolves to the Containment or undefined.
export async function containDialog({ alertId = '', incidentId = '', target = null, alerts = [] } = {}) {
  let status;
  try { status = await api.get('/api/contain/status'); } catch (e) { toast(e.message || 'Containment is unavailable', 'bad'); return undefined; }
  if (!status.enabled) {
    modal(`<h3>Contain</h3><p>Network containment is off. An administrator turns it on with <span class="mono">[unifi] enabled = true</span> in the server config.</p><div class="btns"><button class="primary" data-no>Close</button></div>`, (m) => { $('[data-no]', m).onclick = () => m.close(); });
    return undefined;
  }
  let options = [];
  let problem = '';
  if (target) {
    try {
      const chk = await api.get('/api/contain/check' + qs({ mac: target.mac, ip: target.ip }));
      const why = chk.protected ? chk.reason : chk.open ? `already ${chk.open.state === 'pending' ? 'waiting for approval' : 'contained'}` : '';
      const name = target.label || clientLabel(chk.client) || target.mac;
      options = [{ mac: chk.mac || target.mac, ip: chk.ip || target.ip || '', name, label: name, where: whereText(chk.client), disabled: !!why, why }];
    } catch (e) { problem = e.message; }
  } else {
    try {
      const c = await api.get('/api/contain/candidates' + qs({ alert: alertId, incident: alertId ? '' : incidentId }));
      if (c.error) problem = c.error;
      options = candidateOptions(c.candidates);
    } catch (e) { problem = e.message; }
  }
  const usable = options.filter((o) => !o.disabled);
  const durations = status.durations && status.durations.length ? status.durations : [status.default_minutes || 60];
  const list = options.length
    ? options.map((o, i) => `<label class="check${o.disabled ? ' faint' : ''}"><input type="radio" name="cc-t" value="${i}"${o.disabled ? ' disabled' : ''}${o === usable[0] ? ' checked' : ''}><span><b>${esc(o.label)}</b><br><span class="small dim">${esc(o.where)}</span>${o.why ? `<br><span class="small t-bad">Cannot be contained: ${esc(o.why)}</span>` : ''}</span></label>`).join('')
    : `<p class="empty">${esc(problem || 'None of the devices this names is a UniFi client.')}</p>`;
  return new Promise((resolve) => {
    let result;
    const d = modal(`<h3>Contain a device</h3>
      <div class="stack">
        <div class="stack" id="cc-list" role="radiogroup" aria-label="Device">${list}</div>
        ${usable.length ? `<label class="field">Action<select id="cc-act"><option value="block">Block at the gateway</option>${status.quarantine ? '<option value="quarantine">Move to the quarantine network</option>' : ''}</select></label>
        <label class="field">Lift automatically after<select id="cc-min">${durations.map((m) => `<option value="${m}"${m === status.default_minutes ? ' selected' : ''}>${esc(durationText(m))}</option>`).join('')}</select></label>
        ${!alertId && !incidentId ? `<label class="field">For alert<select id="cc-alert">${alerts.map((a) => `<option value="${esc(a.id)}">${esc(a.title)}, ${esc(fmtTime(a.time))}</option>`).join('')}</select></label>` : ''}
        <label class="field">Reason<input id="cc-why" placeholder="What makes this device a threat?"></label>
        <p id="cc-say" class="dim"></p>` : ''}
        <p id="cc-err" class="t-bad small"></p>
      </div>
      <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button>${usable.length ? '<button class="danger" data-yes>Contain</button>' : ''}</div>`, (m) => {
      const chosen = () => { const r = $('input[name="cc-t"]:checked', m); return r ? options[Number(r.value)] : null; };
      const say = () => {
        const o = chosen();
        const s = $('#cc-say', m);
        if (s) s.textContent = o ? describeContain({ action: $('#cc-act', m).value, label: o.name, minutes: Number($('#cc-min', m).value) }) : 'Choose a device.';
      };
      m.addEventListener('change', say);
      say();
      $('[data-no]', m).onclick = () => m.close();
      const yes = $('[data-yes]', m);
      if (yes) yes.onclick = async () => {
        const o = chosen();
        if (!o) { $('#cc-err', m).textContent = 'Choose a device.'; return; }
        const body = { mac: o.mac, ip: o.ip || undefined, action: $('#cc-act', m).value, minutes: Number($('#cc-min', m).value), reason: $('#cc-why', m).value.trim() || undefined };
        if (alertId) body.alert_id = alertId; else if (incidentId) body.incident_id = incidentId; else if ($('#cc-alert', m)) body.alert_id = $('#cc-alert', m).value;
        try {
          result = await api.post('/api/contain', body);
          toast(`${result.action === 'quarantine' ? 'Quarantined' : 'Blocked'} ${result.label || result.mac} for ${durationText(result.minutes)}`);
          m.close();
        } catch (e) {
          $('#cc-err', m).textContent = e.message || 'The request failed';
        }
      };
    });
    d.addEventListener('close', () => resolve(result));
  });
}

// The asset page's card: where the device is connected, whether it may be contained, its history.
export function connectionCardBody(d, role, alertCount = 0) {
  if (!d || !d.enabled) return '<p class="empty">Network containment is off ([unifi] in the server config).</p>';
  if (d.error) return `<p class="t-bad small">UniFi could not be read: ${esc(d.error)}</p>`;
  const c = d.client;
  const kv = c
    ? `<div class="kv"><span>UniFi name</span><b>${esc(d.label || clientLabel(c))}</b><span>Connected</span><b>${esc(whereText(c))}</b><span>Address</span><b>${esc(c.ip || '-')}${c.fixed_ip ? ' <span class="badge unk">fixed</span>' : ''}</b><span>Matched on</span><b>${esc(d.matched_by === 'ip' ? 'address (the inventory has no MAC)' : 'MAC')}</b><span>Blocked in UniFi</span><b>${c.blocked ? '<span class="badge bad">yes</span>' : 'no'}</b></div>`
    : '<p class="empty">UniFi does not know this device.</p>';
  const open = d.open
    ? `<div class="note info">${stateBadge(d.open.state)} ${esc(actionLabel(d.open.action))} by ${esc(d.open.approved_by || d.open.requested_by)}${d.open.state === 'active' ? `, ${esc(timeLeftText(d.open.seconds_left))}` : ', waiting for approval'} <a href="#/containment">Containment page</a></div>`
    : '';
  const why = d.protected ? `<p class="small t-warn">Cannot be contained: ${esc(d.reason)}</p>` : '';
  const may = c && canContain(role) && !d.protected && !d.open;
  const btn = !may ? '' : alertCount
    ? '<div class="btns"><button class="danger" data-contain-asset>Contain</button></div>'
    : '<p class="faint small">Every containment names an alert or incident; contain this device from one that names it.</p>';
  const hist = (d.containments || []).filter((r) => !d.open || r.id !== d.open.id).slice(0, 5)
    .map((r) => `<div class="small">${stateBadge(r.state)} ${esc(actionLabel(r.action))} ${esc(durationText(r.minutes))}, ${esc(fmtTime(r.created))}</div>`).join('');
  return kv + open + why + btn + (hist ? `<div class="stack" style="margin-top:var(--sp-2)"><span class="faint small">Earlier containments</span>${hist}</div>` : '');
}

// --- blackholing outside addresses ---------------------------------------------------------

const v4 = (s) => {
  const p = String(s).split('.');
  if (p.length !== 4 || !p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255)) return null;
  return p.map(Number);
};

// An address on the internet: not private, CGNAT, loopback, link-local, multicast or unique
// local. Internal clients are contained with Block instead. The server checks again.
export function isExternalIp(value) {
  const s = String(value || '').trim();
  const o = v4(s);
  if (o) {
    const [a, b] = o;
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b < 128)
      || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168));
  }
  if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(':')) return false;
  const first = s.toLowerCase().startsWith('::') ? 0 : parseInt(s.split(':')[0], 16);
  if (s === '::1' || s === '::') return false;
  return !((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00);
}

const isDomain = (v) => /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}\.?$/i.test(String(v || '').trim());

// What a Blackhole button may offer for an entity ({kind, value} or "kind:value"), or ''.
export function blackholeTarget(e) {
  let kind = e && e.kind, value = e && e.value;
  if (typeof e === 'string') { const i = e.indexOf(':'); kind = e.slice(0, i); value = e.slice(i + 1); }
  if (kind === 'ip' && isExternalIp(value)) return value;
  if (kind === 'cidr' && isExternalIp(String(value).split('/')[0])) return value;
  if (kind === 'domain' && isDomain(value)) return value;
  return '';
}

// The outside addresses and domains of an entity list, once each.
export const blackholeTargets = (entities) => [...new Set((entities || []).map(blackholeTarget).filter(Boolean))];

export const blackholeButton = (target, text = `Blackhole ${target}`) => `<button class="danger" data-blackhole="${esc(target)}">${esc(text)}</button>`;

// "12 internal hosts talked to this address in the last 24 hours".
export function peersText(peers, many = false) {
  if (!peers) return 'The connection records could not be searched, so who talked to it is not known.';
  const n = Number(peers.hosts) || 0;
  const what = many ? 'these addresses' : 'this address';
  if (n === 0) return `No internal host talked to ${what} in the last 24 hours.`;
  return `${n} internal host${n === 1 ? '' : 's'} talked to ${what} in the last 24 hours.`;
}

// What the confirm text says before anything happens.
export function describeBlackhole({ target, domain, addresses = [], minutes } = {}) {
  const t = durationText(minutes);
  const what = domain ? `${domain} (${addresses.join(', ')}, as it resolves now)` : target;
  return `Drop all traffic between the network and ${what} at the UniFi gateway for ${t}, both ways. It is lifted automatically when the time is up.`;
}

// The Blackhole dialog for an outside address, network or domain. Every blackhole names the
// alert or incident it answers: with neither given it offers the alerts that name the target.
// Resolves to the Containment or undefined.
export async function blackholeDialog({ target, alertId = '', incidentId = '', alerts = null } = {}) {
  let status, chk;
  try {
    [status, chk] = await Promise.all([api.get('/api/contain/status'), api.get('/api/contain/blackhole/check' + qs({ target }))]);
  } catch (e) { toast(e.message || 'Blackholing is unavailable', 'bad'); return undefined; }
  const bh = status.blackhole || {};
  if (!status.enabled || !bh.enabled) {
    const why = !status.enabled ? 'Network containment is off. An administrator turns it on with <span class="mono">[unifi] enabled = true</span> in the server config.' : esc(bh.unsupported || 'This UniFi connection cannot blackhole.');
    modal(`<h3>Blackhole ${esc(target)}</h3><p>${why}</p><div class="btns"><button class="primary" data-no>Close</button></div>`, (m) => { $('[data-no]', m).onclick = () => m.close(); });
    return undefined;
  }
  let choices = alerts;
  if (!alertId && !incidentId && !choices) {
    const kind = /^[0-9a-f.:]+$/i.test(chk.target) && !chk.domain ? 'ip' : 'domain';
    try { choices = await api.get('/api/alerts' + qs({ entity: `${kind}:${chk.domain || chk.target}`, limit: 20 })); } catch { choices = []; }
  }
  const needAlert = !alertId && !incidentId;
  const noAlert = needAlert && !(choices && choices.length);
  const refused = chk.reason && !chk.wide_required ? chk.reason : '';
  const openText = chk.open ? `${chk.open.who || chk.open.target || chk.open.label} is already ${chk.open.state === 'pending' ? 'waiting for approval' : 'blackholed'}.` : '';
  const blocked = refused || openText || noAlert;
  const durations = status.durations && status.durations.length ? status.durations : [status.default_minutes || 60];
  const many = (chk.addresses || []).length > 1 || chk.wide;
  return new Promise((resolve) => {
    let result;
    const d = modal(`<h3>Blackhole ${esc(chk.target)}</h3>
      <div class="stack">
        ${chk.domain ? `<p class="small">${esc(chk.domain)} resolves to <span class="mono">${esc(chk.addresses.join(', '))}</span>; those addresses are blackholed and the domain is recorded with them.</p>` : ''}
        <p id="bh-peers" class="note info">${esc(peersText(chk.peers, many))}${chk.peers && chk.peers.sample && chk.peers.sample.length ? `<br><span class="small dim mono">${esc(chk.peers.sample.join(', '))}</span>` : ''}</p>
        ${refused ? `<p class="t-bad small">Cannot be blackholed: ${esc(refused)}</p>` : ''}
        ${openText ? `<p class="t-bad small">${esc(openText)} <a href="#/containment">Containment page</a></p>` : ''}
        ${noAlert ? '<p class="t-warn small">Every blackhole names the alert or incident it answers, and no alert names this target. Blackhole it from an alert or incident.</p>' : ''}
        ${blocked ? '' : `
        ${chk.wide ? `<label class="check"><input type="checkbox" id="bh-wide"><span><b>Blackhole the whole network</b><br><span class="small t-warn">This network is wider than /${esc(bh.wide_v4 || 24)} (IPv4) or /${esc(bh.wide_v6 || 48)} (IPv6). It can cut off many unrelated sites; tick this only when that is the intent.</span></span></label>` : ''}
        <label class="field">Lift automatically after<select id="bh-min">${durations.map((m) => `<option value="${m}"${m === status.default_minutes ? ' selected' : ''}>${esc(durationText(m))}</option>`).join('')}</select></label>
        ${needAlert ? `<label class="field">For alert<select id="bh-alert">${choices.map((a) => `<option value="${esc(a.id)}">${esc(a.title)}, ${esc(fmtTime(a.time))}</option>`).join('')}</select></label>` : ''}
        <label class="field">Reason<input id="bh-why" placeholder="What makes this address a threat?"></label>
        <p id="bh-say" class="dim"></p>`}
        <p id="bh-err" class="t-bad small"></p>
      </div>
      <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button>${blocked ? '' : `<button class="danger" data-yes${chk.wide ? ' disabled' : ''}>Blackhole</button>`}</div>`, (m) => {
      const say = () => {
        const s = $('#bh-say', m);
        if (s) s.textContent = describeBlackhole({ target: chk.target, domain: chk.domain, addresses: chk.addresses, minutes: Number($('#bh-min', m).value) });
        const w = $('#bh-wide', m);
        const yes = $('[data-yes]', m);
        if (w && yes) yes.disabled = !w.checked;
      };
      m.addEventListener('change', say);
      say();
      $('[data-no]', m).onclick = () => m.close();
      const yes = $('[data-yes]', m);
      if (yes) yes.onclick = async () => {
        const body = { action: 'blackhole', target: chk.domain || chk.target, wide: !!($('#bh-wide', m) && $('#bh-wide', m).checked), minutes: Number($('#bh-min', m).value), reason: $('#bh-why', m).value.trim() || undefined };
        if (alertId) body.alert_id = alertId; else if (incidentId) body.incident_id = incidentId; else body.alert_id = $('#bh-alert', m).value;
        try {
          result = await api.post('/api/contain', body);
          toast(`Blackholed ${result.target || result.label} for ${durationText(result.minutes)}`);
          m.close();
        } catch (e) {
          $('#bh-err', m).textContent = e.message || 'The request failed';
        }
      };
    });
    d.addEventListener('close', () => resolve(result));
  });
}
