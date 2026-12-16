// Containment: devices blocked or quarantined at the UniFi gateway and outside addresses
// blackholed there. Requests waiting for an analyst's approval, what is in force with the time
// left and Release now, and what ended.
import { api } from '../api.js';
import { esc, fmtTime, buildHash } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, attempt, confirmDialog, modal, $ } from '../ui.js';
import { canContain, durationText, timeLeftText, stateBadge, actionLabel } from '../contain.js';

const isHole = (r) => r.action === 'blackhole';
const who = (r) => (isHole(r)
  ? `<b class="mono">${esc(r.target || r.label)}</b>${r.domain ? `<div class="faint small mono">${esc((r.addresses || []).join(' '))}</div>` : ''}${r.wide ? ' <span class="badge warn">wide</span>' : ''}`
  : `<b>${esc(r.label || r.mac)}</b><div class="faint small mono">${esc(r.mac)}${r.ip ? ' ' + esc(r.ip) : ''}</div>`);
const peers = (r) => (r.peers === null || r.peers === undefined ? '<span class="faint">not known</span>' : `${esc(r.peers)} internal host${r.peers === 1 ? '' : 's'}`);
const why = (r) => {
  const links = [
    r.incident_id ? `<a href="${buildHash(['incidents', r.incident_id])}">incident</a>` : '',
    r.alert_id ? `<a href="${buildHash(['alerts', r.alert_id])}">alert</a>` : '',
  ].filter(Boolean).join(' ');
  return `${esc(r.reason || '-')}${links ? `<div class="small">${links}</div>` : ''}`;
};
const byWhom = (r) => `${esc(r.requested_by)}${r.approved_by && r.approved_by !== r.requested_by ? `<div class="faint small">approved by ${esc(r.approved_by)}</div>` : ''}`;

export function pendingRows(list, act) {
  return list.map((r) => [
    who(r), esc(actionLabel(r.action)), esc(durationText(r.minutes)), { h: why(r), c: 'wrap-any' }, byWhom(r), { h: esc(fmtTime(r.created)), c: 'm' },
    act ? `<div class="btns"><button class="danger" data-approve="${esc(r.id)}">Approve</button><button class="ghost" data-reject="${esc(r.id)}">Reject</button></div>` : '',
  ]);
}

export function activeRows(list, act) {
  return list.map((r) => [
    who(r), `${esc(actionLabel(r.action))}${r.quarantine_ip ? `<div class="faint small">${esc(r.quarantine_ip)}</div>` : ''}`,
    `<b>${esc(timeLeftText(r.seconds_left))}</b><div class="faint small">until ${esc(fmtTime(r.expires))}</div>${r.last_error ? `<div class="small t-bad">${esc(r.last_error)}</div>` : ''}`,
    { h: why(r), c: 'wrap-any' }, byWhom(r),
    act ? `<button class="primary" data-release="${esc(r.id)}">Release now</button>` : '',
  ]);
}

// Blackholed outside addresses in force: time left, who talked to them, Release now.
export function blackholeRows(list, act) {
  return list.map((r) => [
    who(r),
    `<b>${esc(timeLeftText(r.seconds_left))}</b><div class="faint small">until ${esc(fmtTime(r.expires))}</div>${r.last_error ? `<div class="small t-bad">${esc(r.last_error)}</div>` : ''}`,
    peers(r), { h: why(r), c: 'wrap-any' }, byWhom(r),
    act ? `<button class="primary" data-release="${esc(r.id)}" data-hole="1">Release now</button>` : '',
  ]);
}

export function pastRows(list) {
  return list.map((r) => [
    who(r), esc(actionLabel(r.action)), stateBadge(r.state), { h: esc(fmtTime(r.started || r.created)), c: 'm' }, { h: esc(r.ended ? fmtTime(r.ended) : '-'), c: 'm' },
    { h: `${esc(r.ended_by || '-')}${r.end_reason ? `<div class="faint small">${esc(r.end_reason)}</div>` : ''}${r.last_error ? `<div class="small t-bad">${esc(r.last_error)}</div>` : ''}`, c: 'wrap-any' },
  ]);
}

export async function render(ctx) {
  const el = ctx.el;
  const act = canContain(ctx.me.role);
  let timer;
  const load = async () => {
    const [status, pending, active, past] = await Promise.all([
      api.get('/api/contain/status'), api.get('/api/contain?state=pending'), api.get('/api/contain?state=active'), api.get('/api/contain?state=past&limit=100'),
    ]);
    const holes = active.filter(isHole);
    const devices = active.filter((r) => !isHole(r));
    const bh = status.blackhole || {};
    el.innerHTML = pageTitle('Containment', 'Devices blocked or quarantined and outside addresses blackholed at the UniFi gateway; every one names its alert or incident and lifts itself when its time is up')
      + (status.enabled ? '' : '<div class="banner stale"><div><b>Network containment is off</b><span>Nothing is sent to UniFi. An administrator turns it on with [unifi] enabled = true in the server config.</span></div></div>')
      + `<div class="grid">
        ${card('Waiting for approval', tableHTML({ head: ['Device', 'Action', 'For', 'Why', 'Requested by', 'Requested', ''], empty: 'Nothing is waiting.', rows: pendingRows(pending, act) }), { cls: 's12', right: `${pending.length}` })}
        ${card('In force', tableHTML({ head: ['Device', 'Action', 'Time left', 'Why', 'By', ''], empty: 'No device is contained.', rows: activeRows(devices, act) }), { cls: 's12', right: `${devices.length}` })}
        ${card('Blackholed', (bh.enabled || holes.length ? '' : `<p class="faint small">${esc(bh.unsupported || 'Blackholing needs network containment on.')}</p>`)
          + tableHTML({ head: ['Address', 'Time left', 'Talked to it', 'Why', 'By', ''], empty: 'No outside address is blackholed.', rows: blackholeRows(holes, act) })
          + '<p class="faint small">The gateway drops traffic to and from these addresses through one secops-managed address list per IP family. Use the Blackhole button on an alert, incident, flow or indicator.</p>', { cls: 's12', right: `${holes.length}` })}
        ${card('Ended', tableHTML({ head: ['Device', 'Action', 'State', 'Started', 'Ended', 'Ended by'], empty: 'Nothing yet.', rows: pastRows(past) }), { cls: 's8' })}
        ${card('Never contained', status.protected && status.protected.length
          ? `<div class="stack small">${status.protected.map((p) => `<div><span class="mono">${esc(p.mac || p.net)}</span> <span class="dim">${esc(p.reason)}</span></div>`).join('')}</div><p class="faint small">Plus UniFi's own gateways, switches and access points, and the address you are working from.</p>`
          : '<p class="empty">Nothing configured.</p>', { cls: 's4' })}
      </div>`;
  };
  try { await load(); } catch (e) { el.innerHTML = errorBanner(e.message); return undefined; }
  const reload = async () => { try { await load(); } catch (e) { el.innerHTML = errorBanner(e.message); } };
  timer = setInterval(reload, 30000);

  on(el, 'click', '[data-release]', async (ev, b) => {
    const text = b.dataset.hole ? 'Lift this blackhole now? Traffic to and from the address flows again at once.' : 'Lift this containment now? The device gets its network access back at once.';
    if (!await confirmDialog(text, 'Release now')) return;
    if (await attempt(() => api.post(`/api/contain/${encodeURIComponent(b.dataset.release)}/release`, { reason: 'released early' }), 'Released')) await reload();
  });
  on(el, 'click', '[data-approve]', async (ev, b) => {
    if (!await confirmDialog('Approve and apply this now? UniFi applies it at once and lifts it when its time is up.', 'Approve')) return;
    if (await attempt(() => api.post(`/api/contain/${encodeURIComponent(b.dataset.approve)}/approve`, { approve: true }), 'Approved and applied')) await reload();
  });
  on(el, 'click', '[data-reject]', (ev, b) => {
    modal(`<h3>Reject this request</h3><label class="field">Why (optional)<input id="rj-why"></label><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Reject</button></div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      $('[data-yes]', m).onclick = async () => {
        if (await attempt(() => api.post(`/api/contain/${encodeURIComponent(b.dataset.reject)}/approve`, { approve: false, comment: $('#rj-why', m).value.trim() }), 'Rejected')) { m.close(); await reload(); }
      };
    });
  });
  return () => clearInterval(timer);
}
