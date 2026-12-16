// Notifications: email alerting. Everyone sets "Email me"; administrators see
// the relay (password only as set or unset), edit recipients, trigger policy
// and spam guards, mute alerting for testing, send a test mail and browse the
// delivery log.
import { api, qs } from '../api.js';
import { esc, fmtTime, SEVERITIES } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, on, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { refreshMuteBanner, leftText } from '../notify-banner.js';

const LIST_SEVERITIES = SEVERITIES.filter((s) => s !== 'debug');
const STATUS_CLASS = { sent: 'ok', queued: 'working', failed: 'bad', muted: 'warn', rate_limited: 'warn', dropped: 'unk' };
const statusBadge = (s) => `<span class="badge ${STATUS_CLASS[s] || 'unk'}">${esc(String(s).replace('_', ' '))}</span>`;

// "a, b\nc" -> ['a', 'b', 'c']
export const splitList = (s) => String(s || '').split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const joinList = (l) => (l || []).join('\n');

const sevSelect = (name, value, label) => `<label class="field">${esc(label)}<select name="${name}">${LIST_SEVERITIES.map((s) => `<option${s === value ? ' selected' : ''}>${s}</option>`).join('')}</select></label>`;
const num = (name, value, label, min = 0) => `<label class="field">${esc(label)}<input name="${name}" type="number" min="${min}" value="${esc(value)}"></label>`;
const check = (name, on, label) => `<label class="check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}>${esc(label)}</label>`;
const area = (name, list, label, rows = 3) => `<label class="field">${esc(label)}<textarea name="${name}" rows="${rows}" spellcheck="false">${esc(joinList(list))}</textarea></label>`;

const GUARDS = [
  ['window_seconds', 'Collect alerts for (s)'], ['critical_window_seconds', 'Critical waits at most (s, 10 max)'],
  ['update_minutes', 'Incident updates at most every (min)'], ['hourly_cap', 'Mails per hour, then one digest'],
  ['per_recipient_hourly', 'Mails per recipient per hour'], ['rule_cooldown_minutes', 'Cooldown per rule (min)'],
  ['entity_cooldown_minutes', 'Cooldown per host or entity (min)'], ['dedupe_minutes', 'Same alert fingerprint ignored for (min)'],
  ['storm_threshold', 'Storm: alerts'], ['storm_window_minutes', 'Storm: within (min)'],
  ['storm_interval_minutes', 'Storm: one summary every (min)'], ['storm_end_below', 'Storm over below (alerts per window)'],
  ['summary_top_groups', 'Groups shown in detail'], ['text_cap', 'Longest event text (chars)'],
];

// Pure: the settings object from the form's values, for PUT /api/notify/settings.
export function settingsFromForm(d, base) {
  const b = (k) => d.get(k) === 'on';
  const n = (k, dflt) => (d.get(k) === null || d.get(k) === '' ? dflt : Number(d.get(k)));
  const overrides = {};
  for (const l of splitList(d.get('rule_overrides'))) {
    const [rule, mode] = l.split(/[:=\s]+/);
    if (rule && (mode === 'email' || mode === 'none')) overrides[rule] = mode;
  }
  const g = {};
  for (const [k] of GUARDS) g[k] = n(k, base.guards[k]);
  return {
    recipients: splitList(d.get('recipients')),
    critical_recipients: splitList(d.get('critical_recipients')),
    policy: {
      ...base.policy,
      incident_min_severity: d.get('incident_min_severity'),
      incident_risk_threshold: n('incident_risk_threshold', base.policy.incident_risk_threshold),
      alert_min_severity: d.get('alert_min_severity'),
      deception: b('deception'), deception_rules: splitList(d.get('deception_rules')), deception_tags: splitList(d.get('deception_tags')),
      ransomware: b('ransomware'), ransomware_rules: splitList(d.get('ransomware_rules')),
      intel: b('intel'), intel_rules: splitList(d.get('intel_rules')), intel_min_score: n('intel_min_score', base.policy.intel_min_score),
      endpoint: b('endpoint'), endpoint_rules: splitList(d.get('endpoint_rules')),
      containment: b('containment'),
      rule_overrides: overrides,
    },
    guards: g,
    quiet_hours: { enabled: b('quiet'), start: d.get('quiet_start'), end: d.get('quiet_end'), utc_offset_minutes: n('quiet_offset', 0) },
  };
}

// Pure: the mute request from the mute form.
export function muteFromForm(d) {
  return {
    reason: String(d.get('reason') || '').trim(),
    minutes: Number(d.get('minutes')) || undefined,
    scope: { hosts: splitList(d.get('hosts')), rules: splitList(d.get('rules')), tags: splitList(d.get('tags')), entities: splitList(d.get('entities')) },
    send_to_me: d.get('send_to_me') === 'on',
    summary: d.get('summary') === 'on',
  };
}

function settingsForm(v) {
  const s = v.settings;
  const p = s.policy;
  const q = s.quiet_hours;
  return `<form id="settings" class="stack">
    <div class="inline-form">${area('recipients', s.recipients, 'Recipients (one per line)')}${area('critical_recipients', s.critical_recipients, 'Also for critical (one per line)')}</div>
    <h3>Trigger policy</h3>
    <div class="inline-form">
      ${sevSelect('incident_min_severity', p.incident_min_severity, 'Incidents at or above')}
      ${num('incident_risk_threshold', p.incident_risk_threshold, 'or incident risk past')}
      ${sevSelect('alert_min_severity', p.alert_min_severity, 'Single alerts at or above')}
      ${num('intel_min_score', p.intel_min_score, 'Intel match score at least')}
    </div>
    <div class="inline-form">
      <div class="stack">${check('deception', p.deception, 'Deception hits')}${area('deception_rules', p.deception_rules, 'Deception rules', 2)}${area('deception_tags', p.deception_tags, 'Deception tags', 2)}</div>
      <div class="stack">${check('ransomware', p.ransomware, 'Ransomware')}${area('ransomware_rules', p.ransomware_rules, 'Ransomware rules', 2)}</div>
      <div class="stack">${check('intel', p.intel, 'High-confidence intel matches')}${area('intel_rules', p.intel_rules, 'Intel rules', 2)}</div>
      <div class="stack">${check('endpoint', p.endpoint, 'Endpoint offline or tampered during an open high incident')}${area('endpoint_rules', p.endpoint_rules, 'Endpoint rules', 2)}</div>
    </div>
    <div class="inline-form">${check('containment', p.containment, 'Containment executed or awaiting approval')}
      ${area('rule_overrides', Object.entries(p.rule_overrides || {}).map(([r, m]) => `${r}: ${m}`), 'Rule overrides (rule: email or none)', 2)}</div>
    <h3>Spam guards</h3>
    <div class="inline-form">${GUARDS.map(([k, label]) => num(k, s.guards[k], label)).join('')}</div>
    <h3>Quiet hours (critical always sends)</h3>
    <div class="inline-form">${check('quiet', q.enabled, 'Hold non-critical mail in quiet hours')}
      <label class="field">From<input name="quiet_start" value="${esc(q.start)}" pattern="\\d{2}:\\d{2}"></label>
      <label class="field">To<input name="quiet_end" value="${esc(q.end)}" pattern="\\d{2}:\\d{2}"></label>
      ${num('quiet_offset', q.utc_offset_minutes, 'UTC offset (min)', -840)}</div>
    <div class="btns"><button class="primary" type="submit">Save settings</button></div></form>`;
}

function relayHTML(v) {
  const r = v.smtp;
  const state = `<span class="badge ${v.enabled ? 'ok' : 'unk'}">${v.enabled ? 'on' : 'off'}</span> ${v.delivery ? '' : '<span class="badge warn">no relay: mail is queued, not sent</span>'}`;
  if (!r) return `<div class="kv"><span>Email</span><b>${state}</b><span>Relay</span><b>not configured ([notify.smtp] in config.toml)</b><span>Links to</span><b>${esc(v.base_url)}</b></div>`;
  return `<div class="kv"><span>Email</span><b>${state}</b><span>Relay</span><b>${esc(r.host)}:${esc(r.port)} (${esc(r.security)})</b><span>From</span><b>${esc(r.from)}</b><span>Username</span><b>${esc(r.username || '-')}</b><span>Password</span><b><span class="badge ${r.password === 'set' ? 'ok' : 'unk'}">${esc(r.password)}</span></b><span>CA file</span><b>${esc(r.ca_file || 'system roots')}</b><span>Links to</span><b>${esc(v.base_url)}</b></div><p class="empty">The relay and its password file are set in config.toml; the password is never shown.</p>`;
}

function mutesHTML(list, me) {
  const rows = list.map((m) => [
    esc(m.scope_text), esc(m.reason), esc(m.created_by),
    { h: esc(fmtTime(m.expires)) + (m.active ? ` (in ${esc(leftText(m.expires))})` : ''), c: 'm' },
    esc(m.send_to || 'recipients'), String(m.held),
    m.active ? (me.role === 'admin' ? `<button class="danger" data-end="${esc(m.id)}">End now</button>` : '<span class="badge warn">active</span>') : `<span class="badge unk">ended${m.ended_by ? ' by ' + esc(m.ended_by) : ''}</span>`,
  ]);
  return tableHTML({ head: ['Scope', 'Reason', 'By', 'Ends', 'Held mail goes to', 'Held', ''], rows, empty: 'Email alerting is not muted.' });
}

const muteForm = (v) => `<form id="mute" class="stack">
  <div class="inline-form">
    <label class="field">Reason (required)<input name="reason" required placeholder="testing the canary rules"></label>
    <label class="field">Minutes (at most ${esc(v.mute_max_minutes)})<input name="minutes" type="number" min="1" max="${esc(v.mute_max_minutes)}" value="${esc(v.mute_default_minutes)}"></label>
    <label class="field">Hosts<input name="hosts" placeholder="lab1, test-*"></label>
    <label class="field">Rules<input name="rules" placeholder="edr-canary-*"></label>
    <label class="field">Tags<input name="tags"></label>
    <label class="field">Entities (kind:value)<input name="entities" placeholder="ip:10.0.20.*"></label>
  </div>
  <div class="btns">${check('send_to_me', false, 'Send held mail to me only')}${check('summary', true, 'Summary when it ends')}
    <button class="primary" type="submit">Mute</button></div>
  <p class="empty">Empty scope mutes all alert mail. Alerts are still raised and the log shows each held mail. Tamper notices about mutes and these settings always go out.</p></form>`;

function logHTML(list) {
  return tableHTML({
    head: ['Queued', 'Kind', 'Subject', 'To', 'Status', 'Tries', 'Note or error'],
    empty: 'No mail yet.',
    rowAttrs: (i) => `data-mail="${esc(list[i].id)}" class="clickable" title="Show the mail"`,
    rows: list.map((e) => [
      { h: esc(fmtTime(e.created)), c: 'm' }, esc(e.kind.replace('_', ' ')), { h: esc(e.subject), c: 'wrap-any' },
      { h: esc(e.recipients.join(', ')), c: 'wrap-any' }, statusBadge(e.status), String(e.attempts),
      { h: esc(e.error || e.note || ''), c: 'wrap-any' },
    ]),
  });
}

const meForm = (p) => `<form id="me" class="inline-form">
  <label class="field">My address<input name="email" type="email" value="${esc(p.email)}" placeholder="me@example.org"></label>
  ${sevSelect('min_severity', p.min_severity, 'At or above')}
  ${check('enabled', p.enabled, 'Email me')}
  <div class="btns"><button class="primary" type="submit">Save</button></div></form>`;

export async function render(ctx) {
  const el = ctx.el;
  const admin = ctx.me.role === 'admin';
  el.innerHTML = pageTitle('Notifications', admin ? 'Email alerting: relay, recipients, trigger policy, spam guards, mutes and the delivery log' : 'Email alerting')
    + `<div class="grid">${admin ? '<div class="s12 grid" id="stats"></div>' : ''}
      ${card('Email me', '<div id="mebox"></div>', { cls: admin ? 's6' : 's12', right: 'mail at your level on top of the lists' })}
      ${admin ? card('Relay', '<div id="relay"></div>', { cls: 's6' }) : ''}
      ${card('Mutes', `<div id="mutes"></div>${admin ? '<div id="muteform"></div>' : ''}`, { cls: 's12', right: 'for testing; each needs a reason and ends on its own' })}
      ${admin ? card('Recipients, policy and guards', '<div id="settingsbox"></div>', { cls: 's12' }) : ''}
      ${admin ? card('Test email', `<form id="test" class="inline-form"><label class="field">To (empty: the recipients)<input name="to" type="email"></label><div class="btns"><button class="primary" type="submit">Send test email</button></div></form>`, { cls: 's12' }) : ''}
      ${admin ? card('Delivery log', `<div class="btns"><label class="field">Status<select id="logstatus"><option value="">all</option>${Object.keys(STATUS_CLASS).map((s) => `<option>${s}</option>`).join('')}</select></label></div><div id="log"></div>`, { cls: 's12', right: 'newest 200' }) : ''}</div>`;
  const safe = async (fn, box) => { try { await fn(); } catch (e) { const b = $(box, el); if (b) b.innerHTML = errorBanner(e.message); } };
  let view = null;

  const loadMe = () => safe(async () => { $('#mebox', el).innerHTML = meForm(await api.get('/api/notify/me')); }, '#mebox');
  const loadMutes = () => safe(async () => { $('#mutes', el).innerHTML = mutesHTML(await api.get('/api/notify/mutes' + qs({ all: admin ? 1 : '' })), ctx.me); }, '#mutes');
  const loadLog = () => safe(async () => { $('#log', el).innerHTML = logHTML(await api.get('/api/notify/log' + qs({ status: $('#logstatus', el).value, limit: 200 }))); }, '#log');
  const loadSettings = () => safe(async () => {
    view = await api.get('/api/notify/settings');
    const st = view.status;
    $('#stats', el).innerHTML = statCard('Email', view.enabled ? 'on' : 'off', '', view.delivery ? 'relay configured' : 'no relay', 's3')
      + statCard('Sent last hour', String(st.sent_last_hour), `/ ${st.hourly_cap}`, st.capped ? `${st.capped} held for the digest` : 'under the cap', 's3')
      + statCard('Waiting', String(st.pending), '', 'alerts collecting into the next mail', 's3')
      + statCard('Storm', st.storm_since ? 'on' : 'off', '', st.storm_since ? `since ${fmtTime(st.storm_since)}, ${st.storm_alerts} alerts` : 'normal mail', 's3');
    $('#relay', el).innerHTML = relayHTML(view);
    $('#settingsbox', el).innerHTML = settingsForm(view);
    $('#muteform', el).innerHTML = muteForm(view);
  }, admin ? '#settingsbox' : '#mebox');

  const all = [loadMe(), loadMutes()];
  if (admin) all.push(loadSettings(), loadLog());
  await Promise.all(all);
  const after = () => { loadMutes(); refreshMuteBanner(ctx.me); if (admin) loadLog(); };
  const onMutes = () => { loadMutes(); if (admin) loadLog(); };
  window.addEventListener('mutes-changed', onMutes);

  on(el, 'click', '[data-end]', async (e, b) => {
    if (await confirmDialog('End this mute now? Alert mail flows again, and a summary of the held mail goes out unless the mute said not to.', 'End now')
      && await attempt(() => api.del('/api/notify/mutes/' + encodeURIComponent(b.dataset.end)), 'Mute ended')) after();
  });
  on(el, 'change', '#logstatus', () => loadLog());
  on(el, 'click', '[data-mail]', async (e, tr) => {
    const m = await attempt(() => api.get('/api/notify/log/' + encodeURIComponent(tr.dataset.mail)));
    if (!m) return;
    modal(`<h3>${esc(m.entry.subject)}</h3><div class="kv"><span>Status</span><b>${statusBadge(m.entry.status)}</b><span>To</span><b>${esc(m.entry.recipients.join(', '))}</b><span>Items</span><b>${esc(m.entry.items)}</b></div><pre class="json">${esc(m.text)}</pre><div class="btns"><button class="primary" data-no>Close</button></div>`, (d) => { $('[data-no]', d).onclick = () => d.close(); });
  });
  el.addEventListener('submit', async (e) => {
    const f = e.target;
    e.preventDefault();
    const d = new FormData(f);
    if (f.id === 'me') {
      const body = { email: String(d.get('email') || '').trim(), enabled: d.get('enabled') === 'on', min_severity: d.get('min_severity') };
      if (await attempt(() => api.put('/api/notify/me', body), body.email ? 'Preference saved' : 'Preference removed')) loadMe();
    } else if (f.id === 'settings' && view) {
      if (await attempt(() => api.put('/api/notify/settings', settingsFromForm(d, view.settings)), 'Settings saved; a notice went to the recipients')) { loadSettings(); loadLog(); }
    } else if (f.id === 'mute') {
      const body = muteFromForm(d);
      if (!body.reason) { toast('A mute needs a reason', 'bad'); return; }
      if (await attempt(() => api.post('/api/notify/mutes', body), 'Muted')) { f.reset(); after(); }
    } else if (f.id === 'test') {
      const to = String(d.get('to') || '').trim();
      if (await attempt(() => api.post('/api/notify/test', to ? { to } : {}), 'Test email queued')) loadLog();
    }
  });
  return () => window.removeEventListener('mutes-changed', onMutes);
}

