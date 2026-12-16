import { api, qs } from '../api.js';
import { esc, fmtTime } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { renderIntegrity } from '../integrity.js';
import { adminCardHTML, loadStatus as geoStatus, wireAdmin as wireGeo } from '../geo-admin.js';

const ROLES = ['viewer', 'analyst', 'admin'];

async function users(el, me) {
  const box = $('#users', el);
  const list = await api.get('/api/users');
  box.innerHTML = tableHTML({
    head: ['User', 'Role', 'Created', ''],
    rows: list.map((u) => [
      esc(u.username),
      `<select data-role="${esc(u.username)}" aria-label="Role of ${esc(u.username)}">${ROLES.map((r) => `<option${r === u.role ? ' selected' : ''}>${r}</option>`).join('')}</select>`,
      { h: u.created ? esc(fmtTime(u.created)) : '', c: 'm' },
      `<div class="btns"><button data-reset="${esc(u.username)}">Reset password</button><button class="danger" data-rm="${esc(u.username)}"${u.username === me.username ? ' disabled' : ''}>Remove</button></div>`,
    ]),
  });
}

async function connectors(el) {
  const list = await api.get('/api/connectors');
  $('#conns', el).innerHTML = list.length ? list.map((c) => `<form class="tile" data-conn="${esc(c.name)}"><h3>${esc(c.name)} <span class="badge ${c.enabled ? 'ok' : 'unk'}">${c.enabled ? 'on' : 'off'}</span></h3>
      <div class="stack"><label class="field">Kind<input value="${esc(c.kind || '')}" disabled></label>
        <label class="field">URL or host<input name="url" value="${esc(c.url || '')}"></label>
        <label class="field">Secret (write only${c.secret_set ? ', one is set' : ''})<input name="secret" type="password" autocomplete="new-password" placeholder="leave empty to keep"></label>
        <label class="check"><input type="checkbox" name="enabled"${c.enabled ? ' checked' : ''}>Enabled</label>
        <div class="btns"><button class="primary" type="submit">Save</button></div></div></form>`).join('') : '<p class="empty">No connectors are configured.</p>';
}

async function audit(el) {
  const rows = await api.get('/api/audit' + qs({ limit: 200 }));
  $('#audit', el).innerHTML = tableHTML({
    head: ['Time', 'User', 'Action', 'Target', 'Detail'],
    empty: 'Nothing audited yet.',
    rows: rows.map((a) => [{ h: esc(fmtTime(a.time)), c: 'm' }, esc(a.user), esc(a.action), { h: esc(a.target || ''), c: 'm' }, { h: esc(a.detail || ''), c: 'wrap-any' }]),
  });
}

export async function render(ctx) {
  const el = ctx.el;
  if (ctx.me.role !== 'admin') { el.innerHTML = errorBanner('This page is for administrators.'); return; }
  el.innerHTML = pageTitle('Admin', 'Users, connectors and the audit log')
    + `<div class="grid">${card('Users', '<div id="users"></div>', { cls: 's12', right: '<button class="primary" id="adduser">Add user</button>' })}
      ${card('Connectors', '<div class="tiles" id="conns"></div>', { cls: 's12', right: 'used by playbook steps; secrets are write only' })}
      ${adminCardHTML()}
      ${card('Audit log', '<div id="audit"></div>', { cls: 's12', right: 'latest 200 writes' })}</div>`;
  $('.grid', el).insertAdjacentHTML('beforeend', card('Integrity', '<div id="integrity"></div>', { cls: 's12', right: '<button id="iverify">Verify now</button> <button class="ghost" id="ideep">Deep verify</button>' }));
  const safe = async (fn, box) => { try { await fn(); } catch (e) { $(box, el).innerHTML = errorBanner(e.message); } };
  const loadUsers = () => safe(() => users(el, ctx.me), '#users');
  await Promise.all([loadUsers(), safe(() => connectors(el), '#conns'), safe(() => audit(el), '#audit')]);
  await renderIntegrity($('#integrity', el), () => audit(el));
  await Promise.all([loadUsers(), safe(() => connectors(el), '#conns'), safe(() => audit(el), '#audit'), geoStatus(el)]);
  wireGeo(el, () => audit(el));

  on(el, 'change', '[data-role]', async (e, s) => {
    if (!(await attempt(() => api.patch('/api/users/' + encodeURIComponent(s.dataset.role), { role: s.value }), 'Role changed'))) loadUsers();
  });
  on(el, 'click', '[data-rm]', async (e, b) => {
    if (await confirmDialog(`Remove the user ${b.dataset.rm}? Their sessions end now.`, 'Remove') && await attempt(() => api.del('/api/users/' + encodeURIComponent(b.dataset.rm)), 'User removed')) { loadUsers(); audit(el); }
  });
  const pwDialog = (title, withName, onOk) => modal(`<h3>${title}</h3><div class="stack">${withName ? '<label class="field">Username<input id="un" required></label>' : ''}<label class="field">Password<input id="pw" type="password" autocomplete="new-password" required></label>${withName ? `<label class="field">Role<select id="ro">${ROLES.map((r) => `<option${r === 'analyst' ? ' selected' : ''}>${r}</option>`).join('')}</select></label>` : ''}</div><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Save</button></div>`, (m) => {
    $('[data-no]', m).onclick = () => m.close();
    $('[data-yes]', m).onclick = async () => {
      const pw = $('#pw', m).value;
      if (!pw || (withName && !$('#un', m).value.trim())) { toast('Fill in every field', 'bad'); return; }
      if (await onOk(m, pw)) m.close();
    };
  });
  on(el, 'click', '#adduser', () => pwDialog('Add user', true, async (m, pw) => {
    const r = await attempt(() => api.post('/api/users', { username: $('#un', m).value.trim(), password: pw, role: $('#ro', m).value }), 'User created');
    if (r) { loadUsers(); audit(el); }
    return r !== undefined;
  }));
  on(el, 'click', '[data-reset]', (e, b) => pwDialog(`Reset password for ${esc(b.dataset.reset)}`, false, async (m, pw) => {
    const r = await attempt(() => api.patch('/api/users/' + encodeURIComponent(b.dataset.reset), { password: pw }), 'Password reset');
    if (r !== undefined) audit(el);
    return r !== undefined;
  }));
  el.addEventListener('submit', async (e) => {
    const f = e.target.closest('[data-conn]');
    if (!f) return;
    e.preventDefault();
    const d = new FormData(f);
    const body = { url: d.get('url'), enabled: d.get('enabled') === 'on' };
    if (d.get('secret')) body.secret = d.get('secret');
    if (await attempt(() => api.put('/api/connectors/' + encodeURIComponent(f.dataset.conn), body), 'Connector saved')) { connectors(el); audit(el); }
  });
}
