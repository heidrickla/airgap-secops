import { api } from '../api.js';
import { esc, buildHash, searchHref } from '../util.js';
import { pageTitle, errorBanner, on, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { vizHTML, VIZ } from '../viz.js';
import { loadShapes } from '../geo-lib.js';

const SPANS = [3, 4, 6, 8, 12];
const slug = (s) => s.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');

export async function render(ctx) {
  const el = ctx.el;
  const list = await api.get('/api/dashboards');
  let cur = ctx.route.parts[0] || (list[0] && list[0].id);
  let dash = null;

  async function draw() {
    if (!cur) {
      el.innerHTML = pageTitle('Dashboards', 'Panels from saved queries', '<button class="primary" id="newd">New dashboard</button>') + '<div class="empty block"><b>No dashboards</b><span class="empty">Create one, then add panels that run a query.</span></div>';
      return;
    }
    dash = await api.get('/api/dashboards/' + encodeURIComponent(cur));
    el.innerHTML = pageTitle('Dashboards', 'Panels from saved queries', '<button id="newd">New dashboard</button><button id="rend">Rename</button><button class="danger" id="deld">Delete dashboard</button><button class="primary" id="addp">Add panel</button>')
      + `<div class="tabs" role="tablist">${list.map((d) => `<button role="tab" data-d="${esc(d.id)}" aria-selected="${d.id === cur}">${esc(d.name)}</button>`).join('')}</div>
      <div class="dash-grid" id="panels">${dash.panels.length ? '' : '<div class="empty block" style="grid-column:1/-1"><b>No panels</b><span class="empty">Add a panel and give it a query.</span></div>'}</div>`;
    for (const p of dash.panels) {
      const box = document.createElement('div');
      box.className = 'card panel';
      box.style.setProperty('--w', p.w || 6);
      box.style.setProperty('--h', p.h || 3);
      box.innerHTML = `<h2><i></i>${esc(p.title)}<span class="r"><a href="${searchHref(p.query, p.range || '-24h')}">open</a> <button class="ghost" data-edit="${esc(p.id)}">Edit</button></span></h2><div class="body"><p class="empty">Loading...</p></div>`;
      $('#panels', el).appendChild(box);
      run(p, $('.body', box));
    }
  }

  async function run(p, body) {
    try {
      const [from, to] = String(p.range || '-24h').split('..');
      const r = await api.post('/api/search', { query: p.query, from, to: to || 'now', limit: 500 });
      if (p.viz === 'map') await loadShapes();
      body.innerHTML = vizHTML(p.viz, r);
    } catch (e) { body.innerHTML = `<p class="t-bad small">${esc(e.message)}</p>`; }
  }

  const save = async () => { await api.put('/api/dashboards/' + encodeURIComponent(cur), dash); };

  function panelDialog(p) {
    const isNew = !p;
    p = p || { id: 'p' + Date.now().toString(36), title: '', query: '', range: '-24h', viz: 'table', w: 6, h: 3 };
    modal(`<h3>${isNew ? 'Add panel' : 'Edit panel'}</h3><div class="stack">
      <label class="field">Title<input id="pt" value="${esc(p.title)}"></label>
      <label class="field">Query<textarea id="pq" rows="3">${esc(p.query)}</textarea></label>
      <div class="inline-form">
        <label class="field">Range<input id="pr" value="${esc(p.range)}" placeholder="-24h"></label>
        <label class="field">Visual<select id="pv">${VIZ.map((v) => `<option${v === p.viz ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
        <label class="field">Width (of 12)<select id="pw">${SPANS.map((v) => `<option${v === Number(p.w) ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
        <label class="field">Height<select id="ph">${[2, 3, 4, 5].map((v) => `<option${v === Number(p.h) ? ' selected' : ''}>${v}</option>`).join('')}</select></label>
      </div></div>
      <div class="btns" style="margin-top:var(--sp-3)">${isNew ? '' : '<button class="danger" data-rm>Delete</button>'}<div class="spacer"></div><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Save</button></div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      const rm = $('[data-rm]', m);
      if (rm) rm.onclick = async () => {
        if (await confirmDialog('Delete this panel?', 'Delete')) { dash.panels = dash.panels.filter((x) => x.id !== p.id); if (await attempt(save, 'Panel deleted')) { m.close(); draw(); } }
      };
      $('[data-yes]', m).onclick = async () => {
        const next = { ...p, title: $('#pt', m).value.trim() || 'Untitled', query: $('#pq', m).value.trim(), range: $('#pr', m).value.trim() || '-24h', viz: $('#pv', m).value, w: Number($('#pw', m).value), h: Number($('#ph', m).value) };
        if (!next.query) { toast('A panel needs a query', 'bad'); return; }
        const i = dash.panels.findIndex((x) => x.id === p.id);
        if (i < 0) dash.panels.push(next); else dash.panels[i] = next;
        if (await attempt(save, 'Dashboard saved')) { m.close(); draw(); }
      };
    });
  }

  on(el, 'click', '[data-d]', (e, b) => { cur = b.dataset.d; history.replaceState(null, '', buildHash(['dashboards', cur])); draw(); });
  on(el, 'click', '#addp', () => panelDialog(null));
  on(el, 'click', '#rend', () => {
    modal(`<h3>Rename dashboard</h3><label class="field">Name<input id="dn" value="${esc(dash.name)}"></label><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Rename</button></div>`, (m) => {
      $('[data-no]', m).onclick = () => m.close();
      $('[data-yes]', m).onclick = async () => {
        const name = $('#dn', m).value.trim();
        if (!name) return;
        dash.name = name;
        if (await attempt(save, 'Dashboard renamed')) {
          const e = list.find((d) => d.id === cur); if (e) e.name = name;
          m.close(); draw();
        }
      };
    });
  });
  on(el, 'click', '#deld', async () => {
    if (!await confirmDialog(`Delete the dashboard "${dash.name}" and its ${dash.panels.length} panel(s)?`, 'Delete')) return;
    const id = cur;
    if (!await attempt(() => api.del('/api/dashboards/' + encodeURIComponent(id)), 'Dashboard deleted')) return;
    list.splice(list.findIndex((d) => d.id === id), 1);
    cur = list[0] && list[0].id;
    history.replaceState(null, '', buildHash(cur ? ['dashboards', cur] : ['dashboards']));
    draw();
  });
  on(el, 'click', '[data-edit]', (e, b) => panelDialog(dash.panels.find((x) => x.id === b.dataset.edit)));
  on(el, 'click', '#newd', () => {
    modal('<h3>New dashboard</h3><label class="field">Name<input id="dn" placeholder="SSH activity"></label><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Create</button></div>', (m) => {
      $('[data-no]', m).onclick = () => m.close();
      $('[data-yes]', m).onclick = async () => {
        const name = $('#dn', m).value.trim();
        const id = slug(name);
        if (!id) return;
        if (await attempt(() => api.put('/api/dashboards/' + id, { id, name, panels: [] }), 'Dashboard created')) {
          list.push({ id, name }); cur = id; m.close(); draw();
        }
      };
    });
  });
  try { await draw(); } catch (e) { el.innerHTML = errorBanner(e.message); }
}
