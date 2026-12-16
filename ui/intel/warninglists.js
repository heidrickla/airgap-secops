// Warninglists tab: known-benign lists that keep an indicator from matching, with import and a value check.
import { api, qs } from '../api.js';
import { esc } from '../util.js';
import { card, tableHTML, errorBanner, on, $, toast, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast } from '../intel-lib.js';
import { kv, tabHref } from './common.js';

const entryText = (v) => (v && typeof v === 'object' ? String(v.entry ?? v.value ?? JSON.stringify(v)) : String(v));

async function detail(ctx, root, id) {
  const l = await api.get('/api/intel/warninglists/' + encodeURIComponent(id));
  const values = (l.values || []).map(entryText);
  root.innerHTML = card(l.name, `${kv([
    ['Description', esc(l.description || '-')], ['Type', `<span class="badge">${esc(l.type)}</span>`], ['Version', esc(l.version ?? '-')],
    ['Entries', esc(l.entries ?? values.length)], ['Origin', l.builtin ? '<span class="badge unk">built in, partial</span>' : 'imported'], ['Enabled', l.enabled ? 'yes' : 'no'],
  ])}<div class="btns" style="margin-top:var(--sp-3)"><a class="btn" href="${esc(tabHref('warninglists'))}">All warninglists</a></div>
    <h4 class="sub">Values (first ${values.length}${l.entries > values.length ? ` of ${esc(l.entries)}` : ''})</h4>
    ${values.length ? `<pre class="vals">${esc(values.join('\n'))}</pre>` : '<p class="empty">This list has no values.</p>'}`, { cls: 's12' });
}

export async function render(ctx, root) {
  const write = roleAtLeast(ctx.me.role, 'analyst');
  if (ctx.route.query.id) {
    try { return await detail(ctx, root, ctx.route.query.id); } catch (e) { root.innerHTML = errorBanner(e.message); return; }
  }
  root.innerHTML = `
    ${card('Warninglists', '<div id="lists"></div><p class="faint small">An indicator that falls on an enabled list gets the status warninglisted and stops matching events. The built-in lists are partial; documentation ranges are deliberately left off.</p>', { cls: 's12' })}
    ${card('Check a value', `<form id="check" class="toolbar"><label class="field grow">Value (address, domain, URL or string)<input id="cv" required placeholder="8.8.8.8"></label><button class="primary" type="submit">Check</button></form><div id="cres" style="margin-top:var(--sp-3)" role="status"></div>`, { cls: 's6' })}
    ${write ? card('Import a MISP warninglist', `<form id="imp" class="stack"><label class="field">JSON file (name, description, version, type, list)<input id="impfile" type="file" accept=".json,application/json" required></label>
        <div class="btns"><button class="primary" type="submit">Import</button></div><p class="faint small">A list with an existing name is replaced.</p></form>`, { cls: 's6' }) : ''}`;

  const load = async () => {
    try {
      const lists = await api.get('/api/intel/warninglists');
      $('#lists', root).innerHTML = tableHTML({
        head: ['On', 'List', 'Type', 'Version', 'Entries', 'Origin', ''],
        empty: 'No warninglists are loaded.',
        rows: lists.map((l) => [
          `<label class="check"><input type="checkbox" data-toggle="${esc(l.id)}"${l.enabled ? ' checked' : ''}${write ? '' : ' disabled'} aria-label="Enable ${esc(l.name)}"></label>`,
          `<b>${esc(l.name)}</b><div class="faint small wrap-any">${esc(l.description || '')}</div>`,
          `<span class="badge">${esc(l.type)}</span>`, { h: esc(l.version ?? '-'), c: 'm' }, { h: esc(l.entries), c: 'n' },
          l.builtin ? '<span class="badge unk">built in</span>' : '<span class="badge working">imported</span>',
          `<div class="btns"><a class="btn" href="${esc(tabHref('warninglists', { id: l.id }))}">Values</a>${write && !l.builtin ? `<button class="ghost danger" data-del="${esc(l.id)}" data-n="${esc(l.name)}">Delete</button>` : ''}</div>`,
        ]),
      });
    } catch (e) { $('#lists', root).innerHTML = errorBanner(e.message); }
  };
  on(root, 'change', '[data-toggle]', async (ev, cb) => {
    const ok = await attempt(() => api.patch('/api/intel/warninglists/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Warninglist enabled' : 'Warninglist disabled');
    if (!ok) cb.checked = !cb.checked;
  });
  on(root, 'click', '[data-del]', async (ev, b) => {
    if (await confirmDialog(`Delete the warninglist ${b.dataset.n}?`, 'Delete') && await attempt(() => api.del('/api/intel/warninglists/' + encodeURIComponent(b.dataset.del)), 'Warninglist deleted')) load();
  });
  $('#check', root).onsubmit = async (e) => {
    e.preventDefault();
    const out = $('#cres', root);
    try {
      const r = await api.get('/api/intel/warninglists/check' + qs({ value: $('#cv', root).value.trim() }));
      out.innerHTML = r.hits && r.hits.length
        ? `<p><span class="badge violet">warninglisted</span> as ${esc(r.type)}</p>${tableHTML({ head: ['List', 'Entry'], rows: r.hits.map((h) => [esc(h.list), { h: esc(h.entry), c: 'm' }]) })}`
        : `<p><span class="badge ok">not listed</span> ${esc(r.value)} is not on any enabled warninglist${r.type ? ` (read as ${esc(r.type)})` : ''}.</p>`;
    } catch (err) { out.innerHTML = errorBanner(err.message); }
  };
  if (write) {
    $('#imp', root).onsubmit = async (e) => {
      e.preventDefault();
      let doc;
      try { doc = JSON.parse(await $('#impfile', root).files[0].text()); } catch { toast('That file is not valid JSON.', 'bad'); return; }
      if (await attempt(() => api.post('/api/intel/warninglists', doc), 'Warninglist imported')) { e.target.reset(); load(); }
    };
  }
  await load();
}
