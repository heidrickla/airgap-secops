import { api, qs } from '../api.js';
import { esc, fmtNum, addFilter, buildHash } from '../util.js';
import { highlight, errorRange, PRESETS } from '../query.js';
import { seriesFromResult, lineChartSVG } from '../charts.js';
import { card, tableHTML, pageTitle, jsonView, on, $, toast, attempt, confirmDialog, modal } from '../ui.js';
import { analystStatus, askBoxHTML, writeQuery, queryNoteHTML, runInto } from '../analyst.js';
import { eventGeoHTML } from '../geo-lib.js';
import { winlogView } from '../winlog.js';

const DEFAULT_Q = 'action=login_failure | stats count by src_ip | sort -count';

export async function render(ctx) {
  const el = ctx.el;
  const st = {
    q: ctx.route.query.q ?? DEFAULT_Q,
    from: ctx.route.query.from || '-24h',
    to: ctx.route.query.to || 'now',
    errAt: null,
    result: null,
    events: new Map(),
  };
  const custom = () => !PRESETS.some((p) => p.id === st.from) || st.to !== 'now';
  el.innerHTML = pageTitle('Search', 'Pipes, commands and field=value; click a value in the sidebar to filter')
    + `<div class="card">
      <div class="qbar"><pre id="hl" aria-hidden="true"></pre><textarea id="q" rows="2" spellcheck="false" autocomplete="off" aria-label="Query"></textarea></div>
      <div id="qerr" class="qerr" hidden></div>
      <div class="toolbar" style="margin-top:var(--sp-3)">
        <div class="chips" id="presets" role="group" aria-label="Time range"></div>
        <label class="field cust" hidden>From (UTC)<input id="cfrom" type="datetime-local"></label>
        <label class="field cust" hidden>To (UTC)<input id="cto" type="datetime-local"></label>
        <div class="spacer"></div>
        <div class="btns"><button id="save" class="ghost">Save search</button><button id="saved" class="ghost">Saved</button><button id="run" class="primary">Run</button></div>
      </div>
    </div>
    <div id="askslot"></div>
    <div class="search-layout">
      <div class="card fields-side"><h2><i></i>Fields</h2><div id="fields"><p class="empty">Loading...</p></div></div>
      <div id="out" class="stack"></div>
    </div>`;
  const q = $('#q', el);
  const hl = $('#hl', el);
  q.value = st.q;

  const paint = () => {
    hl.innerHTML = highlight(q.value, st.errAt);
    hl.scrollTop = q.scrollTop;
  };
  const drawPresets = () => {
    el.querySelectorAll('.cust').forEach((x) => { x.hidden = !custom(); });
    $('#presets', el).innerHTML = PRESETS.map((p) => `<button data-r="${p.id}" class="${st.from === p.id && st.to === 'now' ? 'on' : ''}">${p.label}</button>`).join('')
      + `<button data-r="custom" class="${custom() ? 'on' : ''}">Custom</button>`;
  };
  const toLocal = (iso) => (iso && !iso.startsWith('-') && iso !== 'now' ? iso.slice(0, 16) : '');
  const fillCustom = () => { $('#cfrom', el).value = toLocal(st.from); $('#cto', el).value = toLocal(st.to); };
  const pushUrl = () => history.replaceState(null, '', buildHash(['search'], { q: st.q, from: st.from, to: st.to }));

  async function loadFields() {
    try {
      const f = await api.get('/api/fields' + qs({ query: st.q.split('|')[0].trim(), from: st.from, to: st.to }));
      $('#fields', el).innerHTML = f.length ? f.map((x) => `<details><summary><span>${esc(x.name)}</span><span class="faint">${fmtNum(x.count)}</span></summary>${(x.top || []).map((t) => `<button class="val" data-f="${esc(x.name)}" data-v="${esc(t.value)}" title="Add ${esc(x.name)}=${esc(t.value)}"><span>${esc(t.value)}</span><span class="faint">${fmtNum(t.count)}</span></button>`).join('')}</details>`).join('') : '<p class="empty">No fields in this range.</p>';
    } catch (e) { $('#fields', el).innerHTML = `<p class="empty">${esc(e.message)}</p>`; }
  }

  function showResult(r) {
    const out = $('#out', el);
    const note = `${fmtNum(r.matched)} matched${r.truncated ? ', truncated by the limit' : ''}, ${r.rows.length} row${r.rows.length === 1 ? '' : 's'}`;
    if (r.series_span_secs) {
      const { series } = seriesFromResult(r);
      out.innerHTML = card('Timechart', lineChartSVG(series), { right: `${note}, span ${r.series_span_secs}s` });
      return;
    }
    if (!r.rows.length) { out.innerHTML = card('Results', '<p class="empty">No rows matched. Widen the range or loosen the query.</p>', { right: note }); return; }
    const isEvents = r.columns.includes('_id');
    const cols = r.columns.filter((c) => c !== '_id');
    const fmt = (v) => (v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));
    out.innerHTML = card('Results', tableHTML({
      head: cols.map(esc),
      cls: 'results',
      rows: r.rows.map((row) => cols.map((c) => ({ h: esc(fmt(row[c])), c: typeof row[c] === 'number' ? 'n' : 'm' }))),
      rowAttrs: isEvents ? (i) => `class="clickable" data-i="${i}" title="Show the full event"` : undefined,
    }), { right: note });
    st.result = r;
  }

  async function run() {
    st.q = q.value;
    st.errAt = null;
    paint();
    $('#qerr', el).hidden = true;
    pushUrl();
    $('#run', el).disabled = true;
    loadFields();
    try {
      const r = await api.post('/api/search', { query: st.q, from: st.from, to: st.to, limit: 500 });
      showResult(r);
    } catch (e) {
      if (e.status === 400 && e.at !== undefined) {
        st.errAt = e.at;
        const rg = errorRange(st.q, e.at);
        const qe = $('#qerr', el);
        qe.textContent = `${e.message} (at character ${rg ? rg.start + 1 : e.at + 1})`;
        qe.hidden = false;
        paint();
        $('#out', el).innerHTML = '';
      } else toast(e.message, 'bad');
    } finally { $('#run', el).disabled = false; }
  }

  q.addEventListener('input', () => { st.errAt = null; $('#qerr', el).hidden = true; paint(); });
  q.addEventListener('scroll', () => { hl.scrollTop = q.scrollTop; });
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || !e.shiftKey)) { e.preventDefault(); run(); } });
  $('#run', el).onclick = run;
  on(el, 'click', '#presets button', (ev, b) => {
    if (b.dataset.r === 'custom') {
      if (!custom()) { st.from = new Date(Date.now() - 86400000).toISOString().slice(0, 16); st.to = new Date().toISOString().slice(0, 16); }
    } else { st.from = b.dataset.r; st.to = 'now'; }
    fillCustom(); drawPresets(); run();
  });
  const onCustom = () => {
    const f = $('#cfrom', el).value; const t = $('#cto', el).value;
    if (f) { st.from = f + ':00Z'; st.to = t ? t + ':00Z' : 'now'; drawPresets(); }
  };
  $('#cfrom', el).onchange = () => { onCustom(); run(); };
  $('#cto', el).onchange = () => { onCustom(); run(); };
  on(el, 'click', '.val', (ev, b) => {
    q.value = addFilter(q.value, b.dataset.f, b.dataset.v);
    run();
  });
  on(el, 'click', 'tr[data-i]', async (ev, tr) => {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains('detail')) { next.remove(); return; }
    const row = st.result.rows[Number(tr.dataset.i)];
    const id = row._id;
    let ev2 = st.events.get(id);
    if (!ev2) { ev2 = await attempt(() => api.get('/api/events/' + encodeURIComponent(id))); if (!ev2) return; st.events.set(id, ev2); }
    const d = document.createElement('tr');
    d.className = 'detail';
    const explain = (await analystStatus()).enabled ? `<div class="btns" style="margin-top:var(--sp-2)"><button data-explain="${esc(id)}">Explain this event</button></div><div class="analyst" data-explain-out></div>` : '';
    const win = winlogView(ev2);
    const raw = win ? `${win}<details><summary class="dim">Raw JSON</summary>${jsonView(ev2)}</details>` : jsonView(ev2);
    d.innerHTML = `<td colspan="${tr.children.length}">${eventGeoHTML(ev2)}${raw}${explain}</td>`;
    tr.after(d);
  });
  $('#save', el).onclick = () => {
    const name = `${st.q.slice(0, 40)}`;
    modal(`<h3>Save search</h3><label class="field">Name<input id="sname" value="${esc(name)}"></label><div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="primary" data-yes>Save</button></div>`, (d) => {
      $('[data-no]', d).onclick = () => d.close();
      $('[data-yes]', d).onclick = async () => {
        const n = $('#sname', d).value.trim();
        if (!n) return;
        const ok = await attempt(() => api.post('/api/saved', { name: n, query: q.value, range: st.to === 'now' ? st.from : `${st.from}..${st.to}` }), 'Search saved');
        if (ok) d.close();
      };
    });
  };
  $('#saved', el).onclick = async () => {
    const list = await attempt(() => api.get('/api/saved'));
    if (!list) return;
    modal(`<h3>Saved searches</h3>${list.length ? `<div class="stack">${list.map((s) => `<div class="row"><button class="ghost" data-load="${esc(s.id)}">${esc(s.name)}</button><span class="faint small">${esc(s.range)}</span><div class="spacer"></div><button class="danger" data-del="${esc(s.id)}">Delete</button></div>`).join('')}</div>` : '<p class="empty">Nothing saved yet.</p>'}<div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-close>Close</button></div>`, (d) => {
      $('[data-close]', d).onclick = () => d.close();
      on(d, 'click', '[data-load]', (e, b) => {
        const s = list.find((x) => x.id === b.dataset.load);
        const [from, to] = String(s.range).split('..');
        q.value = s.query; st.from = from || '-24h'; st.to = to || 'now';
        d.close(); fillCustom(); drawPresets(); run();
      });
      on(d, 'click', '[data-del]', async (e, b) => {
        if (await confirmDialog('Delete this saved search?', 'Delete') && await attempt(() => api.del('/api/saved/' + encodeURIComponent(b.dataset.del)), 'Deleted')) d.close();
      });
    });
  };

  // The analyst writes a query from plain English; it lands in the query bar to
  // be read, edited and run by the analyst, never run here.
  on(el, 'click', '#ask-go', async (ev, b) => {
    const question = $('#ask-q', el).value.trim();
    const out = $('#ask-out', el);
    if (!question) return;
    b.disabled = true;
    out.innerHTML = '<p class="faint">Asking the model for a query...</p>';
    try {
      const r = await writeQuery(question, { from: st.from, to: st.to });
      q.value = r.query || q.value;
      st.errAt = r.valid ? null : (r.at ?? null);
      paint();
      q.focus();
      out.innerHTML = queryNoteHTML(r);
    } catch (e) { out.innerHTML = `<p class="t-bad">${esc(e.message)}</p>`; } finally { b.disabled = false; }
  });
  $('#askslot', el).addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target.id === 'ask-q') { e.preventDefault(); $('#ask-go', el).click(); } });
  on(el, 'click', '[data-explain]', async (ev, b) => {
    b.disabled = true;
    try { await runInto(b.closest('td').querySelector('[data-explain-out]'), { task: 'explain_event', id: b.dataset.explain }); } finally { b.disabled = false; }
  });
  analystStatus().then((s) => { const slot = $('#askslot', el); if (slot) slot.innerHTML = askBoxHTML(s); });

  drawPresets(); fillCustom(); paint();
  run();
  window.addEventListener('resize', paint);
  return () => window.removeEventListener('resize', paint);
}
