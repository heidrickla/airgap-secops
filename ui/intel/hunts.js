// Hunts tab: YARA rules for endpoint agents and pattern hunts over events, with validate and test before saving.
import { api } from '../api.js';
import { esc, fmtTime, ago, sevBadge } from '../util.js';
import { card, tableHTML, errorBanner, on, $, toast, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast, conditionsToText, textToConditions, HUNT_OPS } from '../intel-lib.js';

const YARA_TEMPLATE = `rule example_marker
{
    meta:
        description = "Why this matters"
    strings:
        $a = "eval(base64_decode("
    condition:
        $a
}
`;

function editorHTML(write) {
  return card('Hunt editor', `<form id="hform" class="stack"><fieldset class="plain stack" ${write ? '' : 'disabled'}>
      <div class="inline-form">
        <label class="field">Name<input id="hname" required maxlength="120"></label>
        <label class="field">Kind<select id="hkind"><option value="yara">YARA rule</option><option value="pattern">Pattern over events</option></select></label>
        <label class="field">Severity<select id="hsev"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select></label>
        <label class="check"><input id="henabled" type="checkbox" checked> Enabled</label>
      </div>
      <label class="field">Description<input id="hdesc" maxlength="300"></label>
      <div id="yarabox"><label class="field">YARA source (checked by yara-x; enabled rules go to endpoint agents)<textarea id="hsrc" rows="14" spellcheck="false"></textarea></label>
        <label class="field" style="margin-top:var(--sp-2)">Sample text for Test<textarea id="hsample" rows="4" spellcheck="false" placeholder="Paste a file's text to see which rules match it"></textarea></label></div>
      <div id="patbox" hidden>
        <label class="field">Pattern given as<select id="hmode"><option value="query">a secops-query search</option><option value="conditions">a list of conditions</option></select></label>
        <label class="field" id="qbox" style="margin-top:var(--sp-2)">Search (one stage, no pipes)<input id="hquery" placeholder="src_ip=203.0.113.7 action=login_failure" spellcheck="false"></label>
        <label class="field" id="cbox" style="margin-top:var(--sp-2)" hidden>Conditions, one per line: field op value (op is ${HUNT_OPS.join(', ')}; all must hold)<textarea id="hconds" rows="5" spellcheck="false" placeholder="src_ip cidr 203.0.113.0/24&#10;action eq login_failure"></textarea></label></div>
      </fieldset>
      ${write ? '<div class="btns"><button type="button" id="validate">Validate</button><button type="button" id="test">Test</button><button class="primary" type="submit" id="save">Save</button><button type="button" class="ghost" id="reset">New hunt</button></div>' : ''}
      <div id="hres" role="status"></div></form>`, { cls: 's12', right: '<span id="hmode-l">new hunt</span>' });
}

export async function render(ctx, root) {
  const write = roleAtLeast(ctx.me.role, 'analyst');
  root.innerHTML = `${card('Hunts', '<div id="list"></div><p class="faint small">Creating or changing a hunt searches the retained events. A pattern hit raises an alert; a YARA hit an agent reports becomes a sighting.</p>', { cls: 's12' })}${editorHTML(write)}`;
  let editing = null;
  let hunts = [];

  const syncKind = () => {
    const yara = $('#hkind', root).value === 'yara';
    $('#yarabox', root).hidden = !yara;
    $('#patbox', root).hidden = yara;
    const cond = $('#hmode', root).value === 'conditions';
    $('#qbox', root).hidden = cond;
    $('#cbox', root).hidden = !cond;
  };
  const fill = (h) => {
    editing = h ? h.id : null;
    $('#hname', root).value = h ? h.name : '';
    $('#hkind', root).value = h ? h.kind : 'yara';
    $('#hsev', root).value = h ? h.severity : 'medium';
    $('#henabled', root).checked = h ? !!h.enabled : true;
    $('#hdesc', root).value = h ? h.description || '' : '';
    $('#hsrc', root).value = h ? h.source || '' : YARA_TEMPLATE;
    const conds = h && h.conditions && h.conditions.length;
    $('#hmode', root).value = conds ? 'conditions' : 'query';
    $('#hquery', root).value = h ? h.query || '' : '';
    $('#hconds', root).value = h ? conditionsToText(h.conditions) : '';
    $('#hmode-l', root).textContent = h ? `editing ${h.name}` : 'new hunt';
    $('#hres', root).innerHTML = '';
    syncKind();
  };
  // The part of the request that says what the hunt looks for; shared by validate, test and save.
  const rule = () => {
    const kind = $('#hkind', root).value;
    if (kind === 'yara') return { kind, source: $('#hsrc', root).value };
    if ($('#hmode', root).value === 'query') return { kind, query: $('#hquery', root).value.trim() };
    const { conditions, errors } = textToConditions($('#hconds', root).value);
    if (errors.length) throw new Error(errors[0]);
    if (!conditions.length) throw new Error('Add at least one condition.');
    return { kind, conditions };
  };
  const show = (html) => { $('#hres', root).innerHTML = html; };

  const load = async () => {
    try {
      hunts = await api.get('/api/intel/hunts');
      $('#list', root).innerHTML = tableHTML({
        head: ['On', 'Hunt', 'Kind', 'Severity', 'Rules', 'Matches', 'Author', ''],
        empty: 'No hunts yet. Write a YARA rule or a pattern below.',
        rows: hunts.map((h) => [
          `<label class="check"><input type="checkbox" data-toggle="${esc(h.id)}"${h.enabled ? ' checked' : ''}${write ? '' : ' disabled'} aria-label="Enable ${esc(h.name)}"></label>`,
          `<b>${esc(h.name)}</b>${h.description ? `<div class="faint small wrap-any">${esc(h.description)}</div>` : ''}`,
          `<span class="badge ${h.kind === 'yara' ? 'violet' : 'working'}">${esc(h.kind)}</span>`, sevBadge(h.severity),
          (h.rule_names || []).map((n) => `<span class="badge unk">${esc(n)}</span>`).join(' ') || '<span class="faint">-</span>',
          { h: `${esc(h.matches ?? 0)}${h.last_match ? `<div class="faint small">${esc(ago(h.last_match))}</div>` : ''}`, c: 'n' },
          esc(h.author || '-'),
          `<div class="btns"><button class="ghost" data-edit="${esc(h.id)}">${write ? 'Edit' : 'View'}</button>${write ? `<button class="ghost danger" data-del="${esc(h.id)}" data-n="${esc(h.name)}">Delete</button>` : ''}</div>`,
        ]),
      });
    } catch (e) { $('#list', root).innerHTML = errorBanner(e.message); }
  };

  $('#hkind', root).onchange = syncKind;
  $('#hmode', root).onchange = syncKind;
  on(root, 'change', '[data-toggle]', async (ev, cb) => {
    const ok = await attempt(() => api.patch('/api/intel/hunts/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Hunt enabled' : 'Hunt disabled');
    if (!ok) cb.checked = !cb.checked;
  });
  on(root, 'click', '[data-edit]', (ev, b) => { fill(hunts.find((h) => h.id === b.dataset.edit)); $('#hform', root).scrollIntoView?.({ block: 'nearest' }); });
  on(root, 'click', '[data-del]', async (ev, b) => {
    if (await confirmDialog(`Delete the hunt ${b.dataset.n}? Its sightings stay.`, 'Delete') && await attempt(() => api.del('/api/intel/hunts/' + encodeURIComponent(b.dataset.del)), 'Hunt deleted')) {
      if (editing === b.dataset.del) fill(null);
      load();
    }
  });
  fill(null);
  if (write) {
    $('#reset', root).onclick = () => fill(null);
    $('#validate', root).onclick = async () => {
      try {
        const r = await api.post('/api/intel/hunts/validate', rule());
        show(r.ok
          ? `<div class="banner ok"><div><b>The hunt is valid</b><span>${(r.rules || []).length ? 'Rules: ' + r.rules.map((n) => esc(n)).join(', ') : 'No rule names to list for a pattern.'}</span></div></div>`
          : `<div class="banner error"><div><b>The hunt is not valid</b><span class="wrap-any">${esc(r.error)}</span></div></div>`);
      } catch (e) { show(`<div class="banner error"><div><b>Cannot check</b><span>${esc(e.message)}</span></div></div>`); }
    };
    $('#test', root).onclick = async () => {
      try {
        const body = rule();
        if (body.kind === 'yara') body.sample = $('#hsample', root).value;
        const r = await api.post('/api/intel/hunts/test', body);
        if (body.kind === 'yara') {
          show(r.matches && r.matches.length
            ? `<div class="banner ok"><div><b>The sample matches</b><span>${r.matches.map((n) => esc(n)).join(', ')}</span></div></div>`
            : '<p class="empty">No rule matches the sample text.</p>');
        } else {
          show(`<p><b>${esc(r.hits)}</b> hit${r.hits === 1 ? '' : 's'} in ${esc(r.scanned ?? '?')} events scanned (last 24 hours).</p>${(r.sample || []).length ? tableHTML({ head: ['Time', 'Host', 'Message'], rows: r.sample.map((e) => [{ h: esc(fmtTime(e.time)), c: 'm' }, esc(e.host), { h: esc(e.message), c: 'wrap-any' }]) }) : ''}`);
        }
      } catch (e) { show(`<div class="banner error"><div><b>Test failed</b><span class="wrap-any">${esc(e.message)}</span></div></div>`); }
    };
    $('#hform', root).onsubmit = async (e) => {
      e.preventDefault();
      let body;
      try {
        body = { name: $('#hname', root).value.trim(), description: $('#hdesc', root).value.trim(), severity: $('#hsev', root).value, enabled: $('#henabled', root).checked, ...rule() };
      } catch (err) { toast(err.message, 'bad'); return; }
      const saved = await attempt(() => (editing ? api.put('/api/intel/hunts/' + encodeURIComponent(editing), body) : api.post('/api/intel/hunts', body)), 'Hunt saved, retrohunt started');
      if (saved) { editing = saved.id || editing; $('#hmode-l', root).textContent = `editing ${body.name}`; load(); }
    };
  }
  await load();
}
