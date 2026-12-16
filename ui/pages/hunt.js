// Live hunting: ask every endpoint one question at once. Tabs by ?tab=: the editor
// and a run's results (?run=), saved hunts, schedules, diff history, and agent tags.
import { api, qs } from '../api.js';
import { esc, fmtTime, ago, buildHash, sevBadge, fmtNum, debounce } from '../util.js';
import { card, tableHTML, pageTitle, errorBanner, on, $, $$, toast, attempt, confirmDialog, modal } from '../ui.js';
import { roleAtLeast } from '../intel-lib.js';
import {
  runStateBadge, tableOf, wordAt, suggest, markError, buildTargets, targetsText, progressText, progressPct,
  fmtMs, cellText, rowLine, csvHref, intervalText, parseTags,
} from '../hunt-lib.js';

const TABS = [['run', 'Hunt'], ['saved', 'Saved hunts'], ['schedules', 'Schedules'], ['history', 'Diff history'], ['tags', 'Agent tags']];
const PAGE = 200;
const POLL_MS = 3000;
const SEVS = ['info', 'low', 'medium', 'high', 'critical'];

export async function render(ctx) {
  const el = ctx.el;
  const q = ctx.route.query;
  const tab = (TABS.find((t) => t[0] === q.tab) || TABS[0])[0];
  const write = roleAtLeast(ctx.me.role, 'analyst');
  el.innerHTML = pageTitle('Hunt', 'Ask every endpoint one question; agents answer from their own collectors, never a shell')
    + `<div class="tabs" role="tablist" id="hunt-tabs">${TABS.map(([id, label]) => `<button role="tab" aria-selected="${id === tab}" data-t="${id}">${esc(label)}</button>`).join('')}</div>
      <div class="grid" id="hunt-body"></div>`;
  $('#hunt-tabs', el).addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-t]');
    if (b) location.hash = buildHash(['hunt'], b.dataset.t === 'run' ? {} : { tab: b.dataset.t });
  });
  const body = $('#hunt-body', el);
  const offs = [];
  try {
    if (tab === 'run') await runTab(body, q, write, offs);
    else if (tab === 'saved') await savedTab(body, write);
    else if (tab === 'schedules') await schedulesTab(body, write);
    else if (tab === 'history') await historyTab(body, q);
    else await tagsTab(body, write);
  } catch (e) { body.innerHTML = errorBanner(e.message); }
  return () => offs.forEach((f) => f());
}

// The schema help: every table, its columns and types, with what it costs.
function schemaHTML(schema, table) {
  const t = schema.tables.find((x) => x.name === table);
  if (!t) {
    return `<p class="faint small">Pick a table to see its columns.</p>${tableHTML({
      head: ['Table', 'What it holds'],
      rows: schema.tables.map((x) => [`<a href="#" data-table="${esc(x.name)}" class="mono">${esc(x.name)}</a>`, esc(x.doc)]),
    })}`;
  }
  return `<p class="small">${esc(t.doc)}${t.required ? ` <span class="badge warn">needs ${esc(t.required)} = '...'</span>` : ''}</p>
    <p class="faint small mono wrap-any">${esc(t.example)}</p>
    ${tableHTML({
      head: ['Column', 'Type', 'Meaning'],
      rows: t.columns.map((c) => [
        `<a href="#" data-col="${esc(c.name)}" class="mono">${esc(c.name)}</a>`,
        esc(c.ty) + (c.costly ? ' <span class="badge violet" title="Computed only when asked for">costly</span>' : '') + (c.content ? ' <span class="badge warn" title="Needs the policy to allow history content">content</span>' : ''),
        esc(c.doc),
      ]),
    })}
    <p class="small"><a href="#" data-table="">All tables</a></p>`;
}

function targetHTML(tags, write) {
  const allTags = [...new Set(tags.flatMap((a) => a.tags))].sort();
  return `<fieldset class="plain stack" ${write ? '' : 'disabled'}>
    <div class="chips" role="radiogroup" aria-label="Targets">
      <label class="check"><input type="radio" name="tmode" value="all" checked> All agents (${tags.length})</label>
      <label class="check"><input type="radio" name="tmode" value="agents"> Chosen agents</label>
      <label class="check"><input type="radio" name="tmode" value="tags"> Agents with a tag</label>
    </div>
    <div id="t-agents" class="chips" hidden>${tags.map((a) => `<label class="check"><input type="checkbox" data-agent="${esc(a.agent_id)}"> ${esc(a.hostname)}${a.online ? '' : ' <span class="faint small">offline</span>'}</label>`).join('') || '<span class="faint small">No agents are enrolled.</span>'}</div>
    <div id="t-tags" class="chips" hidden>${allTags.map((t) => `<label class="check"><input type="checkbox" data-tag="${esc(t)}"> ${esc(t)}</label>`).join('') || '<span class="faint small">No tags yet: add them on the Agent tags tab.</span>'}</div>
  </fieldset>`;
}

async function runTab(body, q, write, offs) {
  const [schema, tags, runs] = await Promise.all([api.get('/api/hunts/schema'), api.get('/api/hunts/tags'), api.get('/api/hunts/runs?limit=20')]);
  let preset = q.q || '';
  let presetName = '';
  if (q.saved) {
    const s = await api.get('/api/hunts/saved/' + encodeURIComponent(q.saved));
    preset = s.query;
    presetName = s.name;
  }
  const hostOf = (id) => (tags.find((a) => a.agent_id === id) || {}).hostname || id;
  body.innerHTML = card('Query', `<form id="hq" class="stack">
      <label class="field">Hunt query: SELECT columns FROM table WHERE ... LIMIT n
        <textarea id="query" rows="5" spellcheck="false" autocomplete="off" placeholder="select name, port, process from listening_ports where port < 1024" ${write ? '' : 'readonly'}>${esc(preset)}</textarea></label>
      <div id="qerr" class="qerr" role="alert" hidden></div>
      <div id="qhint" class="faint small mono wrap-any" aria-live="polite"></div>
      <div class="inline-form">
        <label class="field">Name<input id="qname" maxlength="200" value="${esc(presetName)}" placeholder="optional"></label>
        <label class="field">Rows per agent<input id="qrows" type="number" min="1" max="${schema.max_rows}" value="1000"></label>
        <label class="field">Time limit (seconds)<input id="qtime" type="number" min="1" max="600" value="60"></label>
      </div>
      ${targetHTML(tags, write)}
      ${write ? '<div class="btns"><button type="button" id="qcheck">Check</button><button type="button" id="qsave">Save</button><button class="primary" type="submit">Run hunt</button></div>' : '<p class="faint small">Viewers can read hunts and results; analysts run them.</p>'}
    </form>`, { cls: 's8' })
    + card('Tables and columns', `<div id="schema">${schemaHTML(schema, tableOf(preset))}</div>`, { cls: 's4' })
    + (q.run ? '<div class="s12" id="run-view"></div>' : '')
    + card('Recent runs', tableHTML({
      head: ['Started', 'Hunt', 'By', 'Targets', 'State', 'Progress'],
      empty: 'No hunt has run yet.',
      rows: runs.map((r) => [
        esc(fmtTime(r.created)),
        `<a href="${buildHash(['hunt'], { run: r.id })}">${esc(r.name)}</a>${r.schedule_id ? ' <span class="badge violet">scheduled</span>' : ''}`,
        esc(r.author), esc(targetsText(r.targets, hostOf)), runStateBadge(r.state), esc(progressText(r.progress)),
      ]),
    }), { cls: 's12' });

  const ta = $('#query', body);
  const showSchema = () => { $('#schema', body).innerHTML = schemaHTML(schema, tableOf(ta.value)); };
  const hint = () => {
    const words = suggest(schema, tableOf(ta.value), wordAt(ta.value, ta.selectionStart)).slice(0, 12);
    $('#qhint', body).textContent = words.length ? words.join('  ') : '';
  };
  const clearErr = () => { $('#qerr', body).hidden = true; };
  const showErr = (e) => {
    const box = $('#qerr', body);
    box.hidden = false;
    box.innerHTML = `${esc(e.message)}${e.body && e.body.at !== undefined && e.body.at !== null ? `<pre class="json">${markError(ta.value, e.body.at)}</pre>` : ''}`;
  };
  const changed = debounce(() => { showSchema(); hint(); }, 150);
  ta.addEventListener('input', () => { clearErr(); changed(); });
  ta.addEventListener('click', hint);
  on(body, 'click', '[data-table]', (ev, a) => {
    ev.preventDefault();
    if (a.dataset.table && write && !ta.value.trim()) {
      const t = schema.tables.find((x) => x.name === a.dataset.table);
      ta.value = t ? t.example : ta.value;
    }
    $('#schema', body).innerHTML = schemaHTML(schema, a.dataset.table || '');
  });
  on(body, 'click', '[data-col]', (ev, a) => {
    ev.preventDefault();
    if (!write) return;
    const at = ta.selectionStart;
    const typed = wordAt(ta.value, at);
    ta.value = ta.value.slice(0, at - typed.length) + a.dataset.col + ta.value.slice(at);
    ta.focus();
    ta.selectionStart = ta.selectionEnd = at - typed.length + a.dataset.col.length;
  });
  on(body, 'change', 'input[name="tmode"]', (ev, r) => {
    $('#t-agents', body).hidden = r.value !== 'agents';
    $('#t-tags', body).hidden = r.value !== 'tags';
  });
  const targets = () => {
    const mode = ($('input[name="tmode"]:checked', body) || {}).value || 'all';
    return buildTargets(mode, $$('[data-agent]:checked', body).map((c) => c.dataset.agent), $$('[data-tag]:checked', body).map((c) => c.dataset.tag));
  };
  const check = async () => {
    try {
      const s = await api.post('/api/hunts/validate', { query: ta.value });
      clearErr();
      return s;
    } catch (e) { showErr(e); return null; }
  };
  if (write) {
    $('#qcheck', body).addEventListener('click', async () => {
      const s = await check();
      if (s) toast(`Valid: ${s.columns.length} column${s.columns.length === 1 ? '' : 's'} from ${s.table}${s.content ? ', with shell history content' : ''}`);
    });
    $('#qsave', body).addEventListener('click', async () => {
      if (!(await check())) return;
      saveDialog({ query: ta.value, name: $('#qname', body).value });
    });
    $('#hq', body).addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const r = await api.post('/api/hunts/runs', {
          query: ta.value, name: $('#qname', body).value || undefined, targets: targets(),
          max_rows: Number($('#qrows', body).value) || 0, timeout_secs: Number($('#qtime', body).value) || 0,
          saved_id: q.saved || undefined,
        });
        toast(`Hunt sent to ${r.progress.agents} agent${r.progress.agents === 1 ? '' : 's'}`);
        location.hash = buildHash(['hunt'], { run: r.id });
      } catch (e) { showErr(e); }
    });
  }
  if (q.run) await runView($('#run-view', body), q, write, offs, hostOf);
}

// One run: per-agent progress (polled while it runs) and the merged results grid.
async function runView(box, q, write, offs, hostOf) {
  const id = q.run;
  let filter = q.f || '';
  let agent = q.agent || '';
  let offset = 0;
  let run = await api.get('/api/hunts/runs/' + encodeURIComponent(id));
  let lastRows = -1;
  box.innerHTML = '<div class="grid" id="rv"></div>';
  const rv = $('#rv', box);

  const drawProgress = () => {
    const p = run.progress;
    return card(`Run: ${run.name}`, `<p class="mono small wrap-any">${esc(run.query)}</p>
      <p class="small">${esc(progressText(p))}. Asked ${esc(targetsText(run.targets, hostOf))} as ${esc(run.author)}, ${esc(ago(run.created))}.</p>
      <div class="bar thin" role="progressbar" aria-label="Agents answered" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${progressPct(p)}"><b class="f-ok" style="width:${progressPct(p)}%"></b></div>
      ${tableHTML({
        head: ['Agent', 'State', 'Rows', 'Time', 'Scanned', 'Note'],
        rows: run.agents.map((a) => [
          `<a href="${buildHash(['endpoints', a.agent_id])}">${esc(a.hostname)}</a>`,
          runStateBadge(a.state),
          { h: a.state === 'done' ? fmtNum(a.rows) : '', c: 'n' },
          { h: esc(fmtMs(a.elapsed_ms)), c: 'n' },
          { h: a.scanned === null || a.scanned === undefined ? '' : fmtNum(a.scanned), c: 'n' },
          `${a.truncated ? '<span class="badge warn">row limit reached</span> ' : ''}${a.timed_out ? '<span class="badge warn">time limit reached</span> ' : ''}${a.error ? `<span class="t-bad small">${esc(a.error)}</span>` : ''}`,
        ]),
      })}`, {
      cls: 's12',
      right: `${runStateBadge(run.state)} ${write ? '<button class="ghost danger" id="rdel">Delete run</button>' : ''}`,
    });
  };

  const drawResults = async () => {
    const res = await api.get(`/api/hunts/runs/${encodeURIComponent(id)}/results${qs({ agent, q: filter, limit: PAGE, offset })}`);
    const cols = res.columns.filter((c) => c !== 'agent_id');
    const more = res.offset + res.rows.length < res.total;
    $('#grid', rv).innerHTML = tableHTML({
      head: cols.map(esc),
      empty: run.state === 'running' ? 'No rows yet; agents answer on their next check-in (about 30 seconds).' : 'No rows match.',
      rows: res.rows.map((r) => cols.map((c) => (c === 'agent'
        ? `<a href="${buildHash(['endpoints', r.agent_id])}">${esc(r.agent)}</a>`
        : { h: esc(cellText(r[c])), c: typeof r[c] === 'number' ? 'n' : 'wrap-any' }))),
    }) + `<div class="btns"><span class="faint small">${res.total ? `${res.offset + 1} to ${res.offset + res.rows.length} of ${fmtNum(res.total)}` : ''}</span>
        ${res.offset > 0 ? '<button class="ghost" id="prev">Previous</button>' : ''}${more ? '<button class="ghost" id="next">Next</button>' : ''}</div>`;
    $('#csv', rv).href = csvHref(id, { agent, q: filter });
  };

  rv.innerHTML = `<div class="s12" id="prog">${drawProgress()}</div>`
    + card('Results', `<div class="toolbar">
        <label class="field grow">Filter<input id="rf" value="${esc(filter)}" placeholder="text in any column"></label>
        <label class="field">Agent<select id="ra"><option value="">all agents</option>${run.agents.map((a) => `<option value="${esc(a.agent_id)}"${a.agent_id === agent ? ' selected' : ''}>${esc(a.hostname)}</option>`).join('')}</select></label>
      </div><div id="grid"></div>`, { cls: 's12', right: `<a class="btn" id="csv" href="${esc(csvHref(id, { agent, q: filter }))}" download>Export CSV</a>` });
  await drawResults();
  lastRows = run.progress.rows;

  const refilter = debounce(() => { offset = 0; drawResults().catch((e) => toast(e.message, 'bad')); }, 250);
  $('#rf', rv).addEventListener('input', (ev) => { filter = ev.target.value; refilter(); });
  $('#ra', rv).addEventListener('change', (ev) => { agent = ev.target.value; offset = 0; drawResults().catch((e) => toast(e.message, 'bad')); });
  on(rv, 'click', '#next', () => { offset += PAGE; drawResults(); });
  on(rv, 'click', '#prev', () => { offset = Math.max(0, offset - PAGE); drawResults(); });
  on(rv, 'click', '#rdel', async () => {
    if (!(await confirmDialog('Delete this run and its rows? The agents have already answered; nothing changes on them.', 'Delete'))) return;
    if (await attempt(() => api.del('/api/hunts/runs/' + encodeURIComponent(id)), 'Run deleted')) location.hash = buildHash(['hunt']);
  });

  if (run.state === 'running') {
    const t = setInterval(async () => {
      try {
        run = await api.get('/api/hunts/runs/' + encodeURIComponent(id));
        $('#prog', rv).innerHTML = drawProgress();
        if (run.progress.rows !== lastRows) { lastRows = run.progress.rows; await drawResults(); }
        if (run.state !== 'running') clearInterval(t);
      } catch { clearInterval(t); }
    }, POLL_MS);
    offs.push(() => clearInterval(t));
  }
}

function saveDialog({ query, name = '', id = '', description = '', severity = 'medium' }) {
  modal(`<h3>${id ? 'Edit saved hunt' : 'Save hunt'}</h3><form class="stack" id="sv">
      <label class="field">Name<input id="sn" required maxlength="200" value="${esc(name)}"></label>
      <label class="field">Description<input id="sd" maxlength="4000" value="${esc(description)}"></label>
      <label class="field">Severity for schedule alerts<select id="ss">${SEVS.map((s) => `<option${s === severity ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
      <label class="field">Query<textarea id="sq" rows="4" spellcheck="false">${esc(query)}</textarea></label>
      <div id="serr" class="qerr" hidden></div>
      <div class="btns"><button type="button" class="ghost" data-no>Cancel</button><button class="primary" type="submit">Save</button></div></form>`, (d) => {
    $('[data-no]', d).onclick = () => d.close();
    $('#sv', d).addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const b = { name: $('#sn', d).value, description: $('#sd', d).value, severity: $('#ss', d).value, query: $('#sq', d).value };
      try {
        if (id) await api.put('/api/hunts/saved/' + encodeURIComponent(id), b);
        else await api.post('/api/hunts/saved', b);
        toast('Hunt saved');
        d.close();
        if (id) location.reload();
      } catch (e) { $('#serr', d).hidden = false; $('#serr', d).textContent = e.message; }
    });
  });
}

function scheduleDialog(saved, tags) {
  modal(`<h3>Schedule a hunt</h3><form class="stack" id="sc">
      <label class="field">Name<input id="cn" maxlength="200" value="${esc(saved ? saved.name : '')}"></label>
      ${saved ? `<p class="mono small wrap-any">${esc(saved.query)}</p>` : '<label class="field">Query<textarea id="cq" rows="4" spellcheck="false"></textarea></label>'}
      <div class="inline-form">
        <label class="field">Every (minutes, 15 to 10080)<input id="ci" type="number" min="15" max="10080" value="${saved ? saved.interval_minutes : 60}"></label>
        <label class="field">Alert severity<select id="cs">${SEVS.map((s) => `<option${s === (saved ? saved.severity : 'medium') ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
      </div>
      <label class="check"><input type="checkbox" id="cd" checked> Diff each run against the last one</label>
      <label class="check"><input type="checkbox" id="ca" checked> Raise an alert when new rows appear</label>
      ${targetHTML(tags, true)}
      <div id="cerr" class="qerr" hidden></div>
      <div class="btns"><button type="button" class="ghost" data-no>Cancel</button><button class="primary" type="submit">Schedule</button></div></form>`, (d) => {
    $('[data-no]', d).onclick = () => d.close();
    on(d, 'change', 'input[name="tmode"]', (ev, r) => {
      $('#t-agents', d).hidden = r.value !== 'agents';
      $('#t-tags', d).hidden = r.value !== 'tags';
    });
    $('#sc', d).addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const mode = ($('input[name="tmode"]:checked', d) || {}).value || 'all';
      const b = {
        name: $('#cn', d).value || undefined,
        saved_id: saved ? saved.id : undefined,
        query: saved ? undefined : $('#cq', d).value,
        interval_minutes: Number($('#ci', d).value),
        severity: $('#cs', d).value, diff: $('#cd', d).checked, alert: $('#ca', d).checked,
        targets: buildTargets(mode, $$('[data-agent]:checked', d).map((c) => c.dataset.agent), $$('[data-tag]:checked', d).map((c) => c.dataset.tag)),
      };
      try {
        await api.post('/api/hunts/schedules', b);
        toast('Schedule created; its first run starts within a minute');
        d.close();
        location.hash = buildHash(['hunt'], { tab: 'schedules' });
      } catch (e) { $('#cerr', d).hidden = false; $('#cerr', d).textContent = e.message; }
    });
  });
}

async function savedTab(body, write) {
  const [list, tags] = await Promise.all([api.get('/api/hunts/saved'), write ? api.get('/api/hunts/tags') : Promise.resolve([])]);
  const draw = (filter) => tableHTML({
    head: ['Hunt', 'Query', 'Severity', 'Source', ''],
    empty: 'No saved hunt matches.',
    rows: list.filter((h) => !filter || [h.name, h.description, h.query, ...(h.techniques || [])].join(' ').toLowerCase().includes(filter)).map((h) => [
      `<a href="${buildHash(['hunt'], { saved: h.id })}">${esc(h.name)}</a><div class="faint small">${esc(h.description)}</div>${(h.techniques || []).map((t) => `<span class="badge violet">${esc(t)}</span>`).join(' ')}`,
      { h: esc(h.query), c: 'mono wrap-any' },
      sevBadge(h.severity),
      h.builtin ? `<span class="badge unk">built-in</span>${h.diff ? ' <span class="badge working" title="Suggested for a schedule with diff alerts">diff</span>' : ''}` : `<span class="badge working">${esc(h.author)}</span>`,
      write ? `<div class="btns"><button class="ghost" data-sched="${esc(h.id)}">Schedule</button>${h.builtin ? '' : `<button class="ghost" data-edit="${esc(h.id)}">Edit</button><button class="ghost danger" data-del="${esc(h.id)}">Delete</button>`}</div>` : '',
    ]),
  });
  body.innerHTML = card('Saved hunts', `<div class="toolbar"><label class="field grow">Filter<input id="sf" placeholder="name, table, technique"></label></div><div id="sl">${draw('')}</div>`, { cls: 's12', right: `${list.filter((h) => h.builtin).length} built-in, ${list.filter((h) => !h.builtin).length} saved` });
  $('#sf', body).addEventListener('input', debounce((ev) => { $('#sl', body).innerHTML = draw(ev.target.value.toLowerCase()); }, 150));
  const byId = (id) => list.find((h) => h.id === id);
  on(body, 'click', '[data-sched]', (ev, b) => scheduleDialog(byId(b.dataset.sched), tags));
  on(body, 'click', '[data-edit]', (ev, b) => { const h = byId(b.dataset.edit); saveDialog({ ...h }); });
  on(body, 'click', '[data-del]', async (ev, b) => {
    if (!(await confirmDialog(`Delete the saved hunt "${byId(b.dataset.del).name}"?`, 'Delete'))) return;
    if (await attempt(() => api.del('/api/hunts/saved/' + encodeURIComponent(b.dataset.del)), 'Deleted')) b.closest('tr').remove();
  });
}

async function schedulesTab(body, write) {
  const [list, tags] = await Promise.all([api.get('/api/hunts/schedules'), api.get('/api/hunts/tags')]);
  const hostOf = (id) => (tags.find((a) => a.agent_id === id) || {}).hostname || id;
  body.innerHTML = card('Scheduled hunts', tableHTML({
    head: ['On', 'Hunt', 'Every', 'Targets', 'Diff', 'Last run', 'New rows 7d', ''],
    empty: 'No scheduled hunts. Schedule one from Saved hunts.',
    rows: list.map((s) => [
      `<label class="check"><input type="checkbox" data-toggle="${esc(s.id)}"${s.enabled ? ' checked' : ''}${write ? '' : ' disabled'} aria-label="Enable ${esc(s.name)}"></label>`,
      `${esc(s.name)}<div class="faint small mono wrap-any">${esc(s.query)}</div>`,
      esc(intervalText(s.interval_minutes)),
      esc(targetsText(s.targets, hostOf)),
      s.diff ? `${s.alert ? sevBadge(s.severity) : '<span class="badge unk">history only</span>'}` : '<span class="faint small">off</span>',
      s.last_run ? `<a href="${buildHash(['hunt'], { run: s.last_run })}">${esc(ago(s.last_run_time))}</a>` : `<span class="faint small">due ${esc(fmtTime(s.next_due))}</span>`,
      { h: s.added_7d ? `<a href="${buildHash(['hunt'], { tab: 'history', schedule: s.id })}">${s.added_7d}</a>` : '0', c: 'n' },
      write ? `<div class="btns"><button class="ghost" data-run="${esc(s.id)}">Run now</button><button class="ghost danger" data-del="${esc(s.id)}">Delete</button></div>` : '',
    ]),
  }), { cls: 's12', right: write ? `<a class="btn" href="${buildHash(['hunt'], { tab: 'saved' })}">Schedule a saved hunt</a>` : '' });
  on(body, 'change', '[data-toggle]', async (ev, cb) => {
    const ok = await attempt(() => api.patch('/api/hunts/schedules/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Schedule on' : 'Schedule off');
    if (!ok) cb.checked = !cb.checked;
  });
  on(body, 'click', '[data-run]', async (ev, b) => {
    const r = await attempt(() => api.post(`/api/hunts/schedules/${encodeURIComponent(b.dataset.run)}/run`, {}));
    if (r && r.id) location.hash = buildHash(['hunt'], { run: r.id });
  });
  on(body, 'click', '[data-del]', async (ev, b) => {
    if (!(await confirmDialog('Delete this schedule and its diff history? Past runs stay until they age out.', 'Delete'))) return;
    if (await attempt(() => api.del('/api/hunts/schedules/' + encodeURIComponent(b.dataset.del)), 'Deleted')) b.closest('tr').remove();
  });
}

async function historyTab(body, q) {
  const [list, scheds] = await Promise.all([api.get('/api/hunts/diffs' + qs({ schedule: q.schedule || '', limit: 500 })), api.get('/api/hunts/schedules')]);
  body.innerHTML = card('Diff history', `<div class="toolbar"><label class="field">Schedule<select id="hs"><option value="">all schedules</option>${scheds.map((s) => `<option value="${esc(s.id)}"${s.id === q.schedule ? ' selected' : ''}>${esc(s.name)}</option>`).join('')}</select></label></div>`
    + tableHTML({
      head: ['When', 'Schedule', 'Agent', 'Change', 'Row', 'Alert'],
      empty: 'No changes yet. The first run of a schedule is its baseline.',
      rows: list.map((d) => [
        esc(fmtTime(d.time)),
        `<a href="${buildHash(['hunt'], { run: d.run_id })}">${esc(d.schedule)}</a>`,
        `<a href="${buildHash(['endpoints', d.agent_id])}">${esc(d.hostname)}</a>`,
        `<span class="badge ${d.change === 'added' ? 'bad' : 'unk'}">${esc(d.change)}</span>`,
        { h: esc(rowLine(d.row)), c: 'mono wrap-any' },
        d.alert_id ? `<a href="${buildHash(['alerts', d.alert_id])}">alert</a>` : '',
      ]),
    }), { cls: 's12', right: `${list.length} change${list.length === 1 ? '' : 's'}` });
  $('#hs', body).addEventListener('change', (ev) => { location.hash = buildHash(['hunt'], ev.target.value ? { tab: 'history', schedule: ev.target.value } : { tab: 'history' }); });
}

async function tagsTab(body, write) {
  const list = await api.get('/api/hunts/tags');
  body.innerHTML = card('Agent tags', `<p class="faint small">Tags pick the agents a hunt asks. Separate tags with spaces or commas.</p>` + tableHTML({
    head: ['Agent', 'Tags', ''],
    empty: 'No agents are enrolled.',
    rows: list.map((a) => [
      `<a href="${buildHash(['endpoints', a.agent_id])}">${esc(a.hostname)}</a>${a.online ? '' : ' <span class="faint small">offline</span>'}`,
      write ? `<label class="field"><span class="faint small">Tags for ${esc(a.hostname)}</span><input data-tags="${esc(a.agent_id)}" value="${esc(a.tags.join(' '))}" placeholder="web dmz"></label>` : a.tags.map((t) => `<span class="badge violet">${esc(t)}</span>`).join(' '),
      write ? `<button class="ghost" data-save="${esc(a.agent_id)}">Save</button>` : '',
    ]),
  }), { cls: 's12' });
  on(body, 'click', '[data-save]', async (ev, b) => {
    const input = $(`[data-tags="${CSS.escape(b.dataset.save)}"]`, body);
    const r = await attempt(() => api.put('/api/hunts/tags/' + encodeURIComponent(b.dataset.save), { tags: parseTags(input.value) }), 'Tags saved');
    if (r && r.tags) input.value = r.tags.join(' ');
  });
}
