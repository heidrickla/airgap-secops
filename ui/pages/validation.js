// Validation: proof that detections fire. Emulation runs on a test agent,
// red-team imports, the result of each check, detection gaps and schedules.
import { api } from '../api.js';
import { esc, fmtTime, ago, buildHash } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, on, $, $$, modal, attempt, confirmDialog, toast } from '../ui.js';

const STATE_CLASS = {
  detected: 'ok', partial: 'warn', missed: 'bad', no_rule: 'bad', failed: 'bad',
  waiting: 'working', running: 'working', queued: 'unk', skipped: 'unk', unmapped: 'unk',
};
export const STATE_LABEL = {
  detected: 'detected', partial: 'partly detected', missed: 'missed', no_rule: 'no rule', failed: 'failed',
  waiting: 'waiting for alerts', running: 'running', queued: 'queued', skipped: 'skipped', unmapped: 'no technique',
};
export const stateBadge = (s) => `<span class="badge ${STATE_CLASS[s] || 'unk'}">${esc(STATE_LABEL[s] || s)}</span>`;
const GAP_LABEL = { regressed: 'stopped firing', no_rule: 'no rule', not_validated: 'not validated' };
const GAP_CLASS = { regressed: 'bad', no_rule: 'warn', not_validated: 'unk' };

const ruleList = (list, cls = 'violet') => (list || []).map((r) => `<span class="badge ${cls}">${esc(r.rule_id || r)}</span>`).join(' ') || '<span class="faint">none</span>';
const techList = (list) => (list || []).map((t) => `<a class="badge violet" href="${buildHash(['detections'], { technique: t })}">${esc(t)}</a>`).join(' ');

// Counts of a run's checks, as a short line of badges.
export function countsHTML(counts) {
  const order = ['detected', 'partial', 'missed', 'no_rule', 'failed', 'skipped', 'unmapped', 'waiting', 'running', 'queued'];
  return order.filter((k) => counts && counts[k]).map((k) => `<span class="badge ${STATE_CLASS[k]}">${counts[k]} ${esc(STATE_LABEL[k])}</span>`).join(' ') || '<span class="faint">no checks</span>';
}

function runsCard(runs) {
  return card('Runs', tableHTML({
    head: ['Started', 'Run', 'Kind', 'Target', 'By', 'Results'],
    empty: 'No validation runs yet. Run tests on a test agent or import a red-team engagement.',
    rows: runs.map((r) => [
      { h: `<span title="${esc(fmtTime(r.created))}">${esc(ago(r.created))}</span>`, c: 'm' },
      `<a href="${buildHash(['validation', 'runs', r.id])}">${esc(r.name)}</a>${r.schedule_id ? ' <span class="badge unk">scheduled</span>' : ''}`,
      `<span class="badge ${r.kind === 'redteam' ? 'warn' : 'working'}">${r.kind === 'redteam' ? 'red team' : 'emulation'}</span>`,
      esc(r.host || ''), esc(r.author), countsHTML(r.counts),
    ]),
  }));
}

function gapsCard(gaps) {
  return card('Detection gaps', tableHTML({
    head: ['Technique', 'Tactic', 'Gap', 'Rules', 'Tests', 'Detail'],
    empty: 'No gaps: every technique with a rule has been proved.',
    rows: gaps.map((g) => [
      `<a class="mono" href="${buildHash(['detections'], { technique: g.technique })}">${esc(g.technique)}</a><div class="faint small">${esc(g.name)}</div>`,
      esc(g.tactic), `<span class="badge ${GAP_CLASS[g.reason]}">${esc(GAP_LABEL[g.reason] || g.reason)}</span>`,
      { h: String(g.rules), c: 'n' }, (g.tests || []).map((t) => `<span class="mono small">${esc(t)}</span>`).join(', '),
      { h: esc(g.detail), c: 'wrap-any' },
    ]),
  }), { right: `${gaps.length} gap${gaps.length === 1 ? '' : 's'}` });
}

function schedulesCard(list, isAdmin) {
  return card('Schedules', tableHTML({
    head: ['On', 'Schedule', 'Agent', 'Tests', 'Every', 'Last run', 'Next run', ''],
    empty: 'No schedules. A schedule reruns a test set on one agent and alerts when a validated detection stops firing.',
    rows: list.map((s) => [
      `<label class="check"><input type="checkbox" data-sched="${esc(s.id)}"${s.enabled ? ' checked' : ''}${isAdmin ? '' : ' disabled'} aria-label="Enable ${esc(s.name)}"></label>`,
      esc(s.name), { h: esc(s.agent_id), c: 'mono small' }, esc(s.tests.join(', ')), `${s.every_hours} h`,
      s.last_run ? esc(ago(s.last_run)) : '<span class="faint">never</span>',
      s.next_run ? esc(fmtTime(s.next_run)) : '<span class="faint">off</span>',
      isAdmin ? `<button class="ghost small" data-sdel="${esc(s.id)}">Delete</button>` : '',
    ]),
  }), { right: isAdmin ? '<button data-new-sched>New schedule</button>' : '' });
}

function testsCard(lib) {
  return card('Test library', tableHTML({
    head: ['Test', 'Techniques', 'Expected rules', 'Needs', 'Notes'],
    rows: lib.tests.map((t) => [
      `${esc(t.name)}<div class="faint small mono">${esc(t.id)}</div>`,
      techList(t.techniques.map((x) => x.id)),
      ruleList(t.expected_rules) + (t.optional_rules.length ? `<div class="faint small">optional: ${esc(t.optional_rules.join(', '))}</div>` : ''),
      esc([...(t.requires.programs || []), t.requires.canary ? 'a canary path' : '', t.requires.network ? 'DNS (allow_network)' : ''].filter(Boolean).join(', ')),
      { h: `<details><summary>${t.steps.length} step${t.steps.length === 1 ? '' : 's'}</summary><pre class="json">${esc([...t.steps, ...t.cleanup].map((s) => s.line).join('\n'))}</pre></details>${t.notes ? `<div class="faint small">${esc(t.notes)}</div>` : ''}`, c: 'wrap-any' },
    ]),
  }), { right: `${lib.tests.length} tests` });
}

async function runDetail(el, id) {
  const d = await api.get('/api/validation/runs/' + encodeURIComponent(id));
  const r = d.run;
  el.innerHTML = pageTitle(r.name, `${r.kind === 'redteam' ? 'Red-team import' : 'Emulation run'}${r.host ? ' on ' + r.host : ''}, ${fmtTime(r.created)}`,
    `<a class="btn" href="#/validation">All runs</a>${r.state === 'running' ? '<button class="primary" id="eval">Check now</button>' : ''}`)
    + card('Summary', `<p>${countsHTML(r.counts)}</p><p class="faint small">Alerts are matched on the target host within ${Math.round(r.window_secs / 60)} minute${r.window_secs === 60 ? '' : 's'} of each ${r.kind === 'redteam' ? 'step' : 'test'}.</p>`)
    + card('Checks', tableHTML({
      head: ['#', 'Check', 'Techniques', 'Result', 'Seen', 'Missing', 'Extras', 'Detail'],
      rows: d.checks.map((c) => [
        { h: String(c.seq + 1), c: 'n' },
        `${esc(c.label)}${c.test_id ? `<div class="faint small mono">${esc(c.test_id)}${c.marker ? ' ' + esc(c.marker) : ''}</div>` : ''}${c.started ? `<div class="faint small">${esc(fmtTime(c.started))}</div>` : ''}`,
        techList(c.techniques), stateBadge(c.state),
        (c.seen || []).map((a) => `<a class="badge ok" href="#/alerts/${esc(a.alert_id)}">${esc(a.rule_id)}</a>`).join(' ') || '<span class="faint">none</span>',
        ruleList(c.missing, 'bad'),
        (c.extras || []).map((a) => `<a class="badge unk" href="#/alerts/${esc(a.alert_id)}">${esc(a.rule_id)}</a>`).join(' '),
        { h: esc(c.detail) + (c.events && c.events.length ? `<div class="faint small">${c.events.map((e) => `${e.seen} event${e.seen === 1 ? '' : 's'} like ${esc(e.event.kind || '')} ${esc(e.event.action || '')}`).join('; ')}</div>` : '') + (c.source && c.source.tool ? `<div class="faint small">${esc(c.source.tool)} run ${esc(c.source.run_id)}, techniques from ${esc(c.source.technique_source)}</div>` : ''), c: 'wrap-any' },
      ]),
    }));
  const ev = $('#eval', el);
  if (ev) ev.onclick = async () => { if (await attempt(() => api.post(`/api/validation/runs/${encodeURIComponent(id)}/evaluate`))) await runDetail(el, id); };
}

function agentOptions(agents) {
  return agents.filter((a) => !a.revoked).map((a) => `<option value="${esc(a.id)}">${esc(a.hostname)}${a.online ? '' : ' (offline)'}</option>`).join('');
}

async function runDialog(lib, done) {
  const agents = await api.get('/api/fleet/agents');
  if (!agents.length) { toast('Enroll a test agent first', 'bad'); return; }
  modal(`<h3>Run detection tests</h3>
    <p class="faint small">The agent runs each test with fixed commands and cleans up after it. Its own policy must turn on emulate.enabled; use a test host, not production.</p>
    <label>Test agent<select id="v-agent">${agentOptions(agents)}</select></label>
    <label>Tests<select id="v-set">${lib.sets.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${s.tests.length})</option>`).join('')}<option value="">Choose tests...</option></select></label>
    <div id="v-pick" hidden>${lib.tests.map((t) => `<label class="check"><input type="checkbox" value="${esc(t.id)}"> ${esc(t.name)}</label>`).join('')}</div>
    <label>Wait for alerts (minutes)<input id="v-win" type="number" min="1" max="120" value="${lib.window_minutes || 10}"></label>
    <div class="btns"><button class="ghost" data-x>Cancel</button><button class="primary" data-go>Run</button></div>`, (d) => {
    $('#v-set', d).onchange = (e) => { $('#v-pick', d).hidden = e.target.value !== ''; };
    $('[data-x]', d).onclick = () => d.close();
    $('[data-go]', d).onclick = async () => {
      const set = $('#v-set', d).value;
      const tests = $$('#v-pick input:checked', d).map((i) => i.value);
      const body = { agent_id: $('#v-agent', d).value, window_minutes: Number($('#v-win', d).value) };
      if (set) body.set = set; else body.tests = tests;
      const r = await attempt(() => api.post('/api/validation/runs', body), 'Tests queued');
      if (r && r.run) { d.close(); done(r.run.id); }
    };
  });
}

function importDialog(lib, done) {
  modal(`<h3>Import red-team runs</h3>
    <p class="faint small">Choose the engagement's engagement.json and the run.json files from its tool-runs folder (or a bundle of them). Each executed run is matched against alerts by time, target and ATT&CK technique.</p>
    <label>Files<input id="rt-files" type="file" accept=".json,application/json" multiple></label>
    <label>Wait for alerts after each step (minutes)<input id="rt-win" type="number" min="1" max="120" value="${lib.window_minutes || 10}"></label>
    <div class="btns">${lib.redteam_dir ? '<button class="ghost" data-scan>Scan the configured folder</button>' : ''}<button class="ghost" data-x>Cancel</button><button class="primary" data-go>Import</button></div>`, (d) => {
    $('[data-x]', d).onclick = () => d.close();
    const scan = $('[data-scan]', d);
    if (scan) scan.onclick = async () => {
      const r = await attempt(() => api.post('/api/validation/redteam/scan'));
      if (r) { toast(r.runs.length ? `${r.runs.length} engagement run${r.runs.length === 1 ? '' : 's'} imported` : 'Nothing new in the folder'); d.close(); done(r.runs[0]); }
    };
    $('[data-go]', d).onclick = async () => {
      const files = [...$('#rt-files', d).files];
      if (!files.length) { toast('Choose at least one file', 'bad'); return; }
      const payload = await Promise.all(files.map(async (f) => ({ name: f.name, content: await f.text() })));
      const r = await attempt(() => api.post('/api/validation/redteam', { files: payload, window_minutes: Number($('#rt-win', d).value) }), 'Red-team runs imported');
      if (r && r.run) { d.close(); done(r.run.id); }
    };
  });
}

async function scheduleDialog(lib, done) {
  const agents = await api.get('/api/fleet/agents');
  if (!agents.length) { toast('Enroll a test agent first', 'bad'); return; }
  modal(`<h3>New schedule</h3>
    <p class="faint small">A schedule starts off. When it runs and a detection it proved before does not fire, a "Validated detection stopped firing" alert is raised.</p>
    <label>Name<input id="s-name" maxlength="100" value="Nightly validation"></label>
    <label>Test agent<select id="s-agent">${agentOptions(agents)}</select></label>
    <label>Test set<select id="s-set">${lib.sets.map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('')}</select></label>
    <label>Every (hours)<input id="s-every" type="number" min="1" max="720" value="24"></label>
    <label class="check"><input id="s-on" type="checkbox"> Enable now</label>
    <div class="btns"><button class="ghost" data-x>Cancel</button><button class="primary" data-go>Create</button></div>`, (d) => {
    $('[data-x]', d).onclick = () => d.close();
    $('[data-go]', d).onclick = async () => {
      const r = await attempt(() => api.post('/api/validation/schedules', {
        name: $('#s-name', d).value, agent_id: $('#s-agent', d).value, set: $('#s-set', d).value,
        every_hours: Number($('#s-every', d).value), enabled: $('#s-on', d).checked,
      }), 'Schedule created');
      if (r && r.id) { d.close(); done(); }
    };
  });
}

// Draws the overview; the listeners are bound once in render().
async function overview(ctx, state) {
  const el = ctx.el;
  const isAdmin = ctx.me && ctx.me.role === 'admin';
  const canRun = ctx.me && ctx.me.role !== 'viewer';
  const tab = ['gaps', 'schedules', 'tests'].includes(ctx.route.query.tab) ? ctx.route.query.tab : 'runs';
  const [lib, runs, cov, scheds] = await Promise.all([
    api.get('/api/validation/tests'), api.get('/api/validation/runs'), api.get('/api/validation/coverage'), api.get('/api/validation/schedules'),
  ]);
  state.lib = lib;
  const s = cov.summary;
  const bar = (n, bad) => `<div class="bar thin"><b class="${bad ? 'f-bad' : 'f-ok'}" style="width:${Math.min(100, s.techniques ? Math.round((100 * n) / s.techniques) : 0)}%"></b></div>`;
  el.innerHTML = pageTitle('Validation', 'Proof that detections fire', canRun ? '<button data-import>Import red-team runs</button><button class="primary" data-run>Run tests</button>' : '')
    + `<div class="grid">${statCard('Validated', s.validated, '', 'techniques a run proved', 's3', bar(s.validated, false))}${statCard('Covered only', s.covered, '', 'a rule, never proved', 's3', bar(s.covered, false))}${statCard('Not covered', s.not_covered, '', 'no rule names them', 's3', bar(s.not_covered, true))}${statCard('Stopped firing', s.failing, '', 'validated, then missed', 's3', bar(s.failing, true))}</div>`
    + `<div class="tabs" role="tablist">${[['runs', 'Runs'], ['gaps', `Gaps (${cov.gaps.length})`], ['schedules', 'Schedules'], ['tests', 'Test library']].map(([k, l]) => `<button role="tab" aria-selected="${tab === k}" data-t="${k}">${esc(l)}</button>`).join('')}</div>`
    + (tab === 'runs' ? runsCard(runs.runs) : tab === 'gaps' ? gapsCard(cov.gaps) : tab === 'schedules' ? schedulesCard(scheds.schedules, isAdmin) : testsCard(lib));
}

export async function render(ctx) {
  const el = ctx.el;
  try {
    const [sub, id] = ctx.route.parts;
    if (sub === 'runs' && id) return await runDetail(el, id);
    const state = { lib: null };
    const reload = () => overview(ctx, state).catch((e) => { el.innerHTML = errorBanner(e.message); });
    const open = (rid) => { if (rid) location.hash = buildHash(['validation', 'runs', rid]); else reload(); };
    on(el, 'click', '[data-t]', (e, b) => { location.hash = buildHash(['validation'], b.dataset.t === 'runs' ? {} : { tab: b.dataset.t }); });
    on(el, 'click', '[data-run]', () => runDialog(state.lib, open));
    on(el, 'click', '[data-import]', () => importDialog(state.lib, open));
    on(el, 'click', '[data-new-sched]', () => scheduleDialog(state.lib, reload));
    on(el, 'change', '[data-sched]', async (e, cb) => {
      const ok = await attempt(() => api.patch('/api/validation/schedules/' + encodeURIComponent(cb.dataset.sched), { enabled: cb.checked }), cb.checked ? 'Schedule enabled' : 'Schedule disabled');
      if (!ok) cb.checked = !cb.checked; else reload();
    });
    on(el, 'click', '[data-sdel]', async (e, b) => {
      if (await confirmDialog('Delete this schedule? Its past runs stay.', 'Delete') && await attempt(() => api.del('/api/validation/schedules/' + encodeURIComponent(b.dataset.sdel)), 'Schedule deleted')) reload();
    });
    await overview(ctx, state);
  } catch (e) { el.innerHTML = errorBanner(e.message); }
}
