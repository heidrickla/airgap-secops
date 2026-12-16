// Feeds tab: remote subscriptions with their run state, plus the inbox folders that are imported when files appear.
import { api } from '../api.js';
import { esc, fmtTime, ago } from '../util.js';
import { card, tableHTML, errorBanner, on, $, toast, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast, scheduleText, nextRunText, feedStatus, countsText, reliabilityLabel, splitList } from '../intel-lib.js';

const RELIABILITY = ['A', 'B', 'C', 'D', 'E', 'F'];

function feedRows(feeds, me) {
  const write = roleAtLeast(me.role, 'analyst');
  const admin = roleAtLeast(me.role, 'admin');
  return feeds.map((x) => {
    const st = feedStatus(x);
    const keyWarn = x.auth && x.auth !== 'none' && !x.key_set ? '<div class="t-warn small">key file not set</div>' : '';
    return [
      `<label class="check"><input type="checkbox" data-toggle="${esc(x.name)}"${x.enabled ? ' checked' : ''}${write ? '' : ' disabled'} aria-label="Enable ${esc(x.name)}"></label>`,
      `<b>${esc(x.title || x.name)}</b>${x.builtin ? ' <span class="badge unk">shipped</span>' : ''}<div class="faint small mono wrap-any">${esc(x.name)}</div>${x.licence ? `<div class="note small">Licence: ${esc(x.licence)}</div>` : '<div class="faint small">No licence note recorded.</div>'}`,
      `<span class="badge">${esc(x.parser)}</span>${keyWarn}`,
      { h: `<span title="${esc(reliabilityLabel(x.reliability))}">${esc(x.reliability || '-')}</span>`, c: 'n' },
      `${esc(scheduleText(x.schedule_secs))}<div class="faint small">min ${esc(x.min_interval_secs || 0)}s apart</div>`,
      `<span class="badge ${st.cls}">${esc(st.label)}</span>${x.last_run ? `<div class="faint small">${esc(ago(x.last_run))}</div>` : ''}${x.last_error ? `<div class="t-bad small wrap-any">${esc(x.last_error)}</div>` : ''}`,
      { h: esc(nextRunText(x)), c: 'm' },
      `<div class="small">${esc(countsText(x.last_counts))}</div>`,
      { h: esc(x.indicators ?? 0), c: 'n' },
      `<div class="btns">${write ? `<button class="ghost" data-run="${esc(x.name)}">Run now</button>` : ''}${admin && !x.builtin ? `<button class="ghost danger" data-delfeed="${esc(x.name)}">Delete</button>` : ''}</div>`,
    ];
  });
}

export async function render(ctx, root) {
  const admin = roleAtLeast(ctx.me.role, 'admin');
  let parsers = [];
  if (admin) { try { parsers = await api.get('/api/intel/parsers'); } catch { /* the form falls back to a text field */ } }
  root.innerHTML = `
    ${card('Subscriptions', '<div id="subs"></div><p class="faint small">Nothing is fetched unless feeds are enabled in the server settings and the feed itself is enabled. Check each feed\'s licence before relying on it.</p>', { cls: 's12', right: 'remote feeds' })}
    ${admin ? card('Add a subscription', `<form id="addsub" class="stack">
        <div class="inline-form">
          <label class="field">Name (id)<input name="name" required pattern="[a-z0-9][a-z0-9._-]*" placeholder="my-feed"></label>
          <label class="field">Title<input name="title" placeholder="My feed"></label>
          <label class="field">Parser${parsers.length ? `<select name="parser" required>${parsers.map((p) => `<option value="${esc(p.name)}" title="${esc(p.description)}">${esc(p.name)}</option>`).join('')}</select>` : '<input name="parser" required placeholder="list">'}</label>
          <label class="field">Reliability<select name="reliability">${RELIABILITY.map((r) => `<option${r === 'C' ? ' selected' : ''} value="${r}">${esc(reliabilityLabel(r))}</option>`).join('')}</select></label>
          <label class="field">Schedule (seconds, 0 for manual)<input name="schedule_secs" type="number" min="0" value="86400"></label>
          <label class="field">Severity<select name="severity"><option>high</option><option selected>medium</option><option>low</option></select></label>
        </div>
        <label class="field">URL<input name="url" required placeholder="https://feed.example/list.txt"></label>
        <div class="inline-form">
          <label class="field">Auth<input name="auth" value="none" placeholder="none, bearer, basic or header:Name"></label>
          <label class="field">Key file (in the vault folder)<input name="api_key_file" placeholder="feed.key"></label>
          <label class="field">Tags (comma separated)<input name="tags" placeholder="botnet"></label>
        </div>
        <label class="field">Licence note<input name="licence" placeholder="Terms the feed publishes under"></label>
        <div class="btns"><button class="primary" type="submit">Add subscription</button></div>
        <p class="faint small">A new subscription starts disabled until you switch it on in the table.</p></form>`, { cls: 's12' }) : ''}
    ${card('Inbox folders', '<div id="inbox"></div>', { cls: 's12', right: 'folders under intel/inbox/ are imported when files appear' })}`;

  const loadSubs = async () => {
    try {
      const feeds = await api.get('/api/intel/subscriptions');
      $('#subs', root).innerHTML = tableHTML({
        head: ['On', 'Feed', 'Parser', 'Rating', 'Schedule', 'Last run', 'Next run', 'Last counts', 'Indicators', ''],
        empty: 'No subscriptions defined.',
        rows: feedRows(feeds, ctx.me),
      });
    } catch (e) { $('#subs', root).innerHTML = errorBanner(e.message); }
  };
  const loadInbox = async () => {
    try {
      const feeds = await api.get('/api/intel/feeds');
      $('#inbox', root).innerHTML = tableHTML({ head: ['Folder', 'Path', 'Last import', 'Indicators'], empty: 'No inbox folders yet.', rows: feeds.map((x) => [esc(x.name), { h: esc(x.path), c: 'm wrap-any' }, x.last_import ? esc(fmtTime(x.last_import)) : '<span class="faint">never</span>', { h: String(x.count), c: 'n' }]) });
    } catch (e) { $('#inbox', root).innerHTML = errorBanner(e.message); }
  };

  on(root, 'change', '[data-toggle]', async (ev, cb) => {
    const ok = await attempt(() => api.patch('/api/intel/subscriptions/' + encodeURIComponent(cb.dataset.toggle), { enabled: cb.checked }), cb.checked ? 'Subscription enabled' : 'Subscription disabled');
    if (!ok) cb.checked = !cb.checked;
    loadSubs();
  });
  on(root, 'click', '[data-run]', async (ev, b) => {
    b.disabled = true;
    // A 409 (feeds switched off) or 429 (too soon) arrives as an error and attempt() shows its message as the toast.
    const r = await attempt(() => api.post('/api/intel/subscriptions/' + encodeURIComponent(b.dataset.run) + '/run'));
    if (r && r.status === 'error') toast(`${r.feed || b.dataset.run}: ${r.error || 'the run failed'}`, 'bad');
    else if (r) toast(`${r.feed || b.dataset.run}: ${String(r.status).replace('_', ' ')}, ${r.added || 0} added, ${r.updated || 0} updated`);
    await Promise.all([loadSubs(), loadInbox()]);
  });
  on(root, 'click', '[data-delfeed]', async (ev, b) => {
    if (await confirmDialog(`Delete the subscription ${b.dataset.delfeed}? Indicators it imported stay.`, 'Delete') && await attempt(() => api.del('/api/intel/subscriptions/' + encodeURIComponent(b.dataset.delfeed)), 'Subscription deleted')) loadSubs();
  });
  if (admin) {
    $('#addsub', root).onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const body = {
        name: String(d.get('name')).trim(), title: String(d.get('title')).trim(), url: String(d.get('url')).trim(), parser: String(d.get('parser')),
        reliability: d.get('reliability'), schedule_secs: Number(d.get('schedule_secs')) || 0, severity: d.get('severity'),
        auth: String(d.get('auth')).trim() || 'none', api_key_file: String(d.get('api_key_file')).trim(), tags: splitList(d.get('tags')),
        licence: String(d.get('licence')).trim(), enabled: false,
      };
      if (await attempt(() => api.post('/api/intel/subscriptions', body), 'Subscription added')) { e.target.reset(); loadSubs(); }
    };
  }
  await Promise.all([loadSubs(), loadInbox()]);
}
