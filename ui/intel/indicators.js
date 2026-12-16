// Indicators tab: scored indicators with evidence, detail with sightings an analyst can judge, add and import.
import { api, qs } from '../api.js';
import { esc, sevBadge, fmtTime, ago, searchHref, SEVERITIES, entityHref } from '../util.js';
import { card, tableHTML, errorBanner, on, $, toast, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast, sightingsText, verdictLabel, verdictClass, indicatorRef, enrichable } from '../intel-lib.js';
import { blackholeDialog, blackholeTarget, blackholeButton } from '../contain.js';
import { appendLocation } from '../geo-admin.js';
import { scoreCell, statusBadge, statusDetail, sourceBadges, sourcesTable, evidenceTable, nodeLinks, tagBadges, kv, loading, tabHref } from './common.js';

const TYPES = ['ip', 'cidr', 'domain', 'url', 'hash', 'fingerprint', 'email'];

function sightingsTable(list, write) {
  return tableHTML({
    head: ['Time', 'Host', 'Field', 'Matched', 'Verdict', 'Note', ''],
    empty: 'No sightings yet. A match at ingest or a YARA hit is recorded here.',
    rows: list.map((s) => [
      { h: esc(ago(s.time)), c: 'm' }, esc(s.host || '-'), { h: esc(s.field || (s.hunt_id ? 'yara' : '-')), c: 'm' },
      { h: s.event_id ? `<a href="${esc(searchHref(`id=${s.event_id}`, '-30d'))}">${esc(s.matched || s.value || 'event')}</a>` : esc(s.matched || s.value || '-'), c: 'm wrap-any' },
      `<span class="badge ${verdictClass(s.verdict)}">${esc(verdictLabel(s.verdict))}</span>${s.marked_by ? `<div class="faint small">${esc(s.marked_by)}</div>` : ''}`,
      { h: esc(s.note || ''), c: 'wrap-any' },
      write ? `<div class="btns"><button class="ghost" data-verdict="true_positive" data-sid="${esc(s.id)}">True positive</button><button class="ghost" data-verdict="false_positive" data-sid="${esc(s.id)}">False positive</button>${s.verdict && s.verdict !== 'unmarked' ? `<button class="ghost" data-verdict="unmarked" data-sid="${esc(s.id)}">Unmark</button>` : ''}</div>` : '',
    ]),
  });
}

function detailHTML(d, write) {
  const linked = d.linked || {};
  const links = [`<a class="btn" href="${esc(tabHref('graph', { id: indicatorRef(d) }))}">Graph</a>`];
  if (enrichable(d.type)) links.push(`<a class="btn" href="${esc(entityHref({ kind: d.type, value: d.value }))}">Entity page</a>`);
  if (d.hits) links.push(`<a class="btn" href="${esc(searchHref(`"${d.value}"`, '-30d'))}">Search events</a>`);
  const hole = write ? blackholeTarget({ kind: d.type, value: d.value }) : '';
  if (hole) links.push(blackholeButton(hole, 'Blackhole'));
  links.push('<button class="ghost" data-close>Close</button>');
  return card(`Indicator ${d.type}`, `
    ${kv([
    ['Value', `<span class="wrap-any">${esc(d.value)}</span>`], ['Score', scoreCell(d, 'detail')], ['Status', statusBadge(d) + statusDetail(d)],
    ['Severity', sevBadge(d.severity)], ['Confidence', esc(d.confidence)], ['Tags', tagBadges(d.tags)],
    ['First seen', esc(fmtTime(d.first_seen))], ['Last seen', esc(fmtTime(d.last_seen))], ['Expires', d.expires ? esc(fmtTime(d.expires)) : '<span class="faint">never</span>'],
    ['Description', esc(d.description || '-')], ['Sightings', esc(sightingsText(d.sightings))],
    ['Actors', nodeLinks(linked.actors)], ['Malware', nodeLinks(linked.malware)], ['Reports', nodeLinks(linked.reports)],
  ])}
    <div class="btns" style="margin-top:var(--sp-3)">${links.join('')}</div>
    <h4 class="sub">Evidence</h4>${evidenceTable(d.evidence)}
    <h4 class="sub">Sources</h4>${sourcesTable(d.sources)}
    <h4 class="sub">Recent sightings</h4>
    ${write ? '<label class="field" style="margin-bottom:var(--sp-2)">Note for the next verdict (optional)<input id="snote" maxlength="500"></label>' : ''}
    ${sightingsTable(d.recent_sightings || [], write)}
    <p class="faint small">A true positive raises the score, a false positive lowers it and the matcher is rebuilt.</p>`, { cls: '', right: esc(d.source || '') });
}

export async function render(ctx, root) {
  const write = roleAtLeast(ctx.me.role, 'analyst');
  const f = { q: ctx.route.query.q || '', type: '', status: '', sort: 'last_seen', min: '' };
  root.innerHTML = `
    ${card('Indicators', `<div class="toolbar"><label class="field grow">Search<input id="q" placeholder="value, tag or source" value="${esc(f.q)}"></label>
        <label class="field">Status<select id="status"><option value="">all</option><option value="active">active</option><option value="inactive">inactive</option></select></label>
        <label class="field">Sort<select id="sort"><option value="last_seen">last seen</option><option value="score">score</option></select></label>
        <label class="field">Min score<input id="min" type="number" min="0" max="99" placeholder="0"></label>
        <div class="chips" id="types" role="group" aria-label="Type"><button data-t="" class="on">All</button>${TYPES.map((t) => `<button data-t="${t}">${t}</button>`).join('')}</div>
        ${write ? '<button id="rescore" class="ghost" title="Recompute every score now; a job also does it hourly">Rescore</button>' : ''}</div>
        <div id="iocs" style="margin-top:var(--sp-3)"></div>`, { cls: 's12' })}
    <div id="detail" class="s12" hidden></div>
    ${write ? card('Add an indicator', `<form id="add" class="stack">
        <div class="inline-form">
          <label class="field">Type<select name="type">${TYPES.map((t) => `<option>${t}</option>`).join('')}</select></label>
          <label class="field">Value<input name="value" required placeholder="203.0.113.7"></label>
          <label class="field">Confidence (0-100)<input name="confidence" type="number" min="0" max="100" value="70"></label>
          <label class="field">Severity<select name="severity">${SEVERITIES.slice(0, 4).map((s) => `<option${s === 'medium' ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
          <label class="field">Tags (comma separated)<input name="tags" placeholder="botnet, c2"></label>
          <label class="field">Expires (date, optional)<input name="expires" type="date"></label>
        </div>
        <label class="field">Description<input name="description" placeholder="Why this is bad"></label>
        <div class="btns"><button class="primary" type="submit">Add and hunt</button></div>
        <p class="faint small">Adding an indicator starts a retrohunt over the retained events.</p></form>`, { cls: 's7' }) : ''}
    ${write ? card('Import a file', `<form id="imp" class="stack">
        <label class="field">File (STIX 2.1 bundle, MISP event or CSV, or one value per line)<input type="file" name="file" required></label>
        <label class="field">Source name<input name="source" value="manual" required></label>
        <div class="btns"><button class="primary" type="submit">Import</button></div>
        <div id="impres" class="small"></div></form>`, { cls: 's5' }) : ''}`;

  const loadIocs = async () => {
    try {
      const list = await api.get('/api/intel/indicators' + qs({ q: f.q, type: f.type, status: f.status, sort: f.sort, min_score: f.min, limit: 200 }));
      $('#iocs', root).innerHTML = tableHTML({
        head: ['Type', 'Value', 'Score', 'Status', 'Sources', 'Sightings', 'Hits', 'Last seen', ''],
        empty: 'No indicators match. Subscribe to a feed, import a file or add one.',
        rowAttrs: (i) => `class="clickable" data-open="${esc(list[i].id)}"`,
        rows: list.map((i, n) => [
          `<span class="badge">${esc(i.type)}</span>`,
          { h: esc(i.value), c: 'm wrap-any' },
          { h: scoreCell(i, `l${n}`), c: 'n' },
          statusBadge(i) + statusDetail(i),
          sourceBadges(i),
          { h: esc(sightingsText(i.sightings)), c: 'm' },
          { h: i.hits ? `<a href="${esc(searchHref(`"${i.value}"`, '-30d'))}">${i.hits}</a>` : '0', c: 'n' },
          { h: esc(ago(i.last_seen)), c: 'm' },
          `<div class="btns"><button class="ghost" data-open="${esc(i.id)}">Details</button>${write ? `<button class="ghost danger" data-del="${esc(i.id)}" data-v="${esc(i.value)}">Delete</button>` : ''}</div>`,
        ]),
      });
    } catch (e) { $('#iocs', root).innerHTML = errorBanner(e.message); }
  };

  let open = '';
  const loadDetail = async (id) => {
    open = id;
    const box = $('#detail', root);
    box.hidden = false;
    box.innerHTML = loading;
    try {
      const d = await api.get('/api/intel/indicators/' + encodeURIComponent(id));
      box.innerHTML = detailHTML(d, write);
      if (d.type === 'ip') appendLocation(box, d.value);
      if (box.scrollIntoView) box.scrollIntoView({ block: 'nearest' });
    } catch (e) { box.innerHTML = errorBanner(e.message); }
  };

  let t;
  $('#q', root).oninput = (e) => { f.q = e.target.value.trim(); clearTimeout(t); t = setTimeout(loadIocs, 250); };
  $('#status', root).onchange = (e) => { f.status = e.target.value; loadIocs(); };
  $('#sort', root).onchange = (e) => { f.sort = e.target.value; loadIocs(); };
  $('#min', root).oninput = (e) => { f.min = e.target.value; clearTimeout(t); t = setTimeout(loadIocs, 250); };
  on(root, 'click', '#types button', (ev, b) => { f.type = b.dataset.t; root.querySelectorAll('#types button').forEach((x) => x.classList.toggle('on', x === b)); loadIocs(); });
  on(root, 'click', '[data-open]', (ev, el) => {
    if (ev.target.closest('a, [popovertarget], [data-del]')) return;
    loadDetail(el.dataset.open);
  });
  on(root, 'click', '[data-close]', () => { open = ''; $('#detail', root).hidden = true; });
  on(root, 'click', '[data-blackhole]', (ev, b) => blackholeDialog({ target: b.dataset.blackhole }));
  on(root, 'click', '[data-del]', async (ev, b) => {
    if (await confirmDialog(`Remove the indicator ${b.dataset.v}?`, 'Remove') && await attempt(() => api.del('/api/intel/' + encodeURIComponent(b.dataset.del)), 'Indicator removed')) {
      if (open === b.dataset.del) { open = ''; $('#detail', root).hidden = true; }
      loadIocs();
    }
  });
  on(root, 'click', '[data-verdict]', async (ev, b) => {
    const note = $('#snote', root) ? $('#snote', root).value.trim() : '';
    const body = { verdict: b.dataset.verdict };
    if (note) body.note = note;
    if (await attempt(() => api.patch('/api/intel/sightings/' + encodeURIComponent(b.dataset.sid), body), 'Sighting marked, the indicator is rescored')) {
      loadDetail(open); loadIocs();
    }
  });
  const rescore = $('#rescore', root);
  if (rescore) rescore.onclick = async () => {
    const r = await attempt(() => api.post('/api/intel/rescore'));
    if (r) { toast(`Rescored ${r.rescored} indicators`); loadIocs(); }
  };
  if (write) {
    $('#add', root).onsubmit = async (e) => {
      e.preventDefault();
      const d = new FormData(e.target);
      const body = {
        type: d.get('type'), value: String(d.get('value')).trim(), confidence: Number(d.get('confidence')),
        severity: d.get('severity'), tags: String(d.get('tags')).split(',').map((s) => s.trim()).filter(Boolean),
        description: d.get('description'), expires: d.get('expires') ? d.get('expires') + 'T00:00:00Z' : null,
      };
      if (await attempt(() => api.post('/api/intel', body), 'Indicator added, retrohunt started')) { e.target.reset(); loadIocs(); }
    };
    $('#imp', root).onsubmit = async (e) => {
      e.preventDefault();
      const r = await attempt(() => api.post('/api/intel/import', new FormData(e.target)));
      if (r) {
        $('#impres', root).innerHTML = `<span class="t-ok">${r.added} added, ${r.updated} updated, ${r.skipped} skipped${r.objects ? `, ${r.objects} objects` : ''}.</span>`;
        toast('Import finished');
        loadIocs();
      }
    };
  }
  await loadIocs();
  if (ctx.route.query.id) await loadDetail(ctx.route.query.id);
}
