// Reports tab: STIX report objects with a Markdown body rendered as escaped text, TLP badge and linked intel.
import { api, qs } from '../api.js';
import { esc, fmtTime, debounce, buildHash } from '../util.js';
import { card, tableHTML, errorBanner, $, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast, renderMarkdown, tlpClass, tlpLabel, TLP_LEVELS, splitList, splitLines, indicatorRef } from '../intel-lib.js';
import { kv, nodeLinks, tabHref, indicatorHref, none } from './common.js';

const tlpBadge = (t) => `<span class="badge ${tlpClass(t)}">${esc(tlpLabel(t))}</span>`;
const reportPath = (id) => '/api/intel/reports/' + encodeURIComponent(id);

async function list(ctx, root, write) {
  root.innerHTML = `${card('Reports', `<div class="toolbar"><label class="field grow">Search<input id="q" placeholder="title or source"></label>${write ? `<a class="btn primary" href="${esc(tabHref('reports', { id: 'new' }))}">New report</a>` : ''}</div><div id="rows" style="margin-top:var(--sp-3)"></div>`, { cls: 's12' })}`;
  const load = async () => {
    try {
      const rows = await api.get('/api/intel/reports' + qs({ q: $('#q', root).value.trim() }));
      $('#rows', root).innerHTML = tableHTML({
        head: ['Title', 'TLP', 'Published', 'Source', 'Indicators', 'Objects', 'Techniques'],
        empty: 'No reports yet. Write one, or import STIX or MISP data that contains reports.',
        rows: rows.map((r) => [
          `<a href="${esc(tabHref('reports', { id: r.id }))}">${esc(r.title)}</a>`, tlpBadge(r.tlp), { h: esc(r.published ? fmtTime(r.published) : '-'), c: 'm' }, esc(r.source || '-'),
          { h: esc(r.indicators), c: 'n' }, { h: esc(r.objects), c: 'n' }, { h: esc(r.techniques), c: 'n' },
        ]),
      });
    } catch (e) { $('#rows', root).innerHTML = errorBanner(e.message); }
  };
  $('#q', root).oninput = debounce(load);
  await load();
}

async function view(ctx, root, id, write) {
  const r = await api.get(reportPath(id));
  root.innerHTML = `
    ${card(r.title, `<div class="row">${tlpBadge(r.tlp)}<span class="faint small">${r.published ? `published ${esc(fmtTime(r.published))}` : 'unpublished'}, modified ${esc(fmtTime(r.modified))}${r.author ? `, by ${esc(r.author)}` : ''}${r.source ? `, source ${esc(r.source)}` : ''}</span></div>
      <div class="md" style="margin-top:var(--sp-3)">${renderMarkdown(r.body) || '<p class="empty">This report has no body.</p>'}</div>
      <div class="btns" style="margin-top:var(--sp-3)"><a class="btn" href="${esc(tabHref('reports'))}">All reports</a>${write ? `<a class="btn" href="${esc(tabHref('reports', { id: r.id, mode: 'edit' }))}">Edit</a><button class="danger" id="del">Delete</button>` : ''}</div>`, { cls: 's8' })}
    ${card('Linked', kv([
    ['Indicators', (r.indicators || []).length ? r.indicators.map((i) => (i.ioc_id ? `<a class="badge" href="${esc(indicatorHref(i.ioc_id))}">${esc(indicatorRef(i))}</a>` : `<span class="badge unk">${esc(indicatorRef(i))}</span>`)).join(' ') : none],
    ['Objects', nodeLinks(r.objects)],
    ['Techniques', (r.techniques || []).length ? r.techniques.map((t) => `<a class="badge violet" href="${esc(buildHash(['detections'], { technique: t.id }))}" title="${esc(t.name)}">${esc(t.id)}</a>`).join(' ') : none],
  ]), { cls: 's4' })}`;
  const del = $('#del', root);
  if (del) del.onclick = async () => {
    if (await confirmDialog(`Delete the report ${r.title}? This cannot be undone.`, 'Delete') && await attempt(() => api.del(reportPath(r.id)), 'Report deleted')) location.hash = tabHref('reports');
  };
}

async function form(ctx, root, id) {
  const isNew = id === 'new';
  const r = isNew ? { title: '', body: '', tlp: 'amber', published: '', indicators: [], objects: [], techniques: [] } : await api.get(reportPath(id));
  root.innerHTML = card(isNew ? 'New report' : `Edit ${r.title}`, `<form id="rform" class="stack">
      <div class="inline-form">
        <label class="field">Title<input name="title" required value="${esc(r.title)}"></label>
        <label class="field">TLP<select name="tlp">${TLP_LEVELS.map((t) => `<option value="${t}"${t === r.tlp ? ' selected' : ''}>${esc(tlpLabel(t))}</option>`).join('')}</select></label>
        <label class="field">Published (date)<input name="published" type="date" value="${esc((r.published || '').slice(0, 10))}"></label>
      </div>
      <label class="field">Body (Markdown: headings, lists, \`code\` and fenced code; shown as escaped text)<textarea name="body" rows="14" spellcheck="true">${esc(r.body)}</textarea></label>
      <div class="inline-form">
        <label class="field">Indicators, one per line as type:value<textarea name="indicators" rows="4" spellcheck="false" placeholder="ip:203.0.113.7">${esc((r.indicators || []).map(indicatorRef).join('\n'))}</textarea></label>
        <label class="field">Objects, STIX ids<textarea name="objects" rows="4" spellcheck="false" placeholder="intrusion-set--...">${esc((r.objects || []).map((o) => o.id).join('\n'))}</textarea></label>
        <label class="field">Techniques, comma separated<textarea name="techniques" rows="4" spellcheck="false" placeholder="T1110, T1059">${esc((r.techniques || []).map((t) => t.id).join(', '))}</textarea></label>
      </div>
      <div class="btns"><button class="primary" type="submit">${isNew ? 'Create report' : 'Save changes'}</button><a class="btn" href="${esc(isNew ? tabHref('reports') : tabHref('reports', { id }))}">Cancel</a></div></form>`, { cls: 's12' });
  $('#rform', root).onsubmit = async (e) => {
    e.preventDefault();
    const d = new FormData(e.target);
    const body = {
      title: String(d.get('title')).trim(), tlp: d.get('tlp'), body: String(d.get('body')),
      indicators: splitLines(d.get('indicators')), objects: splitList(d.get('objects')), techniques: splitList(d.get('techniques')),
    };
    if (d.get('published')) body.published = d.get('published') + 'T00:00:00Z';
    const saved = await attempt(() => (isNew ? api.post('/api/intel/reports', body) : api.put(reportPath(id), body)), 'Report saved');
    if (saved) location.hash = tabHref('reports', { id: saved.id || id });
  };
}

export async function render(ctx, root) {
  const write = roleAtLeast(ctx.me.role, 'analyst');
  const { id, mode } = ctx.route.query;
  try {
    if (id === 'new' && write) return await form(ctx, root, 'new');
    if (id && mode === 'edit' && write) return await form(ctx, root, id);
    if (id && id !== 'new') return await view(ctx, root, id, write);
    return await list(ctx, root, write);
  } catch (e) { root.innerHTML = errorBanner(e.message); }
}
