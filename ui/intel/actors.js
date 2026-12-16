// Actors and malware tab: searchable lists of ProfileSummary rows and a profile view with ATT&CK coverage.
import { api, qs } from '../api.js';
import { esc, debounce } from '../util.js';
import { card, tableHTML, errorBanner, $ } from '../ui.js';
import { coverageText } from '../intel-lib.js';
import { kv, nodeLinks, tabHref, indicatorHref, tagBadges } from './common.js';

const aliases = (a) => tagBadges((a || []).slice(0, 4)) + ((a || []).length > 4 ? ` <span class="faint small">+${a.length - 4}</span>` : '');

function listCard(title, kind, rows) {
  return card(title, tableHTML({
    head: ['Name', 'Id', 'Aliases', 'Techniques', 'Indicators'],
    empty: `No ${title.toLowerCase()} match. Import the MITRE ATT&CK bundle or a STIX file to fill the graph.`,
    rows: rows.map((r) => [
      `<a href="${esc(tabHref('actors', { kind, id: r.id }))}">${esc(r.name)}</a>`,
      { h: esc(r.external_id || ''), c: 'm' }, aliases(r.aliases),
      { h: `${esc(r.covered)} of ${esc(r.techniques)} covered`, c: 'm' }, { h: esc(r.indicators), c: 'n' },
    ]),
  }), { cls: 's6', right: `${rows.length}` });
}

async function profile(ctx, root, kind, id) {
  const p = await api.get(`/api/intel/${kind}/${encodeURIComponent(id)}`);
  const cov = p.coverage || { covered: 0, total: 0, percent: 0 };
  const pct = Math.max(0, Math.min(100, Number(cov.percent) || 0));
  root.innerHTML = `
    ${card(p.name, `${kv([
    ['Type', `<span class="badge violet">${esc(p.type)}</span>`], ['External id', `<span class="mono">${esc(p.external_id || '-')}</span>`],
    ['Aliases', tagBadges(p.aliases)], ['Description', `<span class="wrap-any">${esc(p.description || '-')}</span>`],
  ])}<div class="btns" style="margin-top:var(--sp-3)"><a class="btn" href="${esc(tabHref('actors'))}">All actors and malware</a><a class="btn" href="${esc(tabHref('graph', { id: p.id }))}">Show in the graph</a></div>`, { cls: 's12' })}
    ${card('Detection coverage', `<div class="bar thin"><b class="${pct >= 66 ? 'f-ok' : pct >= 33 ? 'f-warn' : 'f-bad'}" style="width:${pct}%"></b></div><p>${esc(coverageText(cov))}</p>
      ${tableHTML({
    head: ['Technique', 'Name', 'Tactics', 'Rules', 'Covered'],
    empty: 'No techniques are linked to this profile.',
    rows: (p.techniques || []).map((t) => [
      { h: `<a href="${esc(tabHref('graph', { id: t.id }))}">${esc(t.id)}</a>`, c: 'm' }, esc(t.name), (t.tactics || []).map((x) => `<span class="badge unk">${esc(x)}</span>`).join(' '),
      { h: esc(t.rules ?? 0), c: 'n' }, `<span class="badge ${t.covered ? 'ok' : 'bad'}">${t.covered ? 'covered' : 'no rule'}</span>`,
    ]),
  })}`, { cls: 's8', right: `${(p.techniques || []).length} techniques` })}
    ${card('Related', kv([['Software', nodeLinks(p.software)], ['Used by', nodeLinks(p.used_by)], ['Reports', nodeLinks(p.reports)]]), { cls: 's4' })}
    ${card('Indicators', tableHTML({
    head: ['Type', 'Value'],
    empty: 'No indicator is linked to this profile.',
    rows: (p.indicators || []).map((i) => [`<span class="badge">${esc(i.type)}</span>`, { h: i.ioc_id ? `<a href="${esc(indicatorHref(i.ioc_id))}">${esc(i.value)}</a>` : esc(i.value), c: 'm wrap-any' }]),
  }), { cls: 's12', right: `${(p.indicators || []).length}` })}`;
}

export async function render(ctx, root) {
  const q = ctx.route.query;
  const kind = q.kind === 'malware' ? 'malware' : 'actors';
  try {
    if (q.id) return await profile(ctx, root, kind, q.id);
    root.innerHTML = `${card('Search', '<label class="field">Name, alias or technique id<input id="q" placeholder="APT, RAT, T1110"></label>', { cls: 's12' })}<div id="lists" class="s12 grid"></div>`;
    const load = async () => {
      const term = $('#q', root).value.trim();
      try {
        const [a, m] = await Promise.all([api.get('/api/intel/actors' + qs({ q: term })), api.get('/api/intel/malware' + qs({ q: term }))]);
        $('#lists', root).innerHTML = listCard('Actors', 'actors', a) + listCard('Malware', 'malware', m);
      } catch (e) { $('#lists', root).innerHTML = errorBanner(e.message); }
    };
    $('#q', root).oninput = debounce(load);
    await load();
  } catch (e) { root.innerHTML = errorBanner(e.message); }
}
