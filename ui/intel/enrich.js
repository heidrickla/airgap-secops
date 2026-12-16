// The enrichment panel on the entity page: what the intel store knows about one value.
import { api, qs } from '../api.js';
import { esc, ago, fmtTime, searchHref } from '../util.js';
import { card, tableHTML } from '../ui.js';
import { sightingsText, warninglistReason, verdictLabel } from '../intel-lib.js';
import { kv, scoreCell, statusBadge, sourceBadges, evidenceTable, nodeLinks, tagBadges, indicatorHref } from './common.js';

function body(e) {
  const ind = e.indicator;
  const wl = e.warninglist || (ind && ind.warninglist);
  const head = ind
    ? kv([
      ['Score', scoreCell(ind, 'enrich')],
      ['Status', statusBadge(ind)],
      ['Sources', sourceBadges(ind)],
      ['Tags', tagBadges(ind.tags)],
      ['Sightings', esc(sightingsText(e.sightings))],
      ['Indicator', `<a href="${esc(indicatorHref(ind.id))}">open the indicator</a>`],
    ])
    : kv([['Indicator', '<span class="faint">no indicator holds this exact value</span>'], ['Sightings', esc(sightingsText(e.sightings))]]);
  const reason = wl ? `<div class="note info">On a warninglist, so it does not match events: ${esc(warninglistReason(wl))}</div>` : '';
  const evidence = ind ? `<h4 class="sub">Evidence</h4>${evidenceTable(ind.evidence)}` : '';
  const recent = (e.sightings && e.sightings.recent) || [];
  const sightings = recent.length
    ? `<h4 class="sub">Recent sightings</h4>${tableHTML({
      head: ['Time', 'Host', 'Field', 'Verdict'],
      rows: recent.map((s) => [{ h: esc(fmtTime(s.time)), c: 'm' }, esc(s.host), { h: esc(s.field), c: 'm' }, `<span class="badge unk">${esc(verdictLabel(s.verdict))}</span>`]),
    })}`
    : '';
  const covering = (e.covering || []).length
    ? `<h4 class="sub">Covering indicators</h4>${tableHTML({
      head: ['Type', 'Value', 'Score', 'Status'],
      rows: e.covering.map((c) => [esc(c.type), { h: `<a href="${esc(indicatorHref(c.id))}">${esc(c.value)}</a>`, c: 'm wrap-any' }, { h: esc(c.score), c: 'n' }, statusBadge(c)]),
    })}`
    : '';
  const linked = kv([['Actors', nodeLinks(e.actors)], ['Malware', nodeLinks(e.malware)], ['Reports', nodeLinks(e.reports)]]);
  return `${head}${reason}${evidence}${sightings}<h4 class="sub">Linked</h4>${linked}${covering}`;
}

// Never throws: the entity page must still draw when the intel lookup fails.
export async function enrichCard(value) {
  const title = 'Threat intel enrichment';
  try {
    const e = await api.get('/api/intel/enrich' + qs({ value }));
    const right = e.indicator ? `last seen ${esc(ago(e.indicator.last_seen))}` : `<a href="${esc(searchHref(`"${value}"`, '-30d'))}">search events</a>`;
    return card(title, body(e), { cls: 's12', right });
  } catch (err) {
    return card(title, `<p class="empty">The intel lookup failed: ${esc(err.message)}</p>`, { cls: 's12' });
  }
}
