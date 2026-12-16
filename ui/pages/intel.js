// Threat intel: one page, tabs chosen by ?tab=. Each tab lives in ui/intel/ and draws into the body element.
import { buildHash, esc } from '../util.js';
import { pageTitle, errorBanner } from '../ui.js';

const TABS = [
  ['indicators', 'Indicators', () => import('../intel/indicators.js')],
  ['feeds', 'Feeds', () => import('../intel/feeds.js')],
  ['actors', 'Actors and malware', () => import('../intel/actors.js')],
  ['attack', 'ATT&CK', () => import('../intel/attack.js')],
  ['graph', 'Graph', () => import('../intel/knowledge.js')],
  ['hunts', 'Hunts', () => import('../intel/hunts.js')],
  ['reports', 'Reports', () => import('../intel/reports.js')],
  ['warninglists', 'Warninglists', () => import('../intel/warninglists.js')],
  ['exchange', 'Exchange', () => import('../intel/exchange.js')],
];

export async function render(ctx) {
  const el = ctx.el;
  const tab = (TABS.find((t) => t[0] === ctx.route.query.tab) || TABS[0])[0];
  el.innerHTML = pageTitle('Threat intel', 'Scored indicators, feeds, actors, hunts and exchange')
    + `<div class="tabs" role="tablist" id="intel-tabs">${TABS.map(([id, label]) => `<button role="tab" aria-selected="${id === tab}" data-t="${id}">${esc(label)}</button>`).join('')}</div>
      <div class="grid" id="intel-body"></div>`;
  // Handlers sit on this render's own elements: the page root outlives the render.
  const bar = el.querySelector('#intel-tabs');
  bar.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-t]');
    if (b) location.hash = buildHash(['intel'], b.dataset.t === 'indicators' ? {} : { tab: b.dataset.t });
  });
  const body = el.querySelector('#intel-body');
  try {
    const mod = await TABS.find((t) => t[0] === tab)[2]();
    await mod.render(ctx, body);
  } catch (e) { body.innerHTML = errorBanner(e.message); }
}
