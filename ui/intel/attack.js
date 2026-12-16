// ATT&CK tab: every technique as a cell coloured by whether actors use it and whether a rule covers it.
import { api } from '../api.js';
import { esc, buildHash } from '../util.js';
import { card, errorBanner, on, $ } from '../ui.js';
import { matrixCellClass, matrixFilter, MATRIX_LEGEND, attackStatsText } from '../intel-lib.js';
import { tabHref } from './common.js';

function cell(t) {
  const cls = matrixCellClass(t.used_by, t.covered);
  const who = (t.adversaries || []).length ? `; used by ${t.adversaries.join(', ')}` : '';
  const title = `${t.id} ${t.name}: ${t.used_by || 0} actor${t.used_by === 1 ? '' : 's'} or malware${who}; ${t.covered ? `covered by ${t.rules} rule${t.rules === 1 ? '' : 's'}` : 'no enabled rule'}`;
  return `<a class="tcell ${cls}" href="${esc(buildHash(['detections'], { technique: t.id }))}" title="${esc(title)}"><span>${esc(t.id)} ${esc(t.name)}</span><b>${t.used_by || ''}</b></a>`;
}

export async function render(ctx, root) {
  try {
    const m = await api.get('/api/intel/attack');
    if (!m.loaded) {
      root.innerHTML = card('ATT&CK', `<div class="banner stale"><div><b>The MITRE ATT&amp;CK bundle is not loaded</b><span>Enable the MITRE ATT&amp;CK enterprise subscription on the <a href="${esc(tabHref('feeds'))}">Feeds tab</a> and run it, or import the enterprise STIX bundle on the <a href="${esc(tabHref('indicators'))}">Indicators tab</a>. The matrix then shows which techniques actors use and which of them a detection rule covers.</span></div></div>`, { cls: 's12' });
      return;
    }
    let filter = '';
    const paint = () => {
      $('#matrix', root).innerHTML = m.tactics.map((t) => {
        const shown = t.techniques.filter((x) => matrixFilter(filter, x.used_by, x.covered));
        return `<div class="col"><h4>${esc(t.name)}</h4>${shown.map(cell).join('') || '<span class="faint small">none</span>'}</div>`;
      }).join('');
    };
    root.innerHTML = card('ATT&CK coverage', `<div class="toolbar"><div class="chips" id="filters" role="group" aria-label="Filter"><button data-f="" class="on">All</button><button data-f="used">Used by actors</button><button data-f="gap">Used, no rule</button></div>
        <div class="legend inline small">${MATRIX_LEGEND.map(([c, l]) => `<div><span class="sw ${c}"></span> ${esc(l)}</div>`).join('')}</div></div>
        <div class="matrix" id="matrix" style="margin-top:var(--sp-3)"></div>`, { cls: 's12', right: esc(attackStatsText(m.stats)) });
    paint();
    on(root, 'click', '#filters button', (ev, b) => { filter = b.dataset.f; root.querySelectorAll('#filters button').forEach((x) => x.classList.toggle('on', x === b)); paint(); });
  } catch (e) { root.innerHTML = errorBanner(e.message); }
}
