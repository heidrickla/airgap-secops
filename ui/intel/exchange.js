// Exchange tab: TAXII 2.1 and MISP export for other tools, TAXII client tokens, a vulnerability matcher and the KEV list.
import { api, qs } from '../api.js';
import { esc, fmtTime, ago, debounce } from '../util.js';
import { card, tableHTML, errorBanner, on, $, attempt, confirmDialog } from '../ui.js';
import { roleAtLeast, parsePackages, sortVulnHits } from '../intel-lib.js';
import { kv } from './common.js';

const OS_FAMILIES = ['arch', 'debian:bookworm', 'debian:trixie', 'debian:bullseye'];

function vulnTable(hits) {
  return tableHTML({
    head: ['Package', 'Installed', 'Fixed in', 'CVEs', 'Severity', 'Exploited', 'Advisory'],
    empty: 'No known vulnerabilities for those packages in the loaded trackers.',
    rows: sortVulnHits(hits).map((h) => [
      { h: esc(h.package), c: 'm' }, { h: esc(h.installed), c: 'm' }, { h: esc(h.fixed || 'no fix yet'), c: 'm' },
      { h: (h.cves || []).map((c) => esc(c)).join(', '), c: 'm wrap-any' },
      `<span class="badge ${['critical', 'high'].includes(String(h.severity).toLowerCase()) ? 'bad' : 'warn'}">${esc(h.severity)}</span>`,
      h.kev ? `<span class="badge bad solid">KEV</span>${h.kev_due ? `<div class="faint small">due ${esc(h.kev_due)}</div>` : ''}` : '<span class="faint">-</span>',
      { h: esc(h.advisory || ''), c: 'm wrap-any' },
    ]),
  });
}

const kevTable = (rows) => tableHTML({
  head: ['CVE', 'Product', 'Name', 'Added', 'Due', 'Ransomware', 'Description'],
  empty: 'No KEV entries. Enable the CISA KEV subscription on the Feeds tab.',
  rows: rows.map((k) => [
    { h: esc(k.cve), c: 'm' }, `${esc(k.vendor)} ${esc(k.product)}`, esc(k.name), { h: esc(k.date_added), c: 'm' }, { h: esc(k.due_date), c: 'm' },
    k.ransomware && String(k.ransomware).toLowerCase() === 'known' ? '<span class="badge bad">known</span>' : '<span class="faint">-</span>',
    { h: esc(k.description), c: 'wrap-any' },
  ]),
});

export async function render(ctx, root) {
  const admin = roleAtLeast(ctx.me.role, 'admin');
  const origin = location.origin;
  let info = { discovery: '/taxii2/', collections: [] };
  try { info = await api.get('/api/intel/taxii/info'); } catch (e) { root.innerHTML = errorBanner(e.message); return; }
  root.innerHTML = `
    ${card('TAXII 2.1 and MISP', `${kv([
    ['TAXII discovery', `<span class="mono wrap-any">${esc(origin + info.discovery)}</span>`],
    ['MISP feed', `<span class="mono wrap-any">${esc(origin)}/misp-feed/manifest.json</span>`],
    ['Authentication', 'A client sends its token as a Bearer token, or as the password in HTTP Basic.'],
  ])}
      <h4 class="sub">Collections</h4>${tableHTML({ head: ['Id', 'Title', 'Objects'], empty: 'No collections.', rows: (info.collections || []).map((c) => [{ h: esc(c.id), c: 'm' }, esc(c.title), { h: esc(c.objects ?? ''), c: 'n m wrap-any' }]) })}
      <div class="btns" style="margin-top:var(--sp-3)"><a class="btn" href="/api/intel/export/misp" download="airgap-secops-misp.json">Download a MISP export</a></div>
      <p class="faint small">The export holds the active indicators as MISP attributes.</p>`, { cls: 's7' })}
    ${admin ? card('TAXII clients', `<div id="tc"></div>
        <form id="tcnew" class="toolbar" style="margin-top:var(--sp-3)"><label class="field grow">New client name<input id="tcname" required placeholder="misp-prod" maxlength="60"></label><button class="primary" type="submit">Create client</button></form>
        <div id="tok" role="status"></div>`, { cls: 's5' }) : card('TAXII clients', '<p class="empty">Administrators create the tokens other tools use to read this feed.</p>', { cls: 's5' })}
    ${card('Vulnerability match', `<form id="vm" class="stack"><div class="inline-form"><label class="field">OS family<input id="vos" list="vos-l" value="arch" required></label><datalist id="vos-l">${OS_FAMILIES.map((o) => `<option value="${o}">`).join('')}</datalist></div>
        <label class="field">Packages, one "name version" per line (pacman -Q or dpkg-query -W output)<textarea id="vpk" rows="7" spellcheck="false" placeholder="openssl 3.0.13-1&#10;sudo 1.9.15p5-1"></textarea></label>
        <div class="btns"><button class="primary" type="submit">Match</button></div></form><div id="vres" style="margin-top:var(--sp-3)" role="status"></div>`, { cls: 's12', right: 'actively exploited first' })}
    ${card('Known exploited vulnerabilities', `<div class="toolbar"><label class="field grow">Search<input id="kq" placeholder="CVE, vendor or product"></label></div><div id="kev" style="margin-top:var(--sp-3)"></div>`, { cls: 's12', right: 'CISA KEV' })}`;

  const loadClients = async () => {
    if (!admin) return;
    try {
      const rows = await api.get('/api/intel/taxii/clients');
      $('#tc', root).innerHTML = tableHTML({
        head: ['Client', 'Created', 'Last used', ''], empty: 'No clients yet.',
        rows: rows.map((c) => [`<b>${esc(c.name)}</b>${c.enabled ? '' : ' <span class="badge unk">disabled</span>'}`, { h: esc(fmtTime(c.created)), c: 'm' }, { h: c.last_used ? esc(ago(c.last_used)) : '<span class="faint">never</span>', c: 'm' }, `<button class="ghost danger" data-delc="${esc(c.id)}" data-n="${esc(c.name)}">Delete</button>`]),
      });
    } catch (e) { $('#tc', root).innerHTML = errorBanner(e.message); }
  };
  const loadKev = async () => {
    try { $('#kev', root).innerHTML = kevTable(await api.get('/api/intel/kev' + qs({ q: $('#kq', root).value.trim(), limit: 100 }))); } catch (e) { $('#kev', root).innerHTML = errorBanner(e.message); }
  };
  $('#kq', root).oninput = debounce(loadKev);
  $('#vm', root).onsubmit = async (e) => {
    e.preventDefault();
    const out = $('#vres', root);
    const { packages, errors } = parsePackages($('#vpk', root).value);
    if (errors.length) { out.innerHTML = errorBanner(errors.slice(0, 3).join('; ')); return; }
    if (!packages.length) { out.innerHTML = '<p class="empty">Add at least one package.</p>'; return; }
    try {
      const hits = await api.post('/api/intel/vulns/match', { os_family: $('#vos', root).value.trim(), packages });
      out.innerHTML = `<p class="small">${esc(packages.length)} package${packages.length === 1 ? '' : 's'} checked, ${esc(hits.length)} with known vulnerabilities, ${esc(hits.filter((h) => h.kev).length)} actively exploited.</p>${vulnTable(hits)}`;
    } catch (err) { out.innerHTML = errorBanner(err.message); }
  };
  if (admin) {
    on(root, 'click', '[data-delc]', async (ev, b) => {
      if (await confirmDialog(`Delete the TAXII client ${b.dataset.n}? Its token stops working.`, 'Delete') && await attempt(() => api.del('/api/intel/taxii/clients/' + encodeURIComponent(b.dataset.delc)), 'Client deleted')) { $('#tok', root).innerHTML = ''; loadClients(); }
    });
    $('#tcnew', root).onsubmit = async (e) => {
      e.preventDefault();
      const r = await attempt(() => api.post('/api/intel/taxii/clients', { name: $('#tcname', root).value.trim() }), 'Client created');
      if (r) {
        $('#tok', root).innerHTML = `<div class="banner stale" style="margin-top:var(--sp-3)"><div><b>Token for ${esc(r.name)}</b><span class="mono wrap-any">${esc(r.token)}</span><span>Copy it now. It will not be shown again; only its hash is stored.</span></div></div>`;
        e.target.reset();
        loadClients();
      }
    };
  }
  await Promise.all([loadClients(), loadKev()]);
}
