// Geolocation on the Admin page (databases, upload, rollback, the optional
// fetch, attribution) and the Location card for one address.
import { api, qs } from './api.js';
import { esc, fmtTime, fmtNum, fmtBytes } from './util.js';
import { card, tableHTML, errorBanner, on, $, attempt, confirmDialog } from './ui.js';
import { locationHTML, attributionHTML } from './geo-lib.js';

const SLOT_LABEL = { location: 'Location (city or country)', asn: 'Autonomous system' };

export function statusHTML(st) {
  const rows = (st.databases || []).map((d) => {
    const a = d.active;
    const i = d.installed || {};
    const state = d.error && !a ? `<span class="badge bad">error</span> <span class="small">${esc(d.error)}</span>`
      : !a ? '<span class="badge unk">none</span>'
        : d.stale ? `<span class="badge warn">stale</span> <span class="small faint">over ${esc(st.stale_days)} days</span>` : '<span class="badge ok">current</span>';
    const prev = d.previous
      ? `<span class="small">${esc(d.previous.database_type)}, built ${esc(fmtTime(d.previous.built).slice(0, 10))}</span> <button data-geo-rollback="${esc(d.slot)}">Roll back</button>`
      : '<span class="faint">none</span>';
    return [
      esc(SLOT_LABEL[d.slot] || d.slot),
      a ? `<b>${esc(a.database_type)}</b><div class="small faint">${esc(a.vendor)}${a.description ? ', ' + esc(a.description) : ''}</div>` : '<span class="faint">not installed</span>',
      { h: a ? esc(fmtTime(a.built).slice(0, 10)) : '-', c: 'm' },
      { h: d.age_days !== null && d.age_days !== undefined ? esc(fmtNum(d.age_days)) : '-', c: 'n' },
      state,
      { h: i.installed ? `${esc(fmtTime(i.installed))}<div class="small faint">${esc(i.origin || '')}</div>` : '-', c: 'm wrap-any' },
      { h: a ? esc(fmtBytes(a.size)) : '-', c: 'n' },
      prev,
    ];
  });
  const warn = (st.warnings || []).length ? `<div class="banner warn"><div><b>Geolocation</b><span>${(st.warnings || []).map(esc).join(' ')}</span></div></div>` : '';
  const attr = attributionHTML(st.attribution);
  const e = st.enrich || {};
  const hit = e.lookups ? Math.round((e.cache_hits / e.lookups) * 100) : 0;
  return `${warn}${tableHTML({ head: ['Database', 'Installed file', 'Built', 'Age (days)', 'State', 'Installed', 'Size', 'Previous'], rows })}
    <div class="kv" style="margin-top:var(--sp-3)">
      <span>Attribution</span><b>${attr || '<span class="faint">none needed</span>'}</b>
      <span>Inbox</span><b class="m wrap-any">${esc(st.inbox || '-')}</b>
      <span>Enrichment</span><b>${e.enabled ? 'on' : 'off'}: ${esc((e.fields || []).join(', '))}</b>
      <span>Lookups</span><b>${esc(fmtNum(e.lookups || 0))} since start, ${esc(hit)}% from the cache, ${esc(fmtNum(e.internal || 0))} internal</b>
      <span>Home</span><b>${st.home ? esc(`${st.home.country} (${st.home.lat}, ${st.home.lon})`) : '<span class="faint">not set ([geo.home])</span>'}</b>
      <span>Fetch helper</span><b>${st.fetch && st.fetch.enabled ? `on${st.fetch.proxy ? ', through the intel proxy' : ', direct'}` : 'off (geo.fetch_enabled)'}</b>
    </div>`;
}

export const adminCardHTML = () => card('Geolocation', `<div id="geo-status"><p class="empty">Loading...</p></div>
    <form id="geo-up" class="inline-form" style="margin-top:var(--sp-3)">
      <label class="field grow">Database file (.mmdb or .mmdb.gz: DB-IP City or ASN Lite, MaxMind GeoLite2 City or ASN)<input type="file" name="file" accept=".mmdb,.gz" required></label>
      <button class="primary" type="submit">Upload and install</button>
      <button type="button" id="geo-fetch">Fetch this month's DB-IP Lite</button>
    </form>
    <div id="geo-res" class="small" role="status"></div>
    <p class="faint small">Refresh monthly: download DB-IP's free City Lite and ASN Lite on a connected machine, carry them over, then upload them here or drop them into the inbox. The previous file is kept for a roll back.</p>`,
{ cls: 's12', id: 'geo-card', right: 'IP to country, city and network' });

export async function loadStatus(el) {
  const box = $('#geo-status', el);
  try {
    const st = await api.get('/api/geo/status');
    box.innerHTML = statusHTML(st);
    const f = $('#geo-fetch', el);
    if (f) { f.disabled = !(st.fetch && st.fetch.enabled); f.title = f.disabled ? 'Off: set geo.fetch_enabled to allow it' : ''; }
    return st;
  } catch (e) { box.innerHTML = errorBanner(e.message); return null; }
}

// Wires the card's upload, fetch and rollback; `after` runs on each change (the audit log).
export function wireAdmin(el, after = () => {}) {
  const res = () => $('#geo-res', el);
  $('#geo-up', el).onsubmit = async (e) => {
    e.preventDefault();
    const btn = $('#geo-up button[type="submit"]', el);
    btn.disabled = true;
    res().textContent = 'Uploading and checking the file...';
    try {
      const r = await api.post('/api/geo/databases', new FormData(e.target));
      res().innerHTML = `<span class="t-ok">Installed ${esc(r.installed.database_type)}, built ${esc(fmtTime(r.installed.built).slice(0, 10))}.</span>`;
      e.target.reset();
      await loadStatus(el); after();
    } catch (err) { res().innerHTML = errorBanner(err.message || String(err)); after(); }
    btn.disabled = false;
  };
  on(el, 'click', '#geo-fetch', async (e, b) => {
    if (!(await confirmDialog('Download this month\'s DB-IP City Lite and ASN Lite from db-ip.com (through the intel proxy when one is set) and install them?', 'Fetch'))) return;
    b.disabled = true;
    res().textContent = 'Fetching...';
    const r = await attempt(() => api.post('/api/geo/fetch'));
    if (r) res().innerHTML = `${r.report.installed.length ? `<span class="t-ok">Installed ${esc(r.report.installed.join('; '))}.</span> ` : ''}${r.report.errors.length ? `<span class="t-bad">${esc(r.report.errors.join('; '))}</span>` : ''}`;
    await loadStatus(el); after();
  });
  on(el, 'click', '[data-geo-rollback]', async (e, b) => {
    const slot = b.dataset.geoRollback;
    if (!(await confirmDialog(`Swap the ${SLOT_LABEL[slot] || slot} database back to the previous file? The current one becomes the previous.`, 'Roll back'))) return;
    if (await attempt(() => api.post(`/api/geo/databases/${encodeURIComponent(slot)}/rollback`), 'Rolled back')) { await loadStatus(el); after(); }
  });
}

// The Location card on an address's entity page. Never throws.
export async function locationCard(ip) {
  try {
    const [r] = await api.get('/api/geo/lookup' + qs({ ip }));
    return card('Location', locationHTML(r), { cls: 's12', right: 'from the geolocation databases' });
  } catch (e) {
    return card('Location', `<p class="empty">The lookup failed: ${esc(e.message)}</p>`, { cls: 's12' });
  }
}

// Adds the Location section to an IP indicator's detail card.
export async function appendLocation(box, ip) {
  try {
    const [r] = await api.get('/api/geo/lookup' + qs({ ip }));
    const host = box.querySelector('.card') || box;
    host.insertAdjacentHTML('beforeend', `<h4 class="sub">Location</h4>${locationHTML(r)}`);
  } catch { /* the indicator detail is complete without it */ }
}
