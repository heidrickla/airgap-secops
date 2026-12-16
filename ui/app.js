// Shell: loads the session, draws the nav, and routes the hash to a page module.
import { api, setCsrf } from './api.js';
import { parseHash } from './util.js';
import { $, toast, errorBanner } from './ui.js';
import { refreshMuteBanner } from './notify-banner.js';
import { decorateIps } from './geo-lib.js';

export const PAGES = [
  { id: 'overview', label: 'Overview', mod: './pages/overview.js' },
  { id: 'search', label: 'Search', mod: './pages/search.js' },
  { id: 'alerts', label: 'Alerts', mod: './pages/alerts.js' },
  { id: 'incidents', label: 'Incidents', mod: './pages/incidents.js' },
  { id: 'endpoints', label: 'Endpoints', mod: './pages/endpoints.js' },
  { id: 'containment', label: 'Containment', mod: './pages/containment.js' },
  { id: 'hunt', label: 'Hunt', mod: './pages/hunt.js' },
  { id: 'entities', label: 'Entities', mod: './pages/entities.js' },
  { id: 'detections', label: 'Detections', mod: './pages/detections.js' },
  { id: 'validation', label: 'Validation', mod: './pages/validation.js' },
  { id: 'playbooks', label: 'Playbooks', mod: './pages/playbooks.js' },
  { id: 'intel', label: 'Intel', mod: './pages/intel.js' },
  { id: 'network', label: 'Network', mod: './pages/network.js' },
  { id: 'deception', label: 'Deception', mod: './pages/deception.js' },
  { id: 'dashboards', label: 'Dashboards', mod: './pages/dashboards.js' },
  { id: 'sources', label: 'Sources', mod: './pages/sources.js' },
  { id: 'noise', label: 'Noise', mod: './pages/noise.js' },
  { id: 'notifications', label: 'Notifications', mod: './pages/notifications.js' },
  { id: 'updates', label: 'Updates', mod: './pages/updates.js' },
  { id: 'admin', label: 'Admin', mod: './pages/admin.js', role: 'admin' },
];

let view = $('#view');
let me = null;
let cleanup = null;
let token = 0; // a slow page must not draw over the page the user moved on to

function drawNav(active) {
  $('#nav').innerHTML = PAGES.filter((p) => !p.role || p.role === me.role)
    .map((p) => `<a href="#/${p.id}" data-nav="${p.id}"${p.id === active ? ' class="on" aria-current="page"' : ''}>${p.label}</a>`).join('');
}

async function route() {
  const mine = ++token;
  const r = parseHash(location.hash);
  const id = r.parts[0] || 'overview';
  const page = PAGES.find((p) => p.id === id) || PAGES[0];
  drawNav(page.id);
  refreshMuteBanner(me);
  $('#crumb').textContent = page.label.toUpperCase();
  document.title = page.label + ' - airgap-secops';
  $('#nav').classList.remove('open');
  $('#menu').setAttribute('aria-expanded', 'false');
  if (cleanup) { try { cleanup(); } catch { /* page already gone */ } cleanup = null; }
  // Each page gets a fresh #view: pages attach delegated listeners to it, and a
  // reused element kept every earlier visit's handlers, so one click opened a
  // dialog once per visit.
  const fresh = view.cloneNode(false);
  view.replaceWith(fresh);
  view = fresh;
  view.innerHTML = '<p class="empty">Loading...</p>';
  try {
    const mod = await import(page.mod);
    if (mine !== token) return;
    view.innerHTML = '';
    const ctx = { el: view, route: { parts: r.parts.slice(1), query: r.query }, me, go: (h) => { location.hash = h; } };
    const c = await mod.render(ctx);
    if (mine === token) decorateIps(view, api.get);
    if (mine === token && typeof c === 'function') cleanup = c; else if (typeof c === 'function') c();
  } catch (e) {
    if (mine !== token) return;
    console.error(e);
    view.innerHTML = errorBanner(e.message || String(e));
  }
}

async function boot() {
  try {
    me = await api.get('/api/me');
  } catch (e) {
    if (e.status !== 401) $('#view').innerHTML = errorBanner(e.message);
    return; // a 401 already redirected to the login page
  }
  setCsrf(me.csrf);
  const who = $('#who');
  who.hidden = false;
  who.textContent = `${me.username} / ${me.role}`;
  $('#logout').addEventListener('click', async () => {
    try { await api.post('/api/logout'); } catch (e) { toast(e.message, 'bad'); }
    location.assign('login.html');
  });
  $('#menu').addEventListener('click', () => {
    const open = $('#nav').classList.toggle('open');
    $('#menu').setAttribute('aria-expanded', String(open));
  });
  window.addEventListener('hashchange', route);
  route();
}

boot();
