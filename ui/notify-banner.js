// The banner every console page shows while email alerting is muted: scope,
// reason, who set it, when it ends, and "End now" for administrators.
import { api } from './api.js';
import { esc, fmtTime } from './util.js';
import { toast } from './ui.js';

// Minutes left as "45 min" or "3 h 05 min".
export function leftText(expires, now = Date.now()) {
  const m = Math.max(0, Math.ceil((Date.parse(expires) - now) / 60000));
  if (m < 60) return `${m} min`;
  return `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, '0')} min`;
}

// Pure: the banner's markup for the active mutes ('' when there are none).
export function muteBannerHTML(mutes, me, now = Date.now()) {
  const live = (mutes || []).filter((m) => m.active && Date.parse(m.expires) > now);
  if (!live.length) return '';
  const admin = me && me.role === 'admin';
  return live.map((m) => `<div class="banner stale mute-banner" role="status" data-mute="${esc(m.id)}"><div><b>Email alerting muted: ${esc(m.scope_text)}</b><span>${esc(m.reason)}. Set by ${esc(m.created_by)}; ends ${esc(fmtTime(m.expires))} UTC (in ${esc(leftText(m.expires, now))})${m.send_to ? `; mail goes to ${esc(m.send_to)} only` : ''}${m.held ? `; ${m.held} held so far` : ''}.</span></div>${admin ? `<button class="ghost" data-end-mute="${esc(m.id)}">End now</button>` : ''}</div>`).join('');
}

let bar = null;
let timer = null;

function host() {
  if (bar && bar.isConnected) return bar;
  const shell = document.querySelector('.shell');
  if (!shell) return null;
  bar = document.createElement('div');
  bar.id = 'mutebar';
  shell.before(bar);
  bar.addEventListener('click', async (ev) => {
    const b = ev.target.closest('[data-end-mute]');
    if (!b) return;
    b.disabled = true;
    try {
      await api.del('/api/notify/mutes/' + encodeURIComponent(b.dataset.endMute));
      toast('Mute ended; alert mail flows again');
    } catch (e) {
      b.disabled = false;
      toast(e.message || 'The request failed', 'bad');
    }
    refreshMuteBanner(bar.me);
    window.dispatchEvent(new CustomEvent('mutes-changed'));
  });
  return bar;
}

// Fetches the active mutes and redraws the banner; called on every route and once a minute.
export async function refreshMuteBanner(me) {
  const el = host();
  if (!el) return;
  el.me = me;
  clearInterval(timer);
  timer = setInterval(() => refreshMuteBanner(me), 60000);
  try {
    el.innerHTML = muteBannerHTML(await api.get('/api/notify/mutes'), me);
  } catch {
    el.innerHTML = ''; // the banner never blocks a page; the Notifications page reports errors
  }
}
