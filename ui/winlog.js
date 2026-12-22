// Windows on the Endpoints page and in event views: the OS mark, per-channel
// event rates from the heartbeat, and a readable view of a Windows event log
// record (winlog.*). Pure functions; no DOM.
import { esc, fmtNum } from './util.js';

export const isWindows = (a) => /windows/i.test(`${(a && a.os) || ''}`);

// A small mark in the current text color: four panes for Windows, a prompt for the rest.
export function osIcon(a) {
  const win = isWindows(a);
  const label = win ? 'Windows' : 'Linux or other';
  const body = win
    ? '<rect x="1" y="1" width="6" height="6"/><rect x="9" y="1" width="6" height="6"/><rect x="1" y="9" width="6" height="6"/><rect x="9" y="9" width="6" height="6"/>'
    : '<path d="M2 4l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.6"/><rect x="8" y="11" width="6" height="1.6"/>';
  return `<svg class="os-icon" viewBox="0 0 16 16" width="14" height="14" fill="currentColor" role="img" aria-label="${label}"><title>${label}</title>${body}</svg>`;
}

// The Windows agent counts events per channel since it started, as `winlog:<channel>`.
export function channelRates(a) {
  const cols = ((a && a.stats) || {}).collectors || {};
  const errs = ((a && a.stats) || {}).errors || {};
  const minutes = Math.max(1, Number(a && a.uptime_s) || 0) / 60;
  return Object.entries(cols)
    .filter(([k]) => k.startsWith('winlog:'))
    .map(([k, n]) => ({ channel: k.slice(7), events: Number(n) || 0, per_min: (Number(n) || 0) / minutes, error: errs[k] || '' }))
    .concat(Object.entries(errs).filter(([k]) => k.startsWith('winlog:') && !(k in cols)).map(([k, e]) => ({ channel: k.slice(7), events: 0, per_min: 0, error: e })))
    .sort((x, y) => y.events - x.events || x.channel.localeCompare(y.channel));
}

const fmtRate = (r) => (r >= 10 ? fmtNum(Math.round(r)) : r.toFixed(r >= 1 ? 1 : 2));

export function channelTable(a, tableHTML) {
  const rows = channelRates(a);
  return tableHTML({
    head: ['Channel', 'Events', 'Per minute', 'State'],
    empty: 'The agent has not reported any event log channel yet.',
    rows: rows.map((r) => [
      { h: esc(r.channel), c: 'wrap-any m' }, { h: esc(fmtNum(r.events)), c: 'n' }, { h: esc(fmtRate(r.per_min)), c: 'n' },
      r.error ? `<span class="t-bad">${esc(r.error)}</span>` : '<span class="badge ok">collecting</span>',
    ]),
  });
}

// ---- event view ----

// Names for the records secops-winlog maps, by channel and id.
const NAMES = {
  sysmon: {
    1: 'Process created', 2: 'File creation time changed', 3: 'Network connection', 4: 'Sysmon state changed', 5: 'Process ended', 6: 'Driver loaded',
    7: 'Image loaded', 8: 'Remote thread created', 9: 'Raw disk read', 10: 'Process accessed', 11: 'File created', 12: 'Registry key created or deleted',
    13: 'Registry value set', 14: 'Registry key renamed', 15: 'Alternate data stream created', 16: 'Sysmon configuration changed', 17: 'Pipe created', 18: 'Pipe connected',
    19: 'WMI filter', 20: 'WMI consumer', 21: 'WMI binding', 22: 'DNS query', 23: 'File deleted (archived)', 24: 'Clipboard changed', 25: 'Process tampering',
    26: 'File deleted', 27: 'Executable blocked', 28: 'File shredding blocked', 29: 'Executable detected', 255: 'Sysmon error',
  },
  security: {
    1102: 'Security log cleared', 4624: 'Logon', 4625: 'Logon failed', 4634: 'Logoff', 4647: 'User logoff', 4648: 'Logon with explicit credentials',
    4672: 'Special privileges assigned', 4688: 'Process created', 4689: 'Process ended', 4697: 'Service installed', 4698: 'Scheduled task created',
    4699: 'Scheduled task deleted', 4700: 'Scheduled task enabled', 4701: 'Scheduled task disabled', 4702: 'Scheduled task updated', 4719: 'Audit policy changed',
    4720: 'User account created', 4722: 'User account enabled', 4724: 'Password reset', 4725: 'User account disabled', 4726: 'User account deleted',
    4728: 'Added to a global group', 4732: 'Added to a local group', 4756: 'Added to a universal group', 4740: 'Account locked out', 4768: 'Kerberos TGT requested',
    4769: 'Kerberos service ticket requested', 4776: 'Credential validation',
  },
  system: { 104: 'Event log cleared', 7036: 'Service state changed', 7040: 'Service start type changed', 7045: 'Service installed' },
  powershell: { 4103: 'Module logging', 4104: 'Script block', 400: 'Engine started', 600: 'Provider started', 800: 'Pipeline executed' },
};

export function eventName(channel, id) {
  const c = String(channel || '').toLowerCase();
  const n = Number(id);
  const table = c.includes('sysmon') ? NAMES.sysmon : c === 'security' ? NAMES.security : c === 'system' ? NAMES.system : c.includes('powershell') ? NAMES.powershell : null;
  return (table && table[n]) || '';
}

// The winlog.* part of an event, readable: what record it is, then its data fields in
// the record's own names, long values (command lines, scripts) kept whole.
export function winlogView(ev) {
  const f = (ev && ev.fields) || {};
  const channel = f['winlog.channel'];
  if (!channel) return '';
  const id = f['winlog.event_id'] || f['event.code'] || '';
  const name = eventName(channel, id);
  const head = [
    ['Record', `${esc(channel)} ${esc(id)}${name ? ` <span class="dim">${esc(name)}</span>` : ''}`],
    ['Provider', esc(f['winlog.provider'] || '-')],
    ['Computer', esc(f['winlog.computer'] || '-')],
  ];
  if (f['winlog.record_id']) head.push(['Record id', esc(f['winlog.record_id'])]);
  const data = Object.keys(f).filter((k) => k.startsWith('winlog.event_data.') || k.startsWith('winlog.user_data.')).sort();
  const long = (v) => String(v).length > 120 || String(v).includes('\n');
  const rows = data.map((k) => {
    const v = f[k];
    const label = k.replace(/^winlog\.(event|user)_data\./, '');
    return [label, long(v) ? `<pre class="json">${esc(v)}</pre>` : esc(v)];
  });
  const kv = (list) => `<div class="kv">${list.map(([k, v]) => `<span>${esc(k)}</span><b class="wrap-any">${v}</b>`).join('')}</div>`;
  return `<div class="winlog stack"><h4>Windows event</h4>${kv(head)}${rows.length ? `<h4>Event data</h4>${kv(rows)}` : ''}</div>`;
}
