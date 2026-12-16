// Endpoint helpers shared by the endpoints page, the incident response card and the
// storyline panel: argument checks, plain-language descriptions and the action dialog.
import { api } from './api.js';
import { esc, fmtTime, ago, sevBadge } from './util.js';
import { modal, toast, jsonView, $, tableHTML } from './ui.js';

export const canRespond = (role) => role === 'analyst' || role === 'admin';

// A listener that returns its own remover, so a page can undo it when the user leaves.
export function listen(root, type, selector, fn) {
  const h = (ev) => {
    const t = ev.target.closest(selector);
    if (t && root.contains(t)) fn(ev, t);
  };
  root.addEventListener(type, h);
  return () => root.removeEventListener(type, h);
}

// Fields are what the dialog asks for; `value` is the default.
export const ACTIONS = {
  isolate: { label: 'Isolate', fields: [{ name: 'minutes', label: 'Minutes (1 to 10080)', type: 'number', value: '60' }] },
  release: { label: 'Release', fields: [] },
  kill: { label: 'Kill process', fields: [{ name: 'pid', label: 'Process id', type: 'number' }, { name: 'entity_id', label: 'Process entity id', type: 'text' }] },
  quarantine: { label: 'Quarantine file', fields: [{ name: 'path', label: 'Absolute path', type: 'text' }] },
  restore: { label: 'Restore', fields: [{ name: 'quarantine_id', label: 'Quarantine id', type: 'text' }] },
  collect_file: { label: 'Collect file', fields: [{ name: 'path', label: 'Absolute path', type: 'text' }] },
  triage: { label: 'Triage', fields: [] },
  yara_scan: { label: 'YARA scan', fields: [{ name: 'paths', label: 'Paths to scan, one per line', type: 'textarea' }] },
  inventory: { label: 'Inventory', fields: [] },
  live: { label: 'Live command', fields: [{ name: 'command', label: 'Command', type: 'select' }, { name: 'arg', label: 'Argument (optional)', type: 'text' }] },
};

const ABS = /^(\/|[A-Za-z]:[\\/])/;

// Turns what the user typed into the action's JSON arguments, or says what is wrong.
export function buildArgs(action, v = {}) {
  const s = (k) => String(v[k] ?? '').trim();
  switch (action) {
    case 'isolate': {
      const m = Number(s('minutes'));
      if (!Number.isInteger(m) || m < 1 || m > 10080) return { error: 'Minutes must be a whole number from 1 to 10080.' };
      return { args: { minutes: m } };
    }
    case 'kill': {
      const pid = Number(s('pid'));
      if (!Number.isInteger(pid) || pid < 1) return { error: 'The process id must be a positive whole number.' };
      if (!s('entity_id')) return { error: 'The process entity id is needed, so the agent kills only that process.' };
      return { args: { pid, entity_id: s('entity_id') } };
    }
    case 'quarantine':
    case 'collect_file':
      if (!ABS.test(s('path'))) return { error: 'Give an absolute path.' };
      return { args: { path: s('path') } };
    case 'restore':
      if (!s('quarantine_id')) return { error: 'Give the quarantine id.' };
      return { args: { quarantine_id: s('quarantine_id') } };
    case 'yara_scan': {
      const paths = String(v.paths ?? '').split('\n').map((x) => x.trim()).filter(Boolean);
      if (!paths.length) return { error: 'Give at least one path.' };
      if (paths.some((p) => !ABS.test(p))) return { error: 'Every path must be absolute.' };
      return { args: { paths } };
    }
    case 'live':
      if (!s('command')) return { error: 'Choose a command.' };
      return { args: s('arg') ? { command: s('command'), arg: s('arg') } : { command: s('command') } };
    case 'release':
    case 'triage':
    case 'inventory':
      return { args: {} };
    default:
      return { error: `Unknown action ${action}.` };
  }
}

// What the confirm dialog says: the action, the host, and what will happen.
export function describeAction(action, args = {}, host = 'this host') {
  const h = host || 'this host';
  switch (action) {
    case 'isolate': return `Cut ${h} off the network for ${args.minutes ?? '?'} minutes. Only its link to airgap-secops stays open, and it is released by itself when the time is up.`;
    case 'release': return `Lift the network isolation on ${h}.`;
    case 'kill': return `Kill process ${args.pid ?? '?'} on ${h}, but only if that pid is still the process ${args.entity_id || 'you chose'}. Unsaved work in it is lost.`;
    case 'quarantine': return `Move the file ${args.path || '?'} on ${h} into quarantine so it cannot run. It can be restored later.`;
    case 'restore': return `Put quarantined item ${args.quarantine_id || '?'} on ${h} back where it was.`;
    case 'collect_file': return `Upload the file ${args.path || '?'} from ${h} to airgap-secops for analysis.`;
    case 'triage': return `Collect a triage bundle from ${h} (processes, connections, users and logs) and upload it to airgap-secops.`;
    case 'yara_scan': return `Scan ${(args.paths || []).length} path(s) on ${h} with the policy's YARA rules.`;
    case 'inventory': return `List the installed packages on ${h}.`;
    case 'live': return `Run the allowed command ${args.command || '?'}${args.arg ? ' ' + args.arg : ''} on ${h} and send back its output.`;
    default: return `Run ${action} on ${h}.`;
  }
}

// "path=/tmp/x, minutes=60" for a table cell; arrays are joined, long text is cut.
export function argsSummary(args, max = 80) {
  if (args === null || args === undefined) return '';
  if (typeof args !== 'object') return String(args).slice(0, max);
  const text = Object.entries(args).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(' ') : typeof v === 'object' && v !== null ? JSON.stringify(v) : v}`).join(', ');
  return text.length > max ? text.slice(0, max - 3) + '...' : text;
}

// Collector errors arrive as {name: reason}; accept a list or a string too.
export function errorList(stats) {
  const e = stats && stats.errors;
  if (!e) return [];
  if (Array.isArray(e)) return e.map((x) => (typeof x === 'string' ? x : JSON.stringify(x)));
  if (typeof e === 'object') return Object.entries(e).map(([k, v]) => `${k}: ${v}`);
  return [String(e)];
}

// Online or offline, plus whether the agent reports trouble worth a warning.
export function health(agent) {
  const st = agent.stats || {};
  const reasons = [];
  const errs = errorList(st);
  if (errs.length) reasons.push(`${errs.length} collector error${errs.length === 1 ? '' : 's'}`);
  if (Number(st.dropped) > 0) reasons.push(`${st.dropped} events dropped`);
  return { online: !!agent.online, warn: reasons.length > 0, reasons };
}

export function fleetCounts(agents) {
  const live = agents.filter((a) => !a.revoked);
  return {
    agents: live.length,
    online: live.filter((a) => a.online).length,
    isolated: live.filter((a) => a.isolated).length,
    offline: live.filter((a) => !a.online).length,
  };
}

export const healthBadge = (a) => {
  if (a.revoked) return '<span class="badge unk">revoked</span>';
  const h = health(a);
  const warn = h.warn ? ` <span class="badge warn" title="${esc(h.reasons.join('; '))}">warning</span>` : '';
  return `<span class="badge ${h.online ? 'ok' : 'bad'}">${h.online ? 'online' : 'offline'}</span>${warn}`;
};

export const isolationBadge = (a) => (a.isolated
  ? `<span class="badge bad solid">isolated</span>${a.isolated_until ? ` <span class="faint small" title="${esc(fmtTime(a.isolated_until))}">until ${esc(ago(a.isolated_until))}</span>` : ''}`
  : '<span class="faint">no</span>');

const STATE_CLASS = { queued: 'unk', sent: 'working', done: 'ok', failed: 'bad', expired: 'warn' };
export const stateBadge = (s) => `<span class="badge ${STATE_CLASS[s] || 'unk'}">${esc(s)}</span>`;

export function tokenStatus(t) {
  if (t.revoked) return 'revoked';
  return t.usable ? 'usable' : 'not usable';
}

// A command's output may be text or JSON; both go in a closed details block.
export function outputHTML(output) {
  if (output === null || output === undefined || output === '') return '<span class="faint">none</span>';
  const body = typeof output === 'string' ? `<pre class="json">${esc(output)}</pre>` : jsonView(output);
  return `<details><summary class="dim">Show output</summary>${body}</details>`;
}

// Vulnerability hits of an agent's inventory: KEV-listed first, then by tracker severity.
const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
export function vulnSort(hits) {
  const rank = (h) => SEV_RANK[String(h.severity || '').toLowerCase()] ?? 4;
  return [...(hits || [])].sort((a, b) => (b.kev === true) - (a.kev === true) || rank(a) - rank(b) || String(a.package).localeCompare(String(b.package)));
}

export function vulnTable(v) {
  if (!v || !v.checked) return '<p class="empty">No inventory has been matched yet. Collect one to check it against the vulnerability trackers.</p>';
  if (!v.os_family) return `<p class="empty">${esc(v.os || 'This system')} has no vulnerability tracker the server holds; Arch Linux and Debian releases are matched.</p>`;
  return tableHTML({
    head: ['Package', 'Installed', 'Fixed in', 'CVEs', 'Severity', 'Known exploited', 'Advisory'],
    empty: `None of the ${Number(v.packages) || 0} packages has a known vulnerability.`,
    rows: vulnSort(v.hits).map((h) => [
      { h: esc(h.package), c: 'm' }, { h: esc(h.installed), c: 'm' }, { h: h.fixed ? esc(h.fixed) : '<span class="faint">no fix yet</span>', c: 'm' },
      { h: esc((h.cves || []).join(', ')), c: 'm wrap-any' }, sevBadge(String(h.severity || 'unknown').toLowerCase()),
      h.kev ? `<span class="badge bad solid">KEV</span>${h.kev_due ? ` <span class="t-bad small">due ${esc(h.kev_due)}</span>` : ''}` : '<span class="faint">no</span>',
      { h: esc(h.advisory || '-'), c: 'm' },
    ]),
  });
}

// One dialog both asks for the arguments and confirms: it names the host and what will happen.
// Resolves to the queued Command, or undefined when cancelled or refused.
export function actionDialog(agent, action, { preset = {}, incidentId = '', allowed = [] } = {}) {
  const spec = ACTIONS[action];
  const host = agent.hostname || agent.host || agent.id;
  const fields = spec.fields.filter((f) => !(f.name in preset));
  const input = (f) => {
    const id = `af-${f.name}`;
    if (f.type === 'select') return `<label class="field">${esc(f.label)}<select id="${id}">${allowed.map((c) => `<option>${esc(c)}</option>`).join('')}</select></label>`;
    if (f.type === 'textarea') return `<label class="field">${esc(f.label)}<textarea id="${id}" rows="4"></textarea></label>`;
    return `<label class="field">${esc(f.label)}<input id="${id}" type="${f.type}"${f.value ? ` value="${esc(f.value)}"` : ''}></label>`;
  };
  return new Promise((resolve) => {
    let result;
    const d = modal(`<h3>${esc(spec.label)} on ${esc(host)}</h3>
      <div class="stack">${fields.map(input).join('')}<p id="af-say" class="dim"></p><p id="af-err" class="t-bad small"></p></div>
      <div class="btns" style="margin-top:var(--sp-3)"><button class="ghost" data-no>Cancel</button><button class="${action === 'release' || action === 'inventory' ? 'primary' : 'danger'}" data-yes>${esc(spec.label)}</button></div>`, (m) => {
      const values = () => {
        const v = { ...preset };
        for (const f of fields) v[f.name] = $(`#af-${f.name}`, m).value;
        return v;
      };
      const say = () => {
        const r = buildArgs(action, values());
        $('#af-say', m).textContent = describeAction(action, r.args || values(), host);
        $('#af-err', m).textContent = '';
      };
      m.addEventListener('input', say);
      say();
      $('[data-no]', m).onclick = () => m.close();
      $('[data-yes]', m).onclick = async () => {
        const r = buildArgs(action, values());
        if (r.error) { $('#af-err', m).textContent = r.error; return; }
        const body = incidentId ? { ...r.args, incident_id: incidentId } : r.args;
        try {
          result = await api.post(`/api/fleet/agents/${encodeURIComponent(agent.id)}/actions/${action}`, body);
          toast(`${spec.label} queued on ${host}`);
          m.close();
        } catch (e) {
          $('#af-err', m).textContent = e.message || 'The request failed';
        }
      };
    });
    d.addEventListener('close', () => resolve(result));
  });
}
