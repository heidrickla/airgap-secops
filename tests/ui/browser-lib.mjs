// Drives the system Chrome over the DevTools protocol: loads every page against
// the mock server, collects console errors and takes screenshots.
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function findChrome() {
  for (const n of ['google-chrome', 'chromium', 'chromium-browser']) {
    try { return execFileSync('which', [n], { encoding: 'utf8' }).trim(); } catch { /* try the next name */ }
  }
  return null;
}

export const PAGES = [
  ['overview', '#/overview'],
  ['search', '#/search?q=' + encodeURIComponent('action=login_failure | stats count, dc(user) as users by src_ip | sort -count')],
  ['search-events', '#/search?q=' + encodeURIComponent('host=web1')],
  ['search-timechart', '#/search?q=' + encodeURIComponent('action=login_failure | timechart span=1h count')],
  ['search-error', '#/search?q=' + encodeURIComponent('host=web1 | frobnicate x')],
  ['alerts', '#/alerts'],
  ['alert-detail', '#/alerts/0190a000-0000-7000-8000-000000000001'],
  ['incidents', '#/incidents'],
  ['incident-detail', '#/incidents/0190a000-0000-7000-8000-000000000101'],
  ['incidents-closed', '#/incidents?status=closed'],
  ['endpoints', '#/endpoints'],
  ['endpoint-detail', '#/endpoints/0190b000-0000-7000-8000-000000000001'],
  ['endpoint-offline', '#/endpoints/0190b000-0000-7000-8000-000000000003'],
  ['endpoint-windows', '#/endpoints/0190b000-0000-7000-8000-000000000004'],
  ['endpoint-tree', '#/endpoints/tree/p-payload'],
  ['containment', '#/containment'],
  ['entities', '#/entities'],
  ['entity-detail', '#/entities/ip:203.0.113.7'],
  ['entity-host', '#/entities/host:web1'],
  ['detections', '#/detections'],
  ['detections-attack', '#/detections?tab=attack'],
  ['detections-technique', '#/detections?technique=T1110'],
  ['detections-sigma', '#/detections?tab=sigma'],
  ['detections-sigma-rule', '#/detections?tab=sigma&rule=7f734ed0-4f47-46c0-837f-6ee62505abd9'],
  ['detections-sigma-import', '#/detections?tab=sigma&view=import'],
  ['detection-editor', '#/detections/ssh-bruteforce'],
  ['detection-new', '#/detections/new'],
  ['validation', '#/validation'],
  ['validation-gaps', '#/validation?tab=gaps'],
  ['validation-schedules', '#/validation?tab=schedules'],
  ['validation-tests', '#/validation?tab=tests'],
  ['validation-run', '#/validation/runs/vr1'],
  ['validation-redteam-run', '#/validation/runs/vr2'],
  ['playbooks', '#/playbooks'],
  ['playbook-builder', '#/playbooks/brute-force-triage'],
  ['playbook-new', '#/playbooks/new'],
  ['intel', '#/intel'],
  ['network', '#/network'],
  ['network-assets', '#/network/assets'],
  ['network-asset', '#/network/asset/' + encodeURIComponent('b8:27:eb:44:55:66')],
  ['network-beacons', '#/network/beacons'],
  ['network-findings', '#/network/findings'],
  ['network-flow', '#/network/flow/' + encodeURIComponent('1:Q9ZBc/+4rXw2sL0mYhVn7aEo1Tg=')],
  ['network-upload', '#/network/upload'],
  ['deception', '#/deception'],
  ['deception-token', '#/deception/token/dtk-1'],
  ['network-map', '#/network/map'],
  ['intel-indicator-detail', '#/intel?id=ioc1'],
  ['intel-feeds', '#/intel?tab=feeds'],
  ['intel-actors', '#/intel?tab=actors'],
  ['intel-actor-profile', '#/intel?tab=actors&kind=actors&id=intrusion-set--0190a000-0000-7000-8000-000000000001'],
  ['intel-malware-profile', '#/intel?tab=actors&kind=malware&id=malware--0190a000-0000-7000-8000-000000000002'],
  ['intel-attack', '#/intel?tab=attack'],
  ['intel-graph', '#/intel?tab=graph&id=intrusion-set--0190a000-0000-7000-8000-000000000001&depth=2'],
  ['intel-graph-path', '#/intel?tab=graph&from=ip%3A203.0.113.7&to=intrusion-set--0190a000-0000-7000-8000-000000000001'],
  ['intel-hunts', '#/intel?tab=hunts'],
  ['intel-reports', '#/intel?tab=reports'],
  ['intel-report', '#/intel?tab=reports&id=report--0190a000-0000-7000-8000-000000000007'],
  ['intel-report-edit', '#/intel?tab=reports&id=report--0190a000-0000-7000-8000-000000000007&mode=edit'],
  ['intel-warninglists', '#/intel?tab=warninglists'],
  ['intel-warninglist', '#/intel?tab=warninglists&id=wl1'],
  ['intel-exchange', '#/intel?tab=exchange'],
  ['dashboards', '#/dashboards'],
  ['dashboard-estate', '#/dashboards/estate'],
  ['sources', '#/sources'],
  ['noise', '#/noise'],
  ['noise-filters', '#/noise/filters'],
  ['noise-suppressions', '#/noise/suppressions'],
  ['noise-baseline', '#/noise/baseline'],
  ['noise-known-good', '#/noise/known-good'],
  ['noise-edge', '#/noise/edge'],
  ['noise-changes', '#/noise/changes'],
  ['updates', '#/updates'],
  ['admin', '#/admin'],
  ['hunt', '#/hunt'],
  ['hunt-run', '#/hunt?run=0190c000-0000-7000-8000-000000000001'],
  ['hunt-prefilled', '#/hunt?saved=builtin-listening-ports'],
  ['hunt-saved', '#/hunt?tab=saved'],
  ['hunt-schedules', '#/hunt?tab=schedules'],
  ['hunt-history', '#/hunt?tab=history'],
  ['hunt-tags', '#/hunt?tab=tags'],
  ['notifications', '#/notifications'],
];

class Cdp {
  constructor(ws) { this.ws = ws; this.id = 0; this.pending = new Map(); this.listeners = []; ws.onmessage = (m) => this.onMessage(JSON.parse(m.data)); }
  onMessage(msg) {
    if (msg.id && this.pending.has(msg.id)) { const { ok, bad } = this.pending.get(msg.id); this.pending.delete(msg.id); msg.error ? bad(new Error(msg.error.message)) : ok(msg.result); }
    else for (const l of this.listeners) l(msg);
  }
  send(method, params = {}) { return new Promise((ok, bad) => { const id = ++this.id; this.pending.set(id, { ok, bad }); this.ws.send(JSON.stringify({ id, method, params })); }); }
  once(pred, ms = 8000) {
    return new Promise((ok, bad) => {
      const t = setTimeout(() => { this.listeners = this.listeners.filter((x) => x !== l); bad(new Error('timed out waiting for browser event')); }, ms);
      const l = (m) => { if (pred(m)) { clearTimeout(t); this.listeners = this.listeners.filter((x) => x !== l); ok(m); } };
      this.listeners.push(l);
    });
  }
}

// A cold Chrome on a busy CI runner can take more than ten seconds to open its port.
const START_MS = 30000;

// Pass the mock server the page will use: when Chrome does not start, it is closed too.
export async function launch(chrome, mock) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'soc-ui-chrome-'));
  const proc = spawn(chrome, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${dir}`, '--disable-gpu', '--no-first-run', '--no-sandbox', '--hide-scrollbars', 'about:blank'], { stdio: 'ignore' });
  const stop = async () => {
    if (proc.pid && proc.exitCode === null && proc.signalCode === null) {
      const gone = new Promise((r) => proc.once('exit', r));
      proc.kill('SIGTERM');
      const force = setTimeout(() => proc.kill('SIGKILL'), 2000);
      await gone;
      clearTimeout(force);
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  };
  try {
    return await connect(proc, dir, stop);
  } catch (e) {
    // A Chrome or a server left behind keeps the test process alive for ever.
    await stop();
    await mock?.close();
    throw e;
  }
}

async function connect(proc, dir, stop) {
  let failed = null;
  proc.once('error', (e) => { failed = e; });
  const portFile = path.join(dir, 'DevToolsActivePort');
  const port = () => (fs.existsSync(portFile) ? fs.readFileSync(portFile, 'utf8').split('\n')[0] : '');
  for (const end = Date.now() + START_MS; !port();) {
    if (failed) throw failed;
    if (proc.exitCode !== null) throw new Error(`Chrome exited with ${proc.exitCode} before it opened its port`);
    if (Date.now() > end) throw new Error(`Chrome opened no port within ${START_MS / 1000} s`);
    await new Promise((r) => setTimeout(r, 100));
  }
  const target = await (await fetch(`http://127.0.0.1:${port()}/json/new?about:blank`, { method: 'PUT' })).json();
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((ok, bad) => { ws.onopen = ok; ws.onerror = bad; });
  const cdp = new Cdp(ws);
  await cdp.send('Page.enable'); await cdp.send('Runtime.enable'); await cdp.send('Log.enable'); await cdp.send('Network.enable');
  await cdp.send('Page.setLifecycleEventsEnabled', { enabled: true });
  const errors = [];
  cdp.listeners.push((m) => {
    if (m.method === 'Runtime.exceptionThrown') errors.push('exception: ' + (m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text));
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') errors.push('console.error: ' + m.params.args.map((a) => a.value ?? a.description).join(' '));
    if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') errors.push('log: ' + m.params.entry.text + ' ' + (m.params.entry.url || ''));
  });
  return {
    cdp, errors,
    async close() {
      ws.close();
      await stop();
    },
  };
}

export async function visit(b, url, { width = 1400, height = 900, settleMs = 600 } = {}) {
  const { cdp } = b;
  await cdp.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 700 });
  await cdp.send('Page.navigate', { url: 'about:blank' });
  await cdp.once((m) => m.method === 'Page.lifecycleEvent' && m.params.name === 'load');
  const done = cdp.once((m) => m.method === 'Page.lifecycleEvent' && m.params.name === 'networkIdle', 10000);
  await cdp.send('Page.navigate', { url });
  await done;
  await new Promise((r) => setTimeout(r, settleMs));
}

export async function evalJs(b, expr) {
  const r = await b.cdp.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || 'evaluation failed');
  return r.result.value;
}

export async function shot(b, file, fullPage = true) {
  const dims = await evalJs(b, '({w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight})');
  const params = { format: 'png' };
  if (fullPage) params.clip = { x: 0, y: 0, width: dims.w, height: Math.min(dims.h, 4000), scale: 1 };
  params.captureBeyondViewport = fullPage;
  const r = await b.cdp.send('Page.captureScreenshot', params);
  fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
}

export async function signIn(b, base) {
  await b.cdp.send('Network.setCookie', { name: 'soc_session', value: 'mock-admin', url: base });
}
