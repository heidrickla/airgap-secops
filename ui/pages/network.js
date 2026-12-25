// Network: traffic summary, assets, beacons, findings, one flow end to end, and pcap upload.
import { api, qs } from '../api.js';
import { esc, sevBadge, fmtTime, ago, fmtNum, fmtBytes, entityHref, buildHash, debounce } from '../util.js';
import { card, statCard, tableHTML, pageTitle, errorBanner, loadingHTML, on, $ } from '../ui.js';
import { lineChartSVG, pieSVG } from '../charts.js';
import { containDialog, connectionCardBody, canContain, blackholeDialog, blackholeTarget, blackholeButton } from '../contain.js';
import {
  RANGES, bytesSeries, barItems, fmtInterval, scoreClass, clampPct, recordFields, kindProtocol,
  connLabel, connProtocol, connBytes, communityId, assetName, flowHref, assetHref, pcapHref, canUpload, evField, pcapStep, PCAP_POLL_MS, PCAP_WAIT_MS,
} from '../network-lib.js';
import { remoteGeo, countryHTML } from '../geo-lib.js';
import { mapView } from '../geo-map.js';

const VIEWS = [['summary', 'Summary', '#/network'], ['assets', 'Assets', '#/network/assets'], ['beacons', 'Beacons', '#/network/beacons'], ['findings', 'Findings', '#/network/findings'], ['map', 'Traffic map', '#/network/map'], ['upload', 'Upload pcap', '#/network/upload']];

export const tabsHTML = (active) => `<nav class="tabs" aria-label="Network views">${VIEWS.map(([id, label, href]) => `<a href="${href}"${id === active ? ' class="on" aria-current="page"' : ''}>${esc(label)}</a>`).join('')}</nav>`;

/** The server a beacon goes to: the name DNS confirmed, or the names the client merely sent. */
export function beaconServer(b) {
  if (b.server_name) return esc(b.server_name);
  const names = b.claimed_names || [];
  return names.length ? `<span class="faint">${esc(names.join(', '))} (unconfirmed)</span>` : '<span class="faint">-</span>';
}

// A score number over a bar filled in the severity color for its range.
export const scoreBar = (score) => `<span class="score">${esc(fmtNum(score))}</span><div class="bar thin" style="min-width:90px"><b class="${scoreClass(score)}" style="width:${clampPct(score)}%"></b></div>`;

export const badgeList = (items, cls = 'unk') => ((items || []).length
  ? `<div class="row badges">${items.map((i) => `<span class="badge ${cls}">${esc(i)}</span>`).join('')}</div>`
  : '<span class="faint">none</span>');

export const textList = (items) => ((items || []).length ? items.map((i) => `<div class="mono small wrap-any">${esc(i)}</div>`).join('') : '<span class="faint">none</span>');

// "label value" pairs of one record, as the cell shown in the flow view.
export const fieldsHTML = (ev) => recordFields(ev).map(([k, v]) => `<span class="faint">${esc(k)}</span> ${esc(v)}`).join('<br>') || '<span class="faint">no fields</span>';

export const newBadge = (a) => (a.new ? ' <span class="badge warn">new</span>' : '');

const when = (iso) => `<span title="${esc(fmtTime(iso))}">${esc(ago(iso))}</span>`;
const entLinks = (list) => (list || []).map((e) => `<a class="ent" href="${entityHref(e)}">${esc(e.kind + ':' + e.value)}</a>`).join(' ');
const ipLink = (ip) => (ip ? `<a class="ent" href="${entityHref({ kind: 'ip', value: ip })}">${esc(ip)}</a>` : '-');

// The shell every view shares: title, the view tabs and a body that fills in when its data arrives.
function frame(root, active, title, sub, actions) {
  root.innerHTML = pageTitle(title, sub, actions) + tabsHTML(active) + `<div id="body" class="stack">${loadingHTML}</div>`;
  return $('#body', root);
}

async function guarded(body, fn) {
  try { body.innerHTML = await fn(); } catch (e) { body.innerHTML = errorBanner(e.message || String(e)); }
}

const alertRows = (alerts) => alerts.map((a) => [
  { h: when(a.time), c: 'm' }, sevBadge(a.severity), `<a href="${buildHash(['alerts', a.id])}">${esc(a.title)}</a>`,
  { h: entLinks(a.entities), c: 'wrap-any' }, { h: esc(a.summary), c: 'wrap-any' },
]);
const ALERT_HEAD = ['Time', 'Severity', 'Alert', 'Entities', 'Summary'];

function connRow(ev) {
  const id = communityId(ev);
  const label = esc(connLabel(ev));
  return [
    { h: esc(fmtTime(ev.time)), c: 'm' },
    { h: id ? `<a href="${flowHref(id)}">${label}</a>` : label, c: 'm wrap-any' },
    esc(connProtocol(ev)), esc(evField(ev, 'conn.state') || '-'), { h: esc(fmtBytes(connBytes(ev))), c: 'n' },
    { h: geoCell(ev), c: 'm' },
  ];
}
const CONN_HEAD = ['Time', 'Connection', 'Protocol', 'State', 'Bytes', 'Country'];
const geoCell = (ev) => { const g = remoteGeo(ev); return g ? countryHTML(g.country_iso_code, [g.city_name, g.country_name].filter(Boolean).join(', ')) : '<span class="faint">-</span>'; };

async function summary(ctx, root) {
  const from = RANGES.includes(ctx.route.query.from) ? ctx.route.query.from : '-24h';
  const body = frame(root, 'summary', 'Network', 'Traffic seen by the sensor, NetFlow and imported engine logs',
    `<div class="chips" id="range" role="group" aria-label="Time range">${RANGES.map((r) => `<button data-r="${r}" class="${r === from ? 'on' : ''}">${r}</button>`).join('')}</div>`);
  on(root, 'click', '#range button', (e, b) => ctx.go(buildHash(['network'], { from: b.dataset.r })));
  await guarded(body, async () => {
    const d = await api.get('/api/network/summary' + qs({ from, to: 'now' }));
    const t = d.totals;
    const talkers = tableHTML({
      head: ['Address', 'Bytes out', 'Bytes in', 'Connections'], empty: 'No connections in this range.',
      rows: d.top_talkers.map((x) => [
        { h: `${ipLink(x.ip)} <a class="faint small" href="${buildHash(['network', 'assets'], { q: x.ip })}">asset</a>`, c: 'm' },
        { h: esc(fmtBytes(x.bytes_out)), c: 'n' }, { h: esc(fmtBytes(x.bytes_in)), c: 'n' }, { h: esc(fmtNum(x.conns)), c: 'n' },
      ]),
    });
    const names = (list, head) => tableHTML({ head: [head, 'Count'], empty: 'None seen.', rows: list.map((x) => [{ h: esc(x.name), c: 'm wrap-any' }, { h: esc(fmtNum(x.count)), c: 'n' }]) });
    return `<div class="grid-auto">
        ${statCard('Connections', esc(fmtNum(t.conns)), '', 'in this range', '')}
        ${statCard('Traffic', esc(fmtBytes(t.bytes)), '', 'out and in', '')}
        ${statCard('Assets', esc(fmtNum(t.assets)), '', `<a href="${buildHash(['network', 'assets'], { new: 1 })}">${esc(fmtNum(t.new_assets))} new</a>`, '')}
        ${statCard('Beacons', esc(fmtNum(t.beacons)), '', '<a href="#/network/beacons">regular callers</a>', '')}
        ${statCard('Findings', esc(fmtNum(t.findings)), '', '<a href="#/network/findings">network alerts</a>', '')}
      </div>
      <div class="grid">
        ${card('Traffic over time', lineChartSVG(bytesSeries(d.bytes), { width: 720, height: 240 }), { cls: 's12', right: 'bytes per interval' })}
        ${card('Top talkers', talkers, { cls: 's7' })}
        ${card('Protocols', pieSVG(barItems(d.protocols, 'protocol', 'conns')), { cls: 's5', right: 'connections' })}
        ${card('Top DNS names', names(d.top_dns, 'Name'), { cls: 's6' })}
        ${card('Top TLS server names', names(d.top_tls, 'Name'), { cls: 's6' })}
      </div>`;
  });
}

async function assets(ctx, root) {
  const f = { q: ctx.route.query.q || '', fresh: ctx.route.query.new === '1' };
  const body = frame(root, 'assets', 'Assets', 'Devices seen on the network, most recently seen first');
  body.innerHTML = card('Assets', `<div class="toolbar"><label class="field grow">Search<input id="q" value="${esc(f.q)}" placeholder="address, MAC, hostname or vendor"></label>
      <div class="chips" role="group" aria-label="Filter"><button id="fresh" aria-pressed="${f.fresh}">new only</button></div></div><div id="rows" style="margin-top:var(--sp-3)">${loadingHTML}</div>`);
  const load = async () => {
    const rows = $('#rows', root);
    try {
      const list = await api.get('/api/network/assets' + qs({ q: f.q, new: f.fresh ? 1 : '', limit: 500 }));
      rows.innerHTML = tableHTML({
        head: ['IP', 'MAC', 'Hostname', 'Vendor', 'OS hint', 'First seen', 'Last seen', 'Services'], empty: 'No assets match.',
        rows: list.map((a) => [
          { h: `<a href="${assetHref(a.id)}">${esc(a.ip || (a.ips && a.ips[0]) || '-')}</a>${newBadge(a)}`, c: 'm' },
          { h: esc(a.mac || '-'), c: 'm' }, esc(a.hostname || '-'), esc(a.vendor || '-'), esc(a.os || '-'),
          { h: esc(fmtTime(a.first_seen)), c: 'm' }, { h: when(a.last_seen), c: 'm' }, { h: String((a.services || []).length), c: 'n' },
        ]),
      });
    } catch (e) { rows.innerHTML = errorBanner(e.message); }
  };
  $('#q', root).oninput = debounce((e) => { f.q = e.target.value.trim(); load(); });
  on(root, 'click', '#fresh', (e, b) => { f.fresh = !f.fresh; b.setAttribute('aria-pressed', String(f.fresh)); load(); });
  await load();
}

async function asset(ctx, root, id) {
  const body = frame(root, 'assets', id, 'Asset', '<a class="btn" href="#/network/assets">All assets</a>');
  await guarded(body, async () => {
    const [d, cd] = await Promise.all([
      api.get('/api/network/assets/' + encodeURIComponent(id)),
      // Containment is optional: an older server or an error leaves the card out.
      api.get('/api/contain/asset/' + encodeURIComponent(id)).catch(() => null),
    ]);
    const a = d.asset;
    $('h1', root).textContent = assetName(a);
    if (cd) {
      on(root, 'click', '[data-contain-asset]', async () => {
        const target = { mac: (cd.client && cd.client.mac) || a.mac, ip: (cd.client && cd.client.ip) || a.ip, label: assetName(a) };
        if (!await containDialog({ target, alerts: d.alerts })) return;
        // Redraw only this card: the page's own listeners stay as they are.
        const fresh = await api.get('/api/contain/asset/' + encodeURIComponent(id)).catch(() => null);
        const box = $('#unifi', root);
        if (fresh && box) box.outerHTML = card('UniFi connection', connectionCardBody(fresh, ctx.me.role, d.alerts.length), { cls: 's12', id: 'unifi' });
      });
    }
    return `<div class="grid">
      ${card('Identity', `<div class="kv"><span>MAC</span><b>${esc(a.mac || '-')}</b><span>Addresses</span><b>${(a.ips && a.ips.length ? a.ips : [a.ip]).filter(Boolean).map(ipLink).join(' ') || '-'}</b><span>Hostname</span><b>${esc(a.hostname || '-')}</b><span>Vendor</span><b>${esc(a.vendor || '-')}</b><span>OS hint</span><b>${esc(a.os || '-')}</b><span>First seen</span><b>${esc(fmtTime(a.first_seen))}${newBadge(a)}</b><span>Last seen</span><b>${esc(fmtTime(a.last_seen))} (${esc(ago(a.last_seen))})</b></div>`, { cls: 's5' })}
      ${card('Services and names', `<div class="kv"><span>Services</span><b>${badgeList(a.services, '')}</b><span>TLS names</span><b>${badgeList(a.server_names)}</b><span>JA4</span><b>${badgeList(a.ja4, 'violet')}</b><span>User agents</span><b>${textList(a.user_agents)}</b></div>`, { cls: 's7' })}
      ${cd ? card('UniFi connection', connectionCardBody(cd, ctx.me.role, d.alerts.length), { cls: 's12', id: 'unifi' }) : ''}
      ${card('Alerts', tableHTML({ head: ALERT_HEAD, empty: 'No alerts name this asset.', rows: alertRows(d.alerts) }), { cls: 's12' })}
      ${card('Latest connections', tableHTML({ head: CONN_HEAD, empty: 'No connections recorded.', rows: d.conns.map(connRow) }), { cls: 's12', right: 'select one to see the whole flow' })}
    </div>`;
  });
}

async function beacons(ctx, root) {
  const f = { min: ctx.route.query.min_score || '' };
  const body = frame(root, 'beacons', 'Beacons', 'Connections that repeat too regularly to be a person');
  body.innerHTML = card('Beacon candidates', `<div class="toolbar"><label class="field">Minimum score<input id="min" type="number" min="0" max="100" value="${esc(f.min)}" placeholder="0"></label></div><div id="rows" style="margin-top:var(--sp-3)">${loadingHTML}</div>`);
  const load = async () => {
    const rows = $('#rows', root);
    try {
      const list = await api.get('/api/network/beacons' + qs({ min_score: f.min, limit: 200 }));
      rows.innerHTML = tableHTML({
        head: ['Score', 'Source', 'Destination', 'Server', 'Connections', 'Interval', 'Interval CV', 'Size CV', 'Last seen', 'Alert', 'Why'], empty: 'No beacons at or above this score.',
        rows: list.map((b) => [
          { h: scoreBar(b.score), c: 'm' }, ipLink(b.src), { h: `${ipLink(b.dst)}:${esc(b.port)}/${esc(b.proto)}`, c: 'm wrap-any' }, { h: beaconServer(b), c: 'wrap-any' },
          { h: esc(fmtNum(b.count)), c: 'n' }, { h: esc(fmtInterval(b.interval_s)), c: 'm' },
          { h: esc(Number(b.interval_cv).toFixed(2)), c: 'n' }, { h: esc(Number(b.size_cv).toFixed(2)), c: 'n' },
          { h: when(b.last_seen), c: 'm' }, b.alerted ? '<span class="badge bad">alerted</span>' : '<span class="faint">no</span>', { h: esc(b.explain), c: 'wrap-any' },
        ]),
      });
    } catch (e) { rows.innerHTML = errorBanner(e.message); }
  };
  $('#min', root).oninput = debounce((e) => { f.min = e.target.value.trim(); load(); });
  await load();
}

async function findings(ctx, root) {
  const body = frame(root, 'findings', 'Findings', 'Alerts raised by the network analytics and network rules, newest first');
  await guarded(body, async () => {
    const list = await api.get('/api/network/findings' + qs({ limit: 200 }));
    return card('Network findings', tableHTML({ head: ALERT_HEAD, empty: 'No network findings yet.', rows: alertRows(list) }));
  });
}

async function flow(ctx, root, id) {
  const body = frame(root, null, 'Flow', id, '<a class="btn" href="#/network">Network</a>');
  let flowAlerts = [];
  on(root, 'click', '[data-blackhole]', (ev, b) => {
    const ip = b.dataset.blackhole;
    const named = flowAlerts.filter((a) => (a.entities || []).some((e) => e.value === ip));
    blackholeDialog({ target: ip, alerts: named.length ? named : null });
  });
  await guarded(body, async () => {
    const d = await api.get('/api/network/flow' + qs({ id }));
    const all = [...d.conns, ...d.records, ...d.endpoint];
    const href = pcapHref(id, all);
    const from = d.pcap && d.pcap.hostname ? ` <span class="faint small">from the sensor on ${esc(d.pcap.hostname)}</span>` : '';
    const pcap = !(d.pcap && d.pcap.available)
      ? `<button class="ghost" disabled>Download pcap</button> <span class="faint small">not available${d.pcap && d.pcap.reason ? ': ' + esc(d.pcap.reason) : ''}</span>`
      : canUpload(ctx.me)
        ? `<button class="primary" id="pcapdl" data-href="${esc(href)}">Download pcap</button>${from} <span class="dim small" id="pcapst"></span>`
        : `<button class="ghost" disabled>Download pcap</button> <span class="faint small">analysts and admins can pull packets</span>`;
    const records = tableHTML({
      head: ['Time', 'Kind', 'Detail'], empty: 'No protocol records for this flow.',
      rows: d.records.map((r) => [{ h: esc(fmtTime(r.time)), c: 'm' }, `<span class="badge">${esc(kindProtocol(r.kind))}</span> <span class="faint small">${esc(r.kind)}</span>`, { h: fieldsHTML(r), c: 'wrap-any' }]),
    });
    const endpoint = tableHTML({
      head: ['Time', 'Host', 'Connection', 'Process', 'Entity id'], empty: 'No endpoint saw this flow.',
      rows: d.endpoint.map((e) => [{ h: esc(fmtTime(e.time)), c: 'm' }, esc(e.host), { h: esc(connLabel(e)), c: 'm wrap-any' }, { h: esc(evField(e, 'process.executable') || '-'), c: 'm wrap-any' }, { h: esc(evField(e, 'process.entity_id') || '-'), c: 'm wrap-any' }]),
    });
    const outside = [...new Set(d.conns.flatMap((e) => [e.src_ip, e.dst_ip]).map((ip) => blackholeTarget({ kind: 'ip', value: ip })).filter(Boolean))];
    const holes = canContain(ctx.me.role) && outside.length
      ? `<div class="btns">${outside.map((ip) => blackholeButton(ip)).join('')}</div>` : '';
    flowAlerts = d.alerts;
    return `<div class="grid">
      ${card('Packets', `<div class="row">${pcap}</div>${holes}`, { cls: 's12' })}
      ${card('Connections', tableHTML({ head: CONN_HEAD, empty: 'No connection record for this flow.', rows: d.conns.map(connRow) }), { cls: 's12' })}
      ${card('Protocol records', records, { cls: 's12' })}
      ${card('Endpoint connections', endpoint, { cls: 's12', right: 'edr.network' })}
      ${card('Alerts', tableHTML({ head: ALERT_HEAD, empty: 'No alerts were raised on this flow.', rows: alertRows(d.alerts) }), { cls: 's12' })}
    </div>`;
  });
}

// Queues the pcap command, follows its state, then hands the file to the browser.
async function pullPcap(btn) {
  const st = btn.parentElement.querySelector('#pcapst');
  const say = (t, cls = 'dim') => { st.className = cls + ' small'; st.textContent = t; };
  btn.disabled = true;
  try {
    const q = await api.get(btn.dataset.href);
    const until = Date.now() + PCAP_WAIT_MS;
    let cmd = null;
    for (;;) {
      const s = pcapStep(cmd);
      if (s.step === 'download') { say(s.text, 't-ok'); globalThis.location.assign(s.href); return; }
      if (s.step === 'failed') { say(s.text, 't-bad'); return; }
      say(s.text);
      if (Date.now() > until) { say('The sensor agent has not answered; the command stays queued and this button reuses it.', 't-warn'); return; }
      if (cmd) await new Promise((r) => { setTimeout(r, PCAP_POLL_MS); });
      if (!btn.isConnected) return;
      cmd = await api.get('/api/fleet/commands/' + encodeURIComponent(q.command_id));
    }
  } catch (e) {
    say(e.message || String(e), 't-bad');
  } finally {
    btn.disabled = false;
  }
}

async function upload(ctx, root) {
  const body = frame(root, 'upload', 'Upload pcap', 'Replay a capture through the sensor decoders and the ingest pipeline');
  if (!canUpload(ctx.me)) {
    body.innerHTML = card('Upload a capture', '<p class="empty">Uploading a capture needs the analyst role.</p>');
    return;
  }
  body.innerHTML = card('Upload a capture', `<form id="up" class="stack">
      <label class="field">Capture (pcap or pcapng, up to 64 MiB)<input type="file" name="file" accept=".pcap,.pcapng,.cap" required></label>
      <div class="btns"><button class="primary" type="submit">Upload and analyse</button></div>
      <div id="res" class="small" role="status"></div></form>
      <p class="faint small">Its events enter the pipeline with source pcap and host pcap-import, so detections and the views above include them.</p>`);
  $('#up', root).onsubmit = async (e) => {
    e.preventDefault();
    const res = $('#res', root);
    const btn = $('button[type="submit"]', root);
    btn.disabled = true;
    res.textContent = 'Uploading...';
    try {
      const r = await api.post('/api/network/pcap', new FormData(e.target));
      res.innerHTML = `<span class="t-ok">${esc(fmtNum(r.packets))} packets, ${esc(fmtNum(r.flows))} flows, ${esc(fmtNum(r.events))} events, ${esc(fmtNum(r.skipped))} skipped.</span>`;
    } catch (err) { res.innerHTML = errorBanner(err.message || String(err)); }
    btn.disabled = false;
  };
}

export async function render(ctx) {
  const root = document.createElement('div');
  root.className = 'stack';
  ctx.el.appendChild(root);
  const [view, arg] = ctx.route.parts;
  try {
    if (view === 'assets') await assets(ctx, root);
    else if (view === 'asset' && arg) await asset(ctx, root, arg);
    else if (view === 'beacons') await beacons(ctx, root);
    else if (view === 'findings') await findings(ctx, root);
    else if (view === 'flow' && arg) { on(root, 'click', '#pcapdl', (ev, b) => pullPcap(b)); await flow(ctx, root, arg); }
    else if (view === 'upload') await upload(ctx, root);
    else if (view === 'map') await mapView(ctx, frame(root, 'map', 'Traffic map', 'Where connections come from and go to, by country and network'));
    else await summary(ctx, root);
  } catch (e) { root.innerHTML = errorBanner(e.message || String(e)); }
}
