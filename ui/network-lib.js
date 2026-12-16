// Pure logic for the Network page: formatting, grouping and field choices. No DOM.
import { buildHash } from './util.js';

export const RANGES = ['-1h', '-24h', '-7d'];

// A field of an event: top-level members first, then the dotted keys in `fields`.
export const evField = (ev, key) => {
  const v = ev && (ev[key] ?? (ev.fields && ev.fields[key]));
  return v === undefined || v === null ? '' : String(v);
};

// Median beacon interval in seconds as "every 60 s", "every 5 min", "every 2 h".
export function fmtInterval(secs) {
  const s = Number(secs);
  if (!Number.isFinite(s) || s <= 0) return '-';
  const n = (x) => String(Math.round(x * 10) / 10);
  if (s < 90) return `every ${n(s)} s`;
  if (s < 5400) return `every ${n(s / 60)} min`;
  if (s < 172800) return `every ${n(s / 3600)} h`;
  return `every ${n(s / 86400)} d`;
}

// Same cut-offs as the risk bar on the entities page: the bar fill class for a 0-100 score.
export const scoreClass = (score) => (score >= 80 ? 'f-bad' : score >= 50 ? 'f-warn' : 'f-ok');
export const clampPct = (score) => Math.max(0, Math.min(100, Number(score) || 0));

// The summary's bytes.points as the two series lineChartSVG draws; t becomes epoch ms.
export function bytesSeries(bytes) {
  const pts = (bytes && bytes.points) || [];
  const at = (p) => new Date(p.t).getTime();
  return [
    { name: 'bytes out', points: pts.map((p) => ({ t: at(p), v: Number(p.bytes_out) || 0 })) },
    { name: 'bytes in', points: pts.map((p) => ({ t: at(p), v: Number(p.bytes_in) || 0 })) },
  ];
}

// Label and value pairs for the horizontal bar chart.
export const barItems = (list, labelKey, valueKey) => (list || []).map((x) => ({ label: String(x[labelKey]), value: Number(x[valueKey]) || 0 }));

// Which fields to show for each record kind, as [label, field key]. Zeek and Suricata
// logs use the same field names as the sensor, so the engine kinds reuse these lists.
const DNS = [['name', 'dns.question.name'], ['type', 'dns.question.type'], ['rcode', 'dns.response_code'], ['answers', 'dns.answers']];
const HTTP = [['method', 'http.request.method'], ['host', 'url.domain'], ['path', 'url.path'], ['status', 'http.response.status_code'], ['agent', 'user_agent.original']];
const TLS = [['server name', 'tls.client.server_name'], ['version', 'tls.version'], ['ja4', 'tls.client.ja4'], ['subject', 'tls.server.x509.subject'], ['self signed', 'tls.server.self_signed']];
const CONN = [['state', 'conn.state'], ['bytes out', 'network.bytes_out'], ['bytes in', 'network.bytes_in'], ['duration ms', 'conn.duration_ms']];
export const KIND_FIELDS = {
  'ndr.dns': DNS, 'zeek.dns': DNS, 'suricata.dns': DNS,
  'ndr.http': HTTP, 'zeek.http': HTTP, 'suricata.http': HTTP,
  'ndr.tls': TLS, 'zeek.ssl': TLS, 'suricata.tls': TLS,
  'ndr.ssh': [['client', 'ssh.client'], ['server', 'ssh.server'], ['hassh', 'ssh.hassh']],
  'zeek.ssh': [['client', 'ssh.client'], ['server', 'ssh.server'], ['hassh', 'ssh.hassh']],
  'ndr.dhcp': [['hostname', 'dhcp.hostname'], ['mac', 'source.mac'], ['assigned', 'dhcp.assigned_ip'], ['vendor class', 'dhcp.vendor_class']],
  'zeek.dhcp': [['hostname', 'dhcp.hostname'], ['mac', 'source.mac'], ['assigned', 'dhcp.assigned_ip']],
  'ndr.conn': CONN, 'zeek.conn': CONN,
  'ndr.flow': [['bytes out', 'network.bytes_out'], ['bytes in', 'network.bytes_in'], ['packets out', 'network.packets_out'], ['packets in', 'network.packets_in']],
  'suricata.flow': [['bytes out', 'network.bytes_out'], ['bytes in', 'network.bytes_in'], ['state', 'conn.state']],
  'ndr.notice': [['notice', 'notice.name'], ['score', 'notice.score']],
  'suricata.alert': [['signature', 'rule.name'], ['category', 'rule.category'], ['severity', 'event.severity']],
  'edr.network': [['direction', 'network.direction'], ['process', 'process.executable'], ['entity id', 'process.entity_id']],
};
const FALLBACK = [['message', 'message']];

export const kindFields = (kind) => KIND_FIELDS[kind] || FALLBACK;

// The non-empty fields of one record as [label, value] pairs.
export function recordFields(ev) {
  return kindFields(ev && ev.kind)
    .map(([label, key]) => [label, evField(ev, key)])
    .filter(([, v]) => v !== '');
}

// The protocol the record is about: "dns" for ndr.dns, "conn" for zeek.conn.
export const kindProtocol = (kind) => String(kind || '').split('.').slice(1).join('.') || String(kind || '');

// "10.0.0.5:51022 -> 93.184.216.34:443 tcp"; a missing port leaves the bare address.
export function connLabel(ev) {
  const end = (ip, port) => (ip ? (port ? `${ip}:${port}` : ip) : '?');
  const proto = evField(ev, 'network.transport');
  return `${end(ev && ev.src_ip, evField(ev, 'source.port'))} -> ${end(ev && ev.dst_ip, evField(ev, 'destination.port'))}${proto ? ' ' + proto : ''}`;
}

// The application protocol if the sensor detected one, else the transport.
export const connProtocol = (ev) => evField(ev, 'network.protocol') || evField(ev, 'network.transport') || '-';

export const connBytes = (ev) => (Number(evField(ev, 'network.bytes_out')) || 0) + (Number(evField(ev, 'network.bytes_in')) || 0);

export const communityId = (ev) => evField(ev, 'network.community_id');

// Hostname, else address, else MAC, so every asset has something to call it by.
export const assetName = (a) => (a && (a.hostname || a.ip || (a.ips && a.ips[0]) || a.mac)) || 'unknown asset';

// Community IDs hold '/', '+' and '=', so they travel percent-encoded.
export const flowHref = (id) => buildHash(['network', 'flow', id]);
export const assetHref = (id) => buildHash(['network', 'asset', id]);

// Download link for the flow's packets, spanning its records with a minute of slack each side.
export function pcapHref(id, evs) {
  const ts = (evs || []).map((e) => new Date(e.time).getTime()).filter(Number.isFinite);
  const q = new URLSearchParams({ id });
  if (ts.length) {
    q.set('from', new Date(Math.min(...ts) - 60000).toISOString());
    q.set('to', new Date(Math.max(...ts) + 60000).toISOString());
  }
  return '/api/network/pcap?' + q.toString();
}

// Packets come from the sensor agent through a pcap command: the download link queues it,
// the command's state says when the file is in, and the poll URL then serves it.
export const PCAP_POLL_MS = 2000;
export const PCAP_WAIT_MS = 5 * 60000;
export function pcapStep(cmd) {
  if (!cmd) return { step: 'wait', text: 'Asking the sensor agent' };
  if (cmd.state === 'done' && cmd.file) return { step: 'download', text: 'Downloading', href: '/api/network/pcap?command=' + encodeURIComponent(cmd.id) };
  if (cmd.state === 'queued') return { step: 'wait', text: 'Queued for the sensor agent; it picks the command up at its next heartbeat' };
  if (cmd.state === 'sent') return { step: 'wait', text: 'The sensor agent is cutting the packets from its ring' };
  const why = cmd.output && cmd.output.error ? cmd.output.error : `the command is ${cmd.state || 'unknown'} without a file`;
  return { step: 'failed', text: 'No packets: ' + why };
}

// Roles that may upload a capture; the server enforces it too.
export const canUpload = (me) => !!me && me.role !== 'viewer';
