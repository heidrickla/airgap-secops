// Deception helpers with no DOM: labels, badges and the shapes the Deception
// page and the alert list share. Kept apart so node tests can load them.
import { esc } from './util.js';

export const PROTOCOL_LABELS = {
  ssh: 'SSH', http: 'Web admin login', telnet: 'Telnet', ftp: 'FTP', smb: 'SMB', mysql: 'MySQL', redis: 'Redis', tcp: 'Generic TCP',
};

export const KIND_LABELS = {
  aws: 'AWS credentials', env: '.env with a database URL', ssh_key: 'SSH private key', kubeconfig: 'kubeconfig',
  dns: 'Canary DNS name', url: 'Canary URL', document: 'Canary document',
};

export const protocolLabel = (p) => PROTOCOL_LABELS[p] || String(p || '');
export const kindLabel = (k) => KIND_LABELS[k] || String(k || '');

// The alerts that deception rules raise carry this rule id prefix.
export const isDeceptionAlert = (a) => !!a && typeof a.rule_id === 'string' && a.rule_id.startsWith('deception-');
export const deceptionTag = (a) => (isDeceptionAlert(a) ? ' <span class="badge violet" title="Raised by a decoy or honeytoken">deception</span>' : '');

const STATUS_CLASS = { listening: 'ok', pending: 'working', error: 'bad', 'agent offline': 'warn', 'unknown agent': 'unk', disabled: 'unk' };
export function listenerStatusBadge(l) {
  const s = (l && l.status) || 'unknown';
  const title = l && l.status_detail ? ` title="${esc(l.status_detail)}"` : '';
  return `<span class="badge ${STATUS_CLASS[s] || 'unk'}"${title}>${esc(s)}</span>`;
}

// Where a token lives, in words: on a host at a path, a DNS name, a URL, or
// a file to hand out.
export function tokenPlace(t) {
  if (!t) return '';
  if (t.agent_id && t.path) return `${t.hostname || t.agent_id}:${t.path}`;
  if (t.kind === 'dns') return t.dns_name || '';
  if (t.kind === 'url') return t.url || '';
  return 'not planted; download and place it';
}

// Which token kinds the server can make with its settings.
export function availableKinds(overview) {
  const s = (overview && overview.summary) || {};
  return ((overview && overview.token_kinds) || []).map((k) => ({
    ...k,
    ok: !k.needs || !!s[k.needs],
    why: k.needs && !s[k.needs] ? `needs [deception] ${k.needs} in the server configuration` : '',
  }));
}

// "10.0.0.66:50122" or just the address; IPv6 gets brackets with a port.
export function sourceText(t) {
  if (!t || !t.src_ip) return '';
  if (!t.src_port) return t.src_ip;
  return t.src_ip.includes(':') ? `[${t.src_ip}]:${t.src_port}` : `${t.src_ip}:${t.src_port}`;
}

// The extra facts a touch carries worth a column: user names tried, the
// client's software, the process and path.
export function touchFacts(t) {
  const d = (t && t.detail) || {};
  const out = [];
  if (d['deception.usernames']) out.push(['users tried', d['deception.usernames']]);
  if (d['deception.attempts']) out.push(['attempts', d['deception.attempts']]);
  if (d['ssh.client']) out.push(['client', d['ssh.client']]);
  if (d['user_agent.original']) out.push(['user agent', d['user_agent.original']]);
  if (d['deception.commands']) out.push(['commands', d['deception.commands']]);
  if (d['process.executable']) out.push(['process', d['process.executable']]);
  if (d['dns.question.name']) out.push(['name', d['dns.question.name']]);
  if (d['file.path']) out.push(['file', d['file.path']]);
  return out;
}

// A port as a number from a form field: empty means the protocol's default.
export function parsePort(v) {
  const s = String(v ?? '').trim();
  if (!s) return null;
  if (!/^\d+$/.test(s)) return NaN;
  const n = Number(s);
  return n >= 1 && n <= 65535 ? n : NaN;
}
