import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RANGES, evField, fmtInterval, scoreClass, clampPct, bytesSeries, barItems, kindFields, recordFields, kindProtocol,
  connLabel, connProtocol, connBytes, communityId, assetName, flowHref, assetHref, pcapHref, canUpload, KIND_FIELDS,
} from '../../ui/network-lib.js';
import { parseHash } from '../../ui/util.js';
import { tabsHTML, scoreBar, beaconServer, badgeList, textList, fieldsHTML, newBadge } from '../../ui/pages/network.js';

const CID = '1:Q9ZBc/+4rXw2sL0mYhVn7aEo1Tg=';

test('ranges are the three chips the summary offers', () => {
  assert.deepEqual(RANGES, ['-1h', '-24h', '-7d']);
});

test('evField reads top-level members, then dotted fields, and never undefined', () => {
  const ev = { src_ip: '10.0.0.1', fields: { 'dns.question.name': 'a.example', 'source.port': 53 } };
  assert.equal(evField(ev, 'src_ip'), '10.0.0.1');
  assert.equal(evField(ev, 'dns.question.name'), 'a.example');
  assert.equal(evField(ev, 'source.port'), '53');
  assert.equal(evField(ev, 'missing'), '');
  assert.equal(evField(null, 'x'), '');
  assert.equal(evField({ fields: { a: null } }, 'a'), '');
});

test('fmtInterval picks seconds, minutes, hours or days', () => {
  assert.equal(fmtInterval(60), 'every 60 s');
  assert.equal(fmtInterval(0.5), 'every 0.5 s');
  assert.equal(fmtInterval(300), 'every 5 min');
  assert.equal(fmtInterval(900), 'every 15 min');
  assert.equal(fmtInterval(3600), 'every 60 min');
  assert.equal(fmtInterval(7200), 'every 2 h');
  assert.equal(fmtInterval(5 * 86400), 'every 5 d');
  assert.equal(fmtInterval(90), 'every 1.5 min');
  for (const bad of [0, -3, NaN, undefined, null, 'x']) assert.equal(fmtInterval(bad), '-');
});

test('scoreClass follows the entities cut-offs and clampPct stays on the bar', () => {
  assert.equal(scoreClass(95), 'f-bad');
  assert.equal(scoreClass(80), 'f-bad');
  assert.equal(scoreClass(79), 'f-warn');
  assert.equal(scoreClass(50), 'f-warn');
  assert.equal(scoreClass(49), 'f-ok');
  assert.equal(scoreClass(0), 'f-ok');
  assert.equal(clampPct(140), 100);
  assert.equal(clampPct(-5), 0);
  assert.equal(clampPct('x'), 0);
  assert.equal(clampPct(42), 42);
});

test('bytesSeries makes out and in series with epoch times, and survives no data', () => {
  const s = bytesSeries({ span_secs: 3600, points: [{ t: '2026-12-15T10:00:00Z', bytes_out: 5, bytes_in: 9 }, { t: '2026-12-15T11:00:00Z', bytes_out: '7', bytes_in: null }] });
  assert.deepEqual(s.map((x) => x.name), ['bytes out', 'bytes in']);
  assert.deepEqual(s[0].points, [{ t: Date.parse('2026-12-15T10:00:00Z'), v: 5 }, { t: Date.parse('2026-12-15T11:00:00Z'), v: 7 }]);
  assert.deepEqual(s[1].points.map((p) => p.v), [9, 0]);
  assert.deepEqual(bytesSeries(undefined).map((x) => x.points), [[], []]);
});

test('barItems maps a list to label and value', () => {
  assert.deepEqual(barItems([{ protocol: 'tls', conns: 4 }, { protocol: 'dns', conns: '2' }], 'protocol', 'conns'), [{ label: 'tls', value: 4 }, { label: 'dns', value: 2 }]);
  assert.deepEqual(barItems(undefined, 'a', 'b'), []);
});

test('every kind the contract names has fields, and each field is [label, key]', () => {
  for (const k of ['ndr.dns', 'zeek.dns', 'suricata.dns', 'ndr.http', 'ndr.tls', 'ndr.ssh', 'ndr.dhcp', 'ndr.conn', 'ndr.flow', 'zeek.conn', 'suricata.flow', 'suricata.alert', 'edr.network']) {
    assert.ok(KIND_FIELDS[k] && KIND_FIELDS[k].length, k);
  }
  for (const list of Object.values(KIND_FIELDS)) for (const [label, key] of list) assert.ok(label && /^[a-z_.0-9]+$/.test(key), key);
  assert.deepEqual(kindFields('something.else'), [['message', 'message']]);
  assert.deepEqual(kindFields(undefined), [['message', 'message']]);
  assert.ok(kindFields('ndr.dns').some(([, k]) => k === 'dns.question.name'));
  assert.ok(kindFields('ndr.http').some(([, k]) => k === 'url.path') && kindFields('ndr.http').some(([, k]) => k === 'http.request.method'));
  assert.ok(kindFields('ndr.tls').some(([, k]) => k === 'tls.client.ja4'));
  assert.ok(kindFields('edr.network').some(([, k]) => k === 'process.executable'));
});

test('recordFields keeps only the fields a record has', () => {
  const dns = { kind: 'ndr.dns', fields: { 'dns.question.name': 'x.example', 'dns.response_code': 'NXDOMAIN' } };
  assert.deepEqual(recordFields(dns), [['name', 'x.example'], ['rcode', 'NXDOMAIN']]);
  assert.deepEqual(recordFields({ kind: 'ndr.ssh', fields: { 'ssh.client': 'SSH-2.0-OpenSSH_9.6' } }), [['client', 'SSH-2.0-OpenSSH_9.6']]);
  assert.deepEqual(recordFields({ kind: 'zeek.dns', fields: { 'dns.question.name': 'z.example' } }), [['name', 'z.example']]);
  assert.deepEqual(recordFields({ kind: 'unknown.kind', message: 'hello' }), [['message', 'hello']]);
  assert.deepEqual(recordFields({ kind: 'ndr.dns', fields: {} }), []);
  assert.deepEqual(recordFields(null), []);
});

test('kindProtocol drops the engine prefix', () => {
  assert.equal(kindProtocol('ndr.dns'), 'dns');
  assert.equal(kindProtocol('suricata.alert'), 'alert');
  assert.equal(kindProtocol('zeek.conn'), 'conn');
  assert.equal(kindProtocol('plain'), 'plain');
  assert.equal(kindProtocol(undefined), '');
});

test('connLabel joins endpoints with ports and transport', () => {
  const ev = { src_ip: '10.0.0.5', dst_ip: '93.184.216.34', fields: { 'source.port': '51022', 'destination.port': '443', 'network.transport': 'tcp' } };
  assert.equal(connLabel(ev), '10.0.0.5:51022 -> 93.184.216.34:443 tcp');
  assert.equal(connLabel({ src_ip: '10.0.0.5', dst_ip: '10.0.0.1', fields: { 'network.transport': 'icmp' } }), '10.0.0.5 -> 10.0.0.1 icmp');
  assert.equal(connLabel({ dst_ip: '10.0.0.1', fields: { 'destination.port': '53' } }), '? -> 10.0.0.1:53');
  assert.equal(connLabel({}), '? -> ?');
});

test('connProtocol, connBytes and communityId read the network fields', () => {
  const ev = { fields: { 'network.protocol': 'tls', 'network.transport': 'tcp', 'network.bytes_out': '100', 'network.bytes_in': 250, 'network.community_id': CID } };
  assert.equal(connProtocol(ev), 'tls');
  assert.equal(connProtocol({ fields: { 'network.transport': 'udp' } }), 'udp');
  assert.equal(connProtocol({}), '-');
  assert.equal(connBytes(ev), 350);
  assert.equal(connBytes({ fields: { 'network.bytes_out': 'x' } }), 0);
  assert.equal(communityId(ev), CID);
  assert.equal(communityId({}), '');
});

test('assetName prefers hostname, then address, then MAC', () => {
  assert.equal(assetName({ hostname: 'nas', ip: '10.0.0.2', mac: 'aa' }), 'nas');
  assert.equal(assetName({ ip: '10.0.0.2', mac: 'aa' }), '10.0.0.2');
  assert.equal(assetName({ ips: ['10.0.0.3'], mac: 'aa' }), '10.0.0.3');
  assert.equal(assetName({ mac: 'aa:bb' }), 'aa:bb');
  assert.equal(assetName({}), 'unknown asset');
  assert.equal(assetName(null), 'unknown asset');
});

test('flow and asset links survive a round trip through the hash', () => {
  const h = flowHref(CID);
  assert.ok(!h.slice(2).includes('/' + CID.slice(2, 4)) && !/[+=]/.test(h));
  assert.deepEqual(parseHash(h).parts, ['network', 'flow', CID]);
  assert.deepEqual(parseHash(assetHref('b8:27:eb:44:55:66')).parts, ['network', 'asset', 'b8:27:eb:44:55:66']);
  assert.deepEqual(parseHash(assetHref('ip:10.0.0.9')).parts, ['network', 'asset', 'ip:10.0.0.9']);
});

test('pcapHref encodes the id and spans the records with a minute of slack', () => {
  const evs = [{ time: '2026-12-15T10:00:00Z' }, { time: '2026-12-15T10:05:00Z' }, { time: 'junk' }];
  const u = new URL('http://x' + pcapHref(CID, evs));
  assert.equal(u.pathname, '/api/network/pcap');
  assert.equal(u.searchParams.get('id'), CID);
  assert.equal(u.searchParams.get('from'), '2026-12-15T09:59:00.000Z');
  assert.equal(u.searchParams.get('to'), '2026-12-15T10:06:00.000Z');
  assert.ok(!pcapHref(CID, evs).includes(CID));
  const bare = new URL('http://x' + pcapHref(CID, []));
  assert.equal(bare.searchParams.get('from'), null);
});

test('only analysts and above may upload', () => {
  assert.equal(canUpload({ role: 'admin' }), true);
  assert.equal(canUpload({ role: 'analyst' }), true);
  assert.equal(canUpload({ role: 'viewer' }), false);
  assert.equal(canUpload(null), false);
});

test('tabsHTML marks the active view and links every view', () => {
  const h = tabsHTML('beacons');
  assert.equal((h.match(/<a /g) || []).length, 6);
  assert.match(h, /<a href="#\/network\/beacons" class="on" aria-current="page">Beacons<\/a>/);
  assert.equal((h.match(/class="on"/g) || []).length, 1);
  for (const href of ['#/network', '#/network/assets', '#/network/findings', '#/network/map', '#/network/upload']) assert.ok(h.includes(`href="${href}"`), href);
  assert.equal((tabsHTML(null).match(/class="on"/g) || []).length, 0);
});

test('scoreBar fills in proportion, colors by range and clamps', () => {
  assert.match(scoreBar(94), /class="f-bad" style="width:94%"/);
  assert.match(scoreBar(61), /class="f-warn" style="width:61%"/);
  assert.match(scoreBar(10), /class="f-ok" style="width:10%"/);
  assert.match(scoreBar(250), /width:100%/);
});

test('badgeList, textList and fieldsHTML escape every value', () => {
  assert.match(badgeList(['<b>x</b>']), /&lt;b&gt;x&lt;\/b&gt;/);
  assert.ok(!badgeList(['<b>x</b>']).includes('<b>x'));
  assert.match(badgeList([], 'warn'), /none/);
  assert.match(badgeList(['a'], 'violet'), /badge violet/);
  assert.match(textList(['<i>ua</i>']), /&lt;i&gt;ua/);
  assert.match(textList(undefined), /none/);
  const h = fieldsHTML({ kind: 'ndr.dns', fields: { 'dns.question.name': '<script>x</script>' } });
  assert.ok(h.includes('&lt;script&gt;') && !h.includes('<script>'));
  assert.match(fieldsHTML({ kind: 'ndr.dns', fields: {} }), /no fields/);
  assert.match(newBadge({ new: true }), /badge warn/);
  assert.equal(newBadge({ new: false }), '');
});

test('pcapStep follows the pcap command from queued to a download link or a plain failure', async () => {
  const { pcapStep, PCAP_POLL_MS, PCAP_WAIT_MS } = await import('../../ui/network-lib.js');
  assert.ok(PCAP_POLL_MS >= 1000 && PCAP_WAIT_MS > PCAP_POLL_MS);
  assert.equal(pcapStep(null).step, 'wait');
  assert.match(pcapStep({ state: 'queued' }).text, /heartbeat/);
  assert.equal(pcapStep({ state: 'sent' }).step, 'wait');
  const d = pcapStep({ id: 'a/b', state: 'done', file: { sha256: 'c', size: 1 } });
  assert.equal(d.step, 'download');
  assert.equal(d.href, '/api/network/pcap?command=a%2Fb');
  assert.equal(pcapStep({ state: 'done', file: null }).step, 'failed');
  const f = pcapStep({ state: 'failed', output: { error: 'the packet ring holds no packets of 1:x in that time' } });
  assert.equal(f.step, 'failed');
  assert.match(f.text, /ring holds no packets/);
  assert.match(pcapStep({ state: 'expired' }).text, /expired/);
});

test('the incident card lists joined flows with links and storyline roots, and nothing when there is no join', async () => {
  const { xdrCardHTML } = await import('../../ui/pages/incidents.js');
  assert.equal(xdrCardHTML(null), '');
  assert.equal(xdrCardHTML({ keys: [], flows: [], storylines: [] }), '');
  const h = xdrCardHTML({
    keys: [], truncated: true,
    flows: [{ community_id: CID, time: '2026-12-15T10:00:00Z', sensor: 'sensor1', src_ip: '10.0.0.5', src_port: '50000', dst_ip: '203.0.113.7', dst_port: '443', transport: 'tcp', protocol: 'tls' }, { community_id: '1:gone' }],
    storylines: [{ root: 'e-nginx', host: 'web1', name: 'nginx', command_line: '<b>nginx</b>' }],
  });
  assert.ok(h.includes(`href="${flowHref(CID)}"`));
  assert.ok(h.includes('10.0.0.5:50000 -&gt; 203.0.113.7:443 tcp'));
  assert.match(h, /no connection record in retention/);
  assert.ok(h.includes('href="#/endpoints/tree/e-nginx"'));
  assert.ok(h.includes('&lt;b&gt;nginx') && !h.includes('<b>nginx'));
  assert.match(h, /More flows join/);
});

test('beaconServer tells a confirmed name from a claimed one and escapes both', () => {
  assert.equal(beaconServer({ server_name: 'api.example', claimed_names: [] }), 'api.example');
  assert.match(beaconServer({ server_name: null, claimed_names: ['a.example', '<b>'] }), /class="faint">a\.example, &lt;b&gt; \(unconfirmed\)</);
  assert.match(beaconServer({}), />-</);
});
