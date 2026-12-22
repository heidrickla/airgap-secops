// Network containment in the UI: the shared helpers, the Containment page's rows, the mock's
// safety rules, and in headless Chrome the Contain and Blackhole dialogs from an alert through to
// Release now.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMock } from './mock-server.mjs';
import { findChrome, launch, visit, evalJs, signIn } from './browser-lib.mjs';
import { durationText, timeLeftText, whereText, candidateOptions, describeContain, connectionCardBody, stateBadge, canContain, isExternalIp, blackholeTarget, blackholeTargets, peersText, describeBlackhole, actionLabel } from '../../ui/contain.js';
import { activeRows, pendingRows, pastRows, blackholeRows } from '../../ui/pages/containment.js';

const A = '0190a000-0000-7000-8000-000000000001';
const chrome = findChrome();

test('durations and time left read as words', () => {
  assert.equal(durationText(15), '15 minutes');
  assert.equal(durationText(60), '1 hour');
  assert.equal(durationText(240), '4 hours');
  assert.equal(durationText(1440), '1 day');
  assert.equal(durationText(10080), '7 days');
  assert.equal(durationText(90), '90 minutes');
  assert.equal(durationText(0), '-');
  assert.equal(timeLeftText(3600), '1h 00m left');
  assert.equal(timeLeftText(61), '2m left');
  assert.equal(timeLeftText(0), 'lifting now');
  assert.equal(timeLeftText(null), '-');
  assert.match(stateBadge('active'), /badge bad solid/);
  assert.ok(canContain('analyst') && canContain('admin') && !canContain('viewer'));
});

test('where a client is connected comes from its uplink', () => {
  assert.equal(whereText({ online: true, uplink: { kind: 'ap', name: 'U6 Pro - Office', ssid: 'Home' }, network: 'IoT' }), 'Wi-Fi via U6 Pro - Office (Home), network IoT');
  assert.equal(whereText({ online: true, wired: true, uplink: { kind: 'switch', name: 'Rack switch', port: 7 } }), 'switch Rack switch port 7');
  assert.match(whereText({ online: false, network: 'LAN', last_seen: 1 }), /^offline, network LAN, last seen/);
  assert.equal(whereText(null), 'not known to UniFi');
});

test('protected and already contained candidates cannot be chosen, and say why', () => {
  const opts = candidateOptions([
    { entity: { kind: 'ip', value: '203.0.113.7' }, client: null },
    { entity: { kind: 'host', value: 'web1' }, client: { mac: '52:54:00:12:34:56', ip: '10.0.10.21', label: 'web1', online: true, protected: false, containment: null } },
    { entity: { kind: 'ip', value: '10.0.10.61' }, client: { mac: '00:50:56:bd:00:61', ip: '10.0.10.61', label: 'soc', protected: true, reason: '00:50:56:bd:00:61 is protected: it is this airgap-secops server' } },
    { entity: { kind: 'ip', value: '10.0.20.80' }, client: { mac: '3c:28:6d:aa:bb:cc', label: 'Guest phone', containment: { state: 'pending' } } },
  ]);
  assert.equal(opts.length, 3, 'an address that is no client is left out');
  assert.equal(opts[0].disabled, false);
  assert.equal(opts[0].name, 'web1');
  assert.match(opts[1].why, /airgap-secops server/);
  assert.equal(opts[2].why, 'already waiting for approval');
  assert.match(describeContain({ label: 'web1', minutes: 60 }), /Block web1 at the UniFi gateway for 1 hour.*unblocked automatically/);
  assert.match(describeContain({ action: 'quarantine', label: 'tv', minutes: 1440 }), /quarantine network for 1 day/);
});

test('the asset card offers Contain only when it is allowed', () => {
  const client = { mac: 'b8:27:eb:44:55:66', ip: '10.0.10.40', online: true, uplink: { kind: 'ap', name: 'U6 Pro - Office' } };
  const base = { enabled: true, client, matched_by: 'mac', protected: false, open: null, containments: [] };
  assert.match(connectionCardBody(base, 'analyst', 2), /data-contain-asset/);
  assert.doesNotMatch(connectionCardBody(base, 'viewer', 2), /data-contain-asset/);
  assert.match(connectionCardBody(base, 'analyst', 0), /names an alert or incident/);
  const prot = connectionCardBody({ ...base, protected: true, reason: 'it is the gateway' }, 'admin', 2);
  assert.doesNotMatch(prot, /data-contain-asset/);
  assert.match(prot, /Cannot be contained: it is the gateway/);
  const open = connectionCardBody({ ...base, open: { id: 'x', state: 'active', action: 'block', approved_by: 'amy', seconds_left: 600 } }, 'admin', 2);
  assert.match(open, /10m left/);
  assert.doesNotMatch(open, /data-contain-asset/);
  assert.match(connectionCardBody({ enabled: false }, 'admin'), /containment is off/);
});

test('the Containment page rows carry Release now and Approve only for analysts', () => {
  const r = { id: 'c1', mac: 'aa:bb:cc:00:00:01', ip: '10.0.0.5', label: 'tv', action: 'block', state: 'active', minutes: 60, seconds_left: 1500, expires: '2026-12-15T12:00:00Z', requested_by: 'playbook:x', approved_by: 'amy', reason: 'beacon', incident_id: 'i1' };
  const row = activeRows([r], true)[0];
  assert.match(row[2], /25m left/);
  assert.match(row[5], /data-release="c1"/);
  assert.equal(activeRows([r], false)[0][5], '');
  assert.match(pendingRows([{ ...r, state: 'pending' }], true)[0][6], /data-approve="c1".*data-reject="c1"/);
  assert.match(pastRows([{ ...r, state: 'released', ended: '2026-12-15T11:00:00Z', ended_by: 'amy', end_reason: 'fine' }])[0][2], /released/);
});

test('the mock keeps the API safety rules: an alert or incident, protection, one at a time', async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  try {
    const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'analyst', password: 'mock' }) });
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const call = async (method, p, body) => {
      const r = await fetch(base + p, { method, headers: { cookie, 'x-csrf-token': 'csrf-analyst', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, body: await r.json().catch(() => null) };
    };
    assert.equal((await call('POST', '/api/contain', { mac: '52:54:00:12:34:56' })).status, 400);
    const prot = await call('POST', '/api/contain', { ip: '10.0.10.61', alert_id: A });
    assert.equal(prot.status, 409);
    assert.match(prot.body.error, /airgap-secops server/);
    const ok = await call('POST', '/api/contain', { mac: '52:54:00:12:34:56', alert_id: A, minutes: 240 });
    assert.equal(ok.status, 201);
    assert.equal(ok.body.incident_id, '0190a000-0000-7000-8000-000000000101');
    assert.ok(ok.body.seconds_left >= 14399 && ok.body.seconds_left <= 14400, String(ok.body.seconds_left));
    assert.equal((await call('POST', '/api/contain', { mac: '52:54:00:12:34:56', alert_id: A })).status, 409);
    const rel = await call('POST', `/api/contain/${ok.body.id}/release`, {});
    assert.equal(rel.body.state, 'released');
    assert.equal((await call('POST', `/api/contain/${ok.body.id}/release`, {})).status, 409);
    const cands = (await call('GET', '/api/contain/candidates?alert=' + A)).body.candidates;
    assert.deepEqual(cands.map((c) => [c.entity.value, c.client && c.client.mac]), [['203.0.113.7', null], ['web1', '52:54:00:12:34:56']]);
  } finally {
    await mock.close();
  }
});

test('Contain from an alert, then Release now on the Containment page', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const settle = 'new Promise((r) => setTimeout(r, 500))';
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/alerts/${A}`);
    await evalJs(b, `document.querySelector('#contain').click(); ${settle}`);
    const dlg = await evalJs(b, 'document.querySelector("dialog[open]").innerText');
    assert.match(dlg, /web1/);
    assert.match(dlg, /Block web1 at the UniFi gateway for 1 hour/);
    await evalJs(b, `const s = document.querySelector('dialog[open] #cc-min'); s.value = '240'; s.dispatchEvent(new Event('change', { bubbles: true })); ${settle}`);
    assert.match(await evalJs(b, 'document.querySelector("#cc-say").textContent'), /for 4 hours/);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0);
    assert.match(await evalJs(b, 'document.querySelector(".toast").textContent'), /Blocked web1 for 4 hours/);

    await visit(b, `${base}/index.html#/containment`);
    const text = await evalJs(b, 'document.querySelector("#view").innerText');
    assert.match(text, /Waiting for approval/i);
    assert.match(text, /Guest phone/);
    assert.match(text, /3h 59m left|4h 00m left/);
    const n = await evalJs(b, 'document.querySelectorAll("[data-release]").length');
    assert.equal(n, 2, 'the playbook block and this one');
    await evalJs(b, `[...document.querySelectorAll('[data-release]')].at(-1).click(); ${settle}`);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-release]").length'), n - 1);

    // The asset page shows where the device is connected and offers Contain.
    await visit(b, `${base}/index.html#/network/asset/${encodeURIComponent('b8:27:eb:44:55:66')}`);
    const card = await evalJs(b, 'document.querySelector("#unifi").innerText');
    assert.match(card, /Wi-Fi via U6 Pro - Office/);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-contain-asset]").length'), 1);
  } finally {
    await b.close();
    await mock.close();
  }
});

test('Blackhole is offered for outside addresses and domains only', () => {
  for (const ip of ['203.0.113.7', '8.8.8.8', '2001:db8:5::7', '172.32.0.1']) assert.ok(isExternalIp(ip), ip);
  for (const ip of ['10.1.2.3', '172.16.0.1', '192.168.1.1', '100.64.0.1', '127.0.0.1', '169.254.1.1', '224.0.0.251', 'fd00::1', 'fe80::1', 'ff02::1', '::1', 'web1', '']) assert.ok(!isExternalIp(ip), ip);
  assert.equal(blackholeTarget({ kind: 'ip', value: '203.0.113.7' }), '203.0.113.7');
  assert.equal(blackholeTarget('ip:10.0.10.21'), '');
  assert.equal(blackholeTarget('domain:bad.example'), 'bad.example');
  assert.equal(blackholeTarget({ kind: 'cidr', value: '203.0.112.0/23' }), '203.0.112.0/23');
  assert.equal(blackholeTarget({ kind: 'host', value: 'web1' }), '');
  assert.deepEqual(blackholeTargets([{ kind: 'ip', value: '203.0.113.7' }, { kind: 'ip', value: '203.0.113.7' }, { kind: 'user', value: 'root' }, { kind: 'ip', value: '10.0.0.1' }]), ['203.0.113.7']);
  assert.equal(peersText({ hosts: 12 }), '12 internal hosts talked to this address in the last 24 hours.');
  assert.equal(peersText({ hosts: 1 }, true), '1 internal host talked to these addresses in the last 24 hours.');
  assert.match(peersText({ hosts: 0 }), /^No internal host/);
  assert.match(peersText(null), /not known/);
  assert.match(describeBlackhole({ target: '203.0.113.7', minutes: 240 }), /203\.0\.113\.7 at the UniFi gateway for 4 hours, both ways/);
  assert.match(describeBlackhole({ domain: 'bad.example', addresses: ['203.0.113.7'], minutes: 60 }), /bad\.example \(203\.0\.113\.7, as it resolves now\)/);
  assert.equal(actionLabel('blackhole'), 'Blackhole');
});

test('the Blackholed rows show time left, who talked to it and Release now', () => {
  const r = { id: 'b1', mac: '', label: 'bad.example', target: 'bad.example', domain: 'bad.example', addresses: ['203.0.113.7', '2001:db8:5::7'], wide: false, peers: 12, action: 'blackhole', state: 'active', minutes: 60, seconds_left: 1500, expires: '2026-12-15T12:00:00Z', requested_by: 'amy', approved_by: 'amy', reason: 'C2' };
  const row = blackholeRows([r], true)[0];
  assert.match(row[0], /bad\.example/);
  assert.match(row[0], /2001:db8:5::7/);
  assert.match(row[1], /25m left/);
  assert.match(row[2], /12 internal hosts/);
  assert.match(row[5], /data-release="b1" data-hole="1"/);
  assert.equal(blackholeRows([r], false)[0][5], '');
  assert.match(blackholeRows([{ ...r, wide: true, domain: null, target: '203.0.112.0/23' }], true)[0][0], /badge warn">wide/);
});

test('the mock keeps the blackhole rules: protected ranges, the wide flag, domains', async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  try {
    const login = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: 'analyst', password: 'mock' }) });
    const cookie = login.headers.get('set-cookie').split(';')[0];
    const call = async (method, p, body) => {
      const r = await fetch(base + p, { method, headers: { cookie, 'x-csrf-token': 'csrf-analyst', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
      return { status: r.status, body: await r.json().catch(() => null) };
    };
    for (const [t, why] of [['10.0.10.21', /RFC 1918/], ['104.16.1.1', /Cloudflare/], ['198.51.100.2', /WAN/]]) {
      const r = await call('POST', '/api/contain', { action: 'blackhole', target: t, alert_id: A });
      assert.equal(r.status, 409, t);
      assert.match(r.body.error, why);
    }
    assert.equal((await call('POST', '/api/contain', { action: 'blackhole', target: '203.0.113.7' })).status, 400);
    const wide = await call('POST', '/api/contain', { action: 'blackhole', target: '203.0.112.0/23', alert_id: A });
    assert.equal(wide.status, 409);
    assert.match(wide.body.error, /wide flag/);
    assert.equal((await call('POST', '/api/contain', { action: 'blackhole', target: '203.0.112.0/23', wide: true, alert_id: A })).status, 201);
    const chk = (await call('GET', '/api/contain/blackhole/check?target=bad.example')).body;
    assert.deepEqual(chk.addresses, ['203.0.113.7', '2001:db8:5::7']);
    assert.equal(chk.peers.hosts, 12);
    const dom = await call('POST', '/api/contain', { action: 'blackhole', target: 'bad.example', alert_id: A });
    assert.equal(dom.status, 201);
    assert.equal(dom.body.domain, 'bad.example');
    assert.equal((await call('POST', '/api/contain', { action: 'blackhole', target: '203.0.113.7', alert_id: A })).status, 409, 'bad.example covers it');
    assert.equal((await call('GET', '/api/contain/blackhole/check?target=nothing.example')).status, 400);
  } finally {
    await mock.close();
  }
});

test('Blackhole from an alert, then Release now on the Containment page', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const settle = 'new Promise((r) => setTimeout(r, 500))';
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/alerts/${A}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-blackhole]").length'), 1, 'one outside address on this alert');
    await evalJs(b, `document.querySelector('[data-blackhole="203.0.113.7"]').click(); ${settle}`);
    const dlg = await evalJs(b, 'document.querySelector("dialog[open]").innerText');
    assert.match(dlg, /blackhole 203\.0\.113\.7/i);
    assert.match(dlg, /12 internal hosts talked to this address in the last 24 hours/);
    assert.match(await evalJs(b, 'document.querySelector("#bh-say").textContent'), /for 1 hour, both ways/);
    await evalJs(b, `document.querySelector('dialog[open] #bh-why').value = 'C2 traffic'; document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0);
    assert.match(await evalJs(b, 'document.querySelector(".toast").textContent'), /Blackholed 203\.0\.113\.7 for 1 hour/);

    // A wide network needs the box ticked, with a warning.
    await evalJs(b, `import('./contain.js').then((m) => { m.blackholeDialog({ target: '203.0.112.0/23', alertId: '${A}' }); }); ${settle}`);
    assert.match(await evalJs(b, 'document.querySelector("dialog[open]").innerText'), /wider than \/24/i);
    assert.equal(await evalJs(b, 'document.querySelector("dialog[open] [data-yes]").disabled'), true);
    await evalJs(b, `const w = document.querySelector('dialog[open] #bh-wide'); w.checked = true; w.dispatchEvent(new Event('change', { bubbles: true })); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelector("dialog[open] [data-yes]").disabled'), false);
    await evalJs(b, `document.querySelector('dialog[open] [data-no]').click(); ${settle}`);
    // A protected address is explained, with nothing to confirm.
    await evalJs(b, `import('./contain.js').then((m) => { m.blackholeDialog({ target: '104.16.1.1', alertId: '${A}' }); }); ${settle}`);
    assert.match(await evalJs(b, 'document.querySelector("dialog[open]").innerText'), /Cannot be blackholed: .*Cloudflare/i);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open] [data-yes]").length'), 0);
    await evalJs(b, `document.querySelector('dialog[open] [data-no]').click(); ${settle}`);

    await visit(b, `${base}/index.html#/containment`);
    const text = await evalJs(b, 'document.querySelector("#view").innerText');
    assert.match(text, /Blackholed/i);
    assert.match(text, /203\.0\.113\.7/);
    assert.match(text, /12 internal hosts/);
    assert.match(text, /59m left|1h 00m left/);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-hole]").length'), 1);
    await evalJs(b, `document.querySelector('[data-hole]').click(); ${settle}`);
    assert.match(await evalJs(b, 'document.querySelector("dialog[open]").innerText'), /Lift this blackhole now/i);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-hole]").length'), 0);
    assert.match(await evalJs(b, 'document.querySelector("#view").innerText'), /No outside address is blackholed/);
  } finally {
    await b.close();
    await mock.close();
  }
});
