import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VIEWS, parseConditions, formatConditions, actionFrom, actionText, fmtSecs, pct, filterDryText,
  suppressionDryText, edgeFrom, filterBody, suppressionBody, contentKey,
  scopeText, progressText, modeText, guardText, eligibilityLabel,
} from '../../ui/noise-lib.js';
import { createMock } from './mock-server.mjs';
import { findChrome, launch, visit, evalJs, signIn } from './browser-lib.mjs';

test('the Noise page has its seven views', () => {
  assert.deepEqual(VIEWS.map(([id]) => id), ['insight', 'filters', 'suppressions', 'baseline', 'known-good', 'edge', 'changes']);
});

test('baseline scopes, progress, modes and guard results read in words', () => {
  assert.equal(scopeText({ rule_id: 'ndr.beacon', entities: ['ip:10.20.0.1', 'ip:10.20.0.255'], port: '10001', proto: 'udp' }), 'ip:10.20.0.1 ip:10.20.0.255 port 10001/udp');
  assert.equal(scopeText({ rule_id: 'new-listening-service', entities: ['host:app-2'], summary: '^x$' }), 'host:app-2 (same summary)');
  assert.equal(progressText({ hours: 9, days: 1 }, { min_hours: 24, min_days: 2 }), '9 hours on 1 day (needs 24 on 2)');
  assert.equal(modeText('auto', 'propose'), 'Internal-only groups: made automatically. Groups with a public address or a domain: proposed for approval.');
  assert.equal(modeText('auto', 'auto'), 'Internal-only groups: made automatically. Groups with a public address or a domain: made automatically.');
  assert.equal(modeText('propose', 'auto'), 'Internal-only groups: proposed for approval. Groups with a public address or a domain: proposed for approval.');
  assert.match(modeText('off', 'auto'), /^Off/);
  assert.equal(guardText(null), 'not checked yet');
  assert.equal(guardText({ passed: true, reasons: [], warnings: ['intel'] }), 'passed, with 1 check inactive');
  assert.equal(guardText({ passed: false, reasons: ['a', 'b'], warnings: [] }), 'failed: a; b');
  assert.equal(eligibilityLabel({ source: 'blocked', eligible: false }), 'never');
  assert.equal(eligibilityLabel({ source: 'override', eligible: true, opted_in: true }), 'opted in');
  assert.equal(eligibilityLabel({ source: 'override', eligible: false }), 'opted out');
  assert.equal(eligibilityLabel({ source: 'default', eligible: true }), 'eligible');
});

test('conditions parse from lines and print back the same', () => {
  const text = 'kind eq ndr.arp\nsrc_ip cidr 10.0.0.0/8, 192.168.0.0/16\n# a comment\nuser exists\nmessage startswith Listening on GnuPG';
  const { conditions, error } = parseConditions(text);
  assert.equal(error, '');
  assert.deepEqual(conditions, [
    { field: 'kind', op: 'eq', value: 'ndr.arp' },
    { field: 'src_ip', op: 'cidr', values: ['10.0.0.0/8', '192.168.0.0/16'] },
    { field: 'user', op: 'exists' },
    { field: 'message', op: 'startswith', value: 'Listening on GnuPG' },
  ]);
  assert.equal(formatConditions(conditions), 'kind eq ndr.arp\nsrc_ip cidr 10.0.0.0/8, 192.168.0.0/16\nuser exists\nmessage startswith Listening on GnuPG');
  assert.match(parseConditions('kind like x').error, /line 1: like is not one of/);
  assert.match(parseConditions('kind\n').error, /line 1: write field op value/);
  assert.match(parseConditions('host eq a\nmessage contains').error, /line 2: contains needs a value/);
});

test('actions come from the editor fields and read back in words', () => {
  assert.deepEqual(actionFrom({ type: 'aggregate', by: 'host, message', window_secs: '600' }), { type: 'aggregate', by: ['host', 'message'], window_secs: 600 });
  assert.deepEqual(actionFrom({ type: 'sample', every: '20' }), { type: 'sample', every: 20 });
  assert.deepEqual(actionFrom({ type: 'strip_fields', fields: 'debug.* http.ua' }), { type: 'strip_fields', fields: ['debug.*', 'http.ua'] });
  assert.deepEqual(actionFrom({ type: 'drop' }), { type: 'drop' });
  assert.equal(actionText({ type: 'aggregate', by: ['host', 'message'], window_secs: 900 }), 'one per host + message per 15 min');
  assert.equal(actionText({ type: 'sample', every: 10 }), 'keep 1 in 10');
  assert.equal(fmtSecs(3600), '1 h');
  assert.equal(fmtSecs(86400), '1 d');
  assert.equal(fmtSecs(45), '45 s');
  assert.equal(pct(0.5123), '51.2%');
});

test('dry-run summaries say what would happen', () => {
  assert.equal(
    filterDryText({ scanned: 100, matched: 40, dropped: 35, aggregated_into: 5, thinned: 0, protected: 2, truncated: false }),
    '40 of 100 stored events match; 35 would not be stored; 5 aggregates would be stored instead; 2 security events left alone.',
  );
  assert.match(filterDryText({ scanned: 10, matched: 1, dropped: 1, truncated: true }), /newest events only/);
  assert.equal(suppressionDryText({ scanned: 9, in_scope: 4, matched: 3, incidents: 1 }), '3 of 4 alerts of this scope (of 9 in the queue) would have been suppressed; 1 incidents held only those.');
});

test('editor values become API bodies, and bad ones say why', () => {
  const f = filterBody({ name: ' ARP ', reason: 'noise', conditions: 'kind eq ndr.arp', type: 'drop' });
  assert.equal(f.error, '');
  assert.deepEqual(f.body, { name: 'ARP', reason: 'noise', match: { query: '', conditions: [{ field: 'kind', op: 'eq', value: 'ndr.arp' }] }, action: { type: 'drop' } });
  assert.match(filterBody({ name: 'x', conditions: '' }).error, /query or at least one condition/);
  assert.match(filterBody({ name: '', query: 'kind=x' }).error, /name/);
  const s = suppressionBody({ name: 'Lab', rule: 'ndr-beacon', conditions: 'ip eq 10.0.0.5', reason: 'lab' });
  assert.deepEqual(s.body, { name: 'Lab', rule: 'ndr-beacon', tag: '', conditions: [{ field: 'ip', op: 'eq', value: '10.0.0.5' }], reason: 'lab' });
  assert.match(suppressionBody({ name: 'x', rule: 'r', conditions: '' }).error, /at least one entity/);
  assert.match(suppressionBody({ name: 'x', conditions: 'host eq a' }).error, /rule id or a tag/);
  assert.notEqual(contentKey(f.body), contentKey({ ...f.body, name: 'other' }));
});

test('the edge form splits lists and checks ports', () => {
  const { filter, error } = edgeFrom({ skip_kinds: 'ndr.arp, ndr.dhcp', ignore_hosts: '', ignore_nets: '10.9.0.0/16', ignore_ports: '5353 1900', capture_filter: ' not arp ' });
  assert.equal(error, '');
  assert.deepEqual(filter, { skip_kinds: ['ndr.arp', 'ndr.dhcp'], ignore_hosts: [], ignore_nets: ['10.9.0.0/16'], ignore_ports: [5353, 1900], capture_filter: 'not arp' });
  assert.match(edgeFrom({ ignore_ports: '70000' }).error, /70000 is not a port/);
});

// Through the mock: the routes refuse what the server refuses.
async function session(base, user = 'admin') {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user, password: 'mock' }) });
  const cookie = r.headers.get('set-cookie').split(';')[0];
  const { csrf } = await r.json();
  return async (method, path, body) => {
    const res = await fetch(base + path, { method, headers: { Cookie: cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: res.status === 204 ? null : await res.json() };
  };
}

test('the mock refuses filters on alerts, viewers cannot write, and changes are listed', async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  try {
    const call = await session(base);
    const r = await call('POST', '/api/noise/filters', { name: 'x', reason: 'y', match: { conditions: [{ field: 'kind', op: 'eq', value: 'alert' }] }, action: { type: 'drop' } });
    assert.equal(r.status, 400);
    assert.match(r.body.error, /refused/);
    assert.equal((await call('PUT', '/api/noise/edge', { skip_kinds: ['audit'] })).status, 400);
    assert.equal((await call('POST', '/api/noise/known-good', { kind: 'host', value: 'backup1' })).status, 201);
    const changes = (await call('GET', '/api/noise/changes')).body;
    assert.equal(changes[0].action, 'noise.known_good.add');
    const viewer = await session(base, 'viewer');
    assert.equal((await viewer('POST', '/api/noise/suppressions', { name: 'x', rule: 'r', conditions: [{ field: 'host', op: 'eq', value: 'a' }] })).status, 403);
    assert.equal((await viewer('GET', '/api/noise/insight?window=7d')).status, 200);
  } finally {
    await mock.close();
  }
});

test('the mock baseline routes approve, revoke, forget and refuse what the server refuses', async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  try {
    const call = await session(base);
    const v = (await call('GET', '/api/noise/baseline')).body;
    assert.equal(v.intel.active, false);
    const proposed = v.candidates.find((g) => g.status === 'proposed');
    assert.equal((await call('POST', `/api/noise/baseline/${proposed.id}/approve`, {})).body.status, 'active');
    assert.equal((await call('POST', `/api/noise/baseline/${proposed.id}/approve`, {})).status, 400);
    assert.equal((await call('DELETE', `/api/noise/baseline/${proposed.id}`)).status, 400, 'an active one is revoked first');
    assert.equal((await call('POST', `/api/noise/baseline/${proposed.id}/revoke`, { reason: 'test' })).body.group.status, 'revoked');
    assert.equal((await call('DELETE', `/api/noise/baseline/${proposed.id}`)).status, 204);
    assert.equal((await call('PUT', '/api/noise/baseline/rules/intel.retrohunt', { eligible: true })).status, 400);
    assert.equal((await call('PUT', '/api/noise/baseline/rules/sigma-0a1b', { eligible: true })).body.opted_in, true);
    const entry = (await call('GET', '/api/noise/suppressions')).body.suppressions.find((x) => x.origin === 'baseline');
    assert.equal((await call('PATCH', `/api/noise/suppressions/${entry.id}`, { enabled: false })).status, 409);
    const viewer = await session(base, 'viewer');
    assert.equal((await viewer('POST', '/api/noise/baseline/run', {})).status, 403);
    assert.equal((await viewer('GET', '/api/noise/baseline')).status, 200);
  } finally {
    await mock.close();
  }
});

const chrome = findChrome();

test('a new filter can only be saved after a dry run of what is in the editor', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const settle = 'new Promise((r) => setTimeout(r, 400))';
  const saveDisabled = 'document.querySelector("dialog[open] [data-save]").disabled';
  try {
    await signIn(b, base);
    // From the insight view, a noisy kind's Create filter opens a prefilled editor.
    await visit(b, `${base}/index.html#/noise`);
    await evalJs(b, `document.querySelector('[data-mkfilter]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelector("dialog[open] #f-conds").value'), 'kind eq ndr.arp');
    assert.equal(await evalJs(b, saveDisabled), true, 'Save is off before a dry run');
    await evalJs(b, `const d = document.querySelector('dialog[open]'); d.querySelector('#f-reason').value = 'ARP chatter'; d.querySelector('#f-reason').dispatchEvent(new Event('input', { bubbles: true })); d.querySelector('[data-dry]').click(); ${settle}`);
    assert.match(await evalJs(b, 'document.querySelector("dialog[open] #f-dry").innerText'), /of 48210 stored events match/);
    assert.equal(await evalJs(b, saveDisabled), false, 'Save is on after the dry run');
    // Any change needs a new dry run.
    await evalJs(b, `const i = document.querySelector('dialog[open] #f-name'); i.value = 'ARP, changed'; i.dispatchEvent(new Event('input', { bubbles: true })); ${settle}`);
    assert.equal(await evalJs(b, saveDisabled), true, 'Save is off again after an edit');
    await evalJs(b, `document.querySelector('dialog[open] [data-dry]').click(); ${settle}`);
    await evalJs(b, `document.querySelector('dialog[open] [data-save]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 0);
    assert.match(await evalJs(b, 'location.hash'), /#\/noise\/filters/);
    assert.match(await evalJs(b, 'document.querySelector("#view").innerText'), /ARP, changed/);
  } finally {
    await b.close();
    await mock.close();
  }
});

test('the Baseline view warns when intel screening is off, and approves and revokes entries', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  const settle = 'new Promise((r) => setTimeout(r, 400))';
  const text = 'document.querySelector("#view").innerText';
  try {
    await signIn(b, base);
    await visit(b, `${base}/index.html#/noise/baseline`);
    assert.deepEqual(b.errors, []);
    assert.match(await evalJs(b, 'document.querySelector("#bl-intel").innerText'), /Intel screening is inactive/);
    assert.match(await evalJs(b, text), /Internal-only groups: made automatically/);
    assert.match(await evalJs(b, text), /ndr-ssh-nonstandard-port/);
    assert.match(await evalJs(b, text), /port 2222\/tcp/);
    assert.match(await evalJs(b, text), /refused by the guard: ip:203\.0\.113\.66 matches/);
    // Approving the proposal moves it to the active entries.
    const activeRows = 'document.querySelectorAll("[data-blrevoke]").length';
    const before = await evalJs(b, activeRows);
    await evalJs(b, `document.querySelector('[data-blapprove]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("[data-blapprove]").length'), 0);
    assert.equal(await evalJs(b, activeRows), before, 'the Decline button became a Revoke button');
    // Revoking an entry asks first, then lists it as revoked.
    await evalJs(b, `document.querySelector('button.danger[data-blrevoke]').click(); ${settle}`);
    assert.equal(await evalJs(b, 'document.querySelectorAll("dialog[open]").length'), 1);
    await evalJs(b, `document.querySelector('dialog[open] [data-yes]').click(); ${settle}`);
    assert.match(await evalJs(b, text), /revoked by admin/);
    // The eligibility table offers no switch for rules that are never baselined.
    assert.equal(await evalJs(b, 'document.querySelector(\'[data-blrule="intel.retrohunt"]\')'), null);
    assert.deepEqual(b.errors, []);
  } finally {
    await b.close();
    await mock.close();
  }
});
