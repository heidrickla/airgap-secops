// Email alerting in the console: the mute banner on every page, and the
// Notifications page's form builders.
import test from 'node:test';
import assert from 'node:assert/strict';
import { muteBannerHTML, leftText } from '../../ui/notify-banner.js';
import { splitList, settingsFromForm, muteFromForm } from '../../ui/pages/notifications.js';
import { createMock } from './mock-server.mjs';
import { findChrome, launch, visit, evalJs, signIn } from './browser-lib.mjs';

const NOW = Date.parse('2026-12-15T12:00:00Z');
const mute = (over = {}) => ({ id: 'm1', created: '2026-12-15T11:50:00Z', created_by: 'admin', reason: 'testing <canary> rules', scope_text: 'hosts lab1', expires: '2026-12-15T12:45:00Z', ended: null, ended_by: null, send_to: null, summary: true, held: 2, active: true, ...over });

test('the banner shows scope, reason, who and when it ends, escaped, with End now for admins only', () => {
  const h = muteBannerHTML([mute()], { role: 'admin' }, NOW);
  assert.match(h, /Email alerting muted: hosts lab1/);
  assert.match(h, /testing &lt;canary&gt; rules/);
  assert.match(h, /Set by admin; ends 2026-12-15 12:45:00 UTC \(in 45 min\)/);
  assert.match(h, /2 held so far/);
  assert.match(h, /data-end-mute="m1"/);
  assert.ok(!muteBannerHTML([mute()], { role: 'viewer' }, NOW).includes('data-end-mute'));
  assert.match(muteBannerHTML([mute({ send_to: 'admin@example.org' })], { role: 'admin' }, NOW), /mail goes to admin@example\.org only/);
});

test('no banner without an active, unexpired mute', () => {
  assert.equal(muteBannerHTML([], { role: 'admin' }, NOW), '');
  assert.equal(muteBannerHTML([mute({ active: false })], { role: 'admin' }, NOW), '');
  assert.equal(muteBannerHTML([mute({ expires: '2026-12-15T11:59:00Z' })], { role: 'admin' }, NOW), '');
  assert.equal(leftText('2026-12-15T15:05:00Z', NOW), '3 h 05 min');
});

test('the forms build the documented request bodies', () => {
  assert.deepEqual(splitList('a@x.org, b@x.org\n\n c@x.org '), ['a@x.org', 'b@x.org', 'c@x.org']);
  const m = new FormData();
  for (const [k, v] of [['reason', ' testing '], ['minutes', '30'], ['hosts', 'lab1, lab2'], ['rules', ''], ['tags', ''], ['entities', 'ip:10.0.20.*'], ['summary', 'on']]) m.set(k, v);
  assert.deepEqual(muteFromForm(m), { reason: 'testing', minutes: 30, scope: { hosts: ['lab1', 'lab2'], rules: [], tags: [], entities: ['ip:10.0.20.*'] }, send_to_me: false, summary: true });

  const base = {
    recipients: [], critical_recipients: [],
    policy: { incident_min_severity: 'high', incident_risk_threshold: 100, alert_min_severity: 'critical', intel_min_score: 80, rule_overrides: {} },
    guards: { window_seconds: 60, critical_window_seconds: 10, update_minutes: 15, hourly_cap: 20, per_recipient_hourly: 30, rule_cooldown_minutes: 10, entity_cooldown_minutes: 10, storm_threshold: 20, storm_window_minutes: 5, storm_interval_minutes: 15, storm_end_below: 5, dedupe_minutes: 1440, summary_top_groups: 5, text_cap: 300 },
    quiet_hours: { enabled: false, start: '22:00', end: '07:00', utc_offset_minutes: 0 },
  };
  const d = new FormData();
  for (const [k, v] of [['recipients', 'alice@example.org\noncall@example.org'], ['critical_recipients', ''], ['incident_min_severity', 'critical'], ['incident_risk_threshold', '150'], ['alert_min_severity', 'critical'],
    ['deception', 'on'], ['deception_rules', 'edr-canary-touched'], ['deception_tags', ''], ['ransomware_rules', '*ransom*'], ['intel_rules', ''], ['intel_min_score', '90'], ['endpoint_rules', ''], ['containment', 'on'],
    ['rule_overrides', 'ssh-bruteforce: none\nbad line\nedr-x=email'], ['hourly_cap', '5'], ['quiet_start', '23:00'], ['quiet_end', '06:00'], ['quiet_offset', '60']]) d.set(k, v);
  const s = settingsFromForm(d, base);
  assert.deepEqual(s.recipients, ['alice@example.org', 'oncall@example.org']);
  assert.equal(s.policy.incident_min_severity, 'critical');
  assert.equal(s.policy.incident_risk_threshold, 150);
  assert.equal(s.policy.deception, true);
  assert.equal(s.policy.ransomware, false);
  assert.deepEqual(s.policy.rule_overrides, { 'ssh-bruteforce': 'none', 'edr-x': 'email' });
  assert.equal(s.guards.hourly_cap, 5);
  assert.equal(s.guards.window_seconds, 60, 'a field not on the form keeps its value');
  assert.deepEqual(s.quiet_hours, { enabled: false, start: '23:00', end: '06:00', utc_offset_minutes: 60 });
});

const chrome = findChrome();

test('while a mute is active every page shows the banner, and End now clears it', { skip: chrome ? false : 'no chrome installed', timeout: 120000 }, async () => {
  const mock = createMock();
  const base = await mock.listen(0);
  const b = await launch(chrome, mock);
  try {
    await signIn(b, base);
    for (const hash of ['#/overview', '#/incidents', '#/notifications']) {
      await visit(b, `${base}/index.html${hash}`);
      const t = await evalJs(b, 'document.querySelector("#mutebar").innerText');
      assert.match(t, /Email alerting muted: hosts lab1/, hash);
      assert.match(t, /testing the canary rules on lab1\. Set by admin; ends/, hash);
    }
    assert.match(await evalJs(b, 'document.querySelector("#view").innerText'), /delivery log[\s\S]*muted \(testing the canary rules on lab1, by admin\)/i);
    await evalJs(b, 'document.querySelector("#mutebar [data-end-mute]").click(); new Promise((r) => setTimeout(r, 600))');
    assert.equal(await evalJs(b, 'document.querySelector("#mutebar").innerText.trim()'), '');
    assert.equal(b.errors.length, 0, b.errors.join('\n'));
    assert.equal(mock.state.notify.mutes[0].ended_by, 'admin');
    assert.ok(mock.state.audit.some((a) => a.action === 'notify.mute.end'));
  } finally {
    await b.close();
    await mock.close();
  }
});
