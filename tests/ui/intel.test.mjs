import test from 'node:test';
import assert from 'node:assert/strict';
import * as L from '../../ui/intel-lib.js';
import { evidenceTable, scoreCell, sourceBadges, nodeLinks, tagBadges } from '../../ui/intel/common.js';

const NOW = Date.parse('2026-12-15T12:00:00Z');

test('roleAtLeast orders viewer, analyst and admin and refuses unknown roles', () => {
  assert.ok(L.roleAtLeast('admin', 'analyst') && L.roleAtLeast('analyst', 'analyst') && L.roleAtLeast('admin', 'admin'));
  assert.ok(!L.roleAtLeast('viewer', 'analyst') && !L.roleAtLeast('analyst', 'admin'));
  assert.ok(!L.roleAtLeast('root', 'viewer') && !L.roleAtLeast(undefined, 'viewer'));
});

test('evidence total sums points and rows sort by size of effect with signed text', () => {
  const ev = [{ rule: 'recently-seen', points: 5, detail: 'a' }, { rule: 'source-reliability', points: 40, detail: 'b' }, { rule: 'sighting-false-positive', points: -25, detail: 'c' }, { rule: 'corroboration', points: 8 }];
  assert.equal(L.evidenceTotal(ev), 28);
  assert.equal(L.evidenceTotal(undefined), 0);
  assert.deepEqual(L.evidenceRows(ev).map((r) => r.rule), ['source-reliability', 'sighting-false-positive', 'corroboration', 'recently-seen']);
  assert.deepEqual(L.evidenceRows(ev).map((r) => r.text), ['+40', '-25', '+8', '+5']);
  assert.equal(L.fmtPoints(0), '0');
});

test('score class and label follow the thresholds', () => {
  assert.deepEqual([99, 70, 69, 40, 39, 20, 19, 0].map(L.scoreClass), ['bad', 'bad', 'warn', 'warn', 'working', 'working', 'unk', 'unk']);
  assert.deepEqual([80, 50, 25, 5].map(L.scoreLabel), ['high', 'medium', 'low', 'minimal']);
  assert.equal(L.scoreClass('x'), 'unk');
});

test('status label names the warninglist reason and unknown statuses stay readable', () => {
  assert.equal(L.statusLabel('active'), 'active');
  assert.equal(L.statusLabel('below_floor'), 'below floor');
  assert.equal(L.statusLabel('warninglisted', { list: 'Public DNS resolvers', entry: '8.8.8.8' }), 'warninglisted (Public DNS resolvers: 8.8.8.8)');
  assert.equal(L.statusLabel('warninglisted', null), 'warninglisted');
  assert.equal(L.statusLabel('on_hold'), 'on hold');
  assert.deepEqual(['active', 'warninglisted', 'expired', 'below_floor', 'x'].map(L.statusClass), ['ok', 'violet', 'unk', 'unk', 'unk']);
});

test('reliability, sightings and verdict text', () => {
  assert.equal(L.reliabilityLabel('B'), 'B (usually reliable)');
  assert.equal(L.reliabilityLabel(undefined), '-');
  assert.equal(L.sightingsText({ total: 5, true_positive: 2, false_positive: 1 }), '5 (2 true, 1 false)');
  assert.equal(L.sightingsText({ total: 0 }), '0');
  assert.deepEqual(['true_positive', 'false_positive', '', 'unmarked'].map(L.verdictLabel), ['true positive', 'false positive', 'unmarked', 'unmarked']);
  assert.equal(L.indicatorRef({ type: 'ip', value: '203.0.113.7' }), 'ip:203.0.113.7');
});

test('matrix cell class tells used and covered, used only, covered only and neither apart', () => {
  assert.equal(L.matrixCellClass(2, true), 'uc-both');
  assert.equal(L.matrixCellClass(1, false), 'uc-gap');
  assert.equal(L.matrixCellClass(0, true), 'uc-cov');
  assert.equal(L.matrixCellClass(0, false), 'uc-none');
  assert.equal(new Set(L.MATRIX_LEGEND.map((l) => l[0])).size, 4);
  assert.ok(L.matrixFilter('', 0, false) && L.matrixFilter('used', 1, true) && !L.matrixFilter('used', 0, true));
  assert.ok(L.matrixFilter('gap', 1, false) && !L.matrixFilter('gap', 1, true) && !L.matrixFilter('gap', 0, false));
});

test('coverage and ATT&CK stats text', () => {
  assert.equal(L.coverageText({ covered: 3, total: 5, percent: 60 }), '3 of 5 techniques covered (60%)');
  assert.equal(L.coverageText({ covered: 1, total: 3, percent: 33.3333 }), '1 of 3 techniques covered (33%)');
  assert.equal(L.coverageText({ covered: 0, total: 0, percent: 0 }), 'no techniques');
  assert.equal(L.coverageText(null), 'no techniques');
  assert.equal(L.attackStatsText({ techniques: 20, used: 5, covered: 8, used_covered: 3 }), '20 techniques, 5 used by actors or malware, 8 covered, 2 used without a rule');
});

test('hunt conditions round trip through the compact text form', () => {
  const conds = [{ field: 'src_ip', op: 'cidr', value: '203.0.113.0/24' }, { field: 'message', op: 'contains', value: 'failed password for root' }];
  const text = L.conditionsToText(conds);
  assert.equal(text, 'src_ip cidr 203.0.113.0/24\nmessage contains failed password for root');
  assert.deepEqual(L.textToConditions(text), { conditions: conds, errors: [] });
  assert.equal(L.conditionsToText(L.textToConditions(text).conditions), text);
});

test('condition text accepts symbol operators, skips comments and reports bad lines', () => {
  const r = L.textToConditions('# who\nuser = root\naction != login_success\n\nhost eq\nfoo bogus 1\nmsg ~ ^Failed\n');
  assert.deepEqual(r.conditions, [{ field: 'user', op: 'eq', value: 'root' }, { field: 'action', op: 'ne', value: 'login_success' }, { field: 'msg', op: 'regex', value: '^Failed' }]);
  assert.deepEqual(r.errors, ['line 5: expected "field op value"', 'line 6: unknown operator bogus']);
  assert.deepEqual(L.textToConditions(''), { conditions: [], errors: [] });
  assert.ok(L.HUNT_OPS.includes('cidr') && L.HUNT_OPS.length === 7);
});

test('package lines parse as name and version pairs with line numbers on errors', () => {
  assert.deepEqual(L.parsePackages('openssl 3.0.13-1\n\n# comment\nsudo\t1.9.15p5-1  # trailing\n'), { packages: [['openssl', '3.0.13-1'], ['sudo', '1.9.15p5-1']], errors: [] });
  const bad = L.parsePackages('openssl\nlibc 1 2\nok 1');
  assert.deepEqual(bad.packages, [['ok', '1']]);
  assert.deepEqual(bad.errors, ['line 1: expected "name version"', 'line 2: expected "name version"']);
});

test('list splitting', () => {
  assert.deepEqual(L.splitList('T1110, T1059  T1021\n'), ['T1110', 'T1059', 'T1021']);
  assert.deepEqual(L.splitLines(' ip:1.2.3.4 \n\n domain:a.example\n'), ['ip:1.2.3.4', 'domain:a.example']);
});

test('feed schedule text covers manual, minutes, hours, days and odd seconds', () => {
  assert.deepEqual([0, undefined, 900, 3600, 7200, 86400, 604800, 90].map(L.scheduleText), ['manual only', 'manual only', 'every 15m', 'hourly', 'every 2h', 'daily', 'every 7d', 'every 90s']);
});

test('next run text says disabled, not scheduled, due or when', () => {
  assert.equal(L.nextRunText({ enabled: false, next_run: '2026-12-15T13:00:00Z' }, NOW), 'disabled');
  assert.equal(L.nextRunText({ enabled: true, next_run: null }, NOW), 'not scheduled');
  assert.equal(L.nextRunText({ enabled: true, next_run: '2026-12-15T11:00:00Z' }, NOW), 'due');
  assert.equal(L.nextRunText({ enabled: true, next_run: '2026-12-15T14:00:00Z' }, NOW), 'in 2h');
});

test('feed status and counts', () => {
  assert.deepEqual(L.feedStatus({ last_status: 'ok' }), { label: 'ok', cls: 'ok' });
  assert.deepEqual(L.feedStatus({ last_status: 'not_modified' }), { label: 'not modified', cls: 'unk' });
  assert.deepEqual(L.feedStatus({ last_status: 'error' }), { label: 'error', cls: 'bad' });
  assert.deepEqual(L.feedStatus({}), { label: 'never run', cls: 'unk' });
  assert.equal(L.countsText({ added: 12, updated: 3, skipped: 1, objects: 0, vulns: 0 }), '12 added, 3 updated, 1 skipped');
  assert.equal(L.countsText({ added: 0, objects: 40, vulns: 7 }), '0 added, 0 updated, 0 skipped, 40 objects, 7 vulns');
  assert.equal(L.countsText(null), '-');
});

test('vulnerability hits sort exploited first, then soonest due, severity and name', () => {
  const hits = [
    { package: 'zlib', severity: 'low', kev: false },
    { package: 'openssl', severity: 'high', kev: false },
    { package: 'sudo', severity: 'medium', kev: true, kev_due: '2025-10-20' },
    { package: 'xz', severity: 'critical', kev: true, kev_due: '2024-04-22' },
    { package: 'curl', severity: 'high', kev: false },
  ];
  assert.deepEqual(L.sortVulnHits(hits).map((h) => h.package), ['xz', 'sudo', 'curl', 'openssl', 'zlib']);
  assert.deepEqual(hits.map((h) => h.package), ['zlib', 'openssl', 'sudo', 'xz', 'curl'], 'the input is not reordered');
  assert.deepEqual(L.sortVulnHits(undefined), []);
});

test('TLP badge class and label', () => {
  assert.equal(L.tlpLabel('amber+strict'), 'TLP:AMBER+STRICT');
  assert.deepEqual(['clear', 'green', 'amber', 'amber+strict', 'red', 'bogus'].map(L.tlpClass), ['unk', 'ok', 'warn', 'warn solid', 'bad solid', 'unk']);
  assert.deepEqual(L.TLP_LEVELS, ['clear', 'green', 'amber', 'amber+strict', 'red']);
});

test('markdown renders headings, lists, inline code, bold and fenced code', () => {
  const html = L.renderMarkdown('# Title\n\nSome **bold** and `code` text\nsecond line.\n\n- one\n- two\n\n1. first\n2. second\n\n```\nlet x = 1 < 2;\n```\n');
  assert.equal(html, '<h3>Title</h3><p>Some <b>bold</b> and <code>code</code> text second line.</p><ul><li>one</li><li>two</li></ul><ol><li>first</li><li>second</li></ol><pre><code>let x = 1 &lt; 2;</code></pre>');
  assert.equal(L.renderMarkdown('## Sub\n###### Deep'), '<h4>Sub</h4><h6>Deep</h6>');
  assert.equal(L.renderMarkdown(''), '');
  assert.equal(L.renderMarkdown(null), '');
});

test('markdown escapes a script tag everywhere and honours no link or image syntax', () => {
  const evil = '<script>alert(1)</script>';
  const html = L.renderMarkdown(`# ${evil}\n\n${evil} and **${evil}** and \`${evil}\`\n\n- ${evil}\n\n\`\`\`\n${evil}\n\`\`\`\n\n[click](javascript:alert(1)) ![x](http://x/y.png) <img src=x onerror=alert(1)>`);
  assert.ok(!html.includes('<script'), html);
  assert.ok(!/<img/i.test(html) && !/<a\b/i.test(html), html);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(html.includes('[click](javascript:alert(1))'), 'link syntax stays plain text');
});

test('markdown closes an unfinished code fence and keeps a list from running into a paragraph', () => {
  assert.equal(L.renderMarkdown('```\nopen'), '<pre><code>open</code></pre>');
  assert.equal(L.renderMarkdown('- a\ntext'), '<ul><li>a</li></ul><p>text</p>');
});

test('graph node kinds come from the type, the STIX id prefix or the indicator id shape', () => {
  assert.equal(L.nodeKind({ id: 'intrusion-set--1', type: 'intrusion-set' }), 'intrusion-set');
  assert.equal(L.nodeKind({ id: 'malware--1', type: '' }), 'malware');
  assert.equal(L.nodeKind({ id: 'ip:203.0.113.7', type: 'ip' }), 'indicator');
  assert.equal(L.nodeKind({ id: 'weird', type: 'x-thing' }), 'x-thing');
  assert.equal(L.kindLabel('intrusion-set'), 'actor');
  assert.equal(L.kindLabel('attack-pattern'), 'technique');
  assert.equal(L.shortLabel('abcdefghij', 6), 'abcde...');
});

test('node links go to the actor, malware, report, indicator search or graph', () => {
  assert.equal(L.nodeHref({ id: 'intrusion-set--a b', type: 'intrusion-set' }), '#/intel?tab=actors&kind=actors&id=intrusion-set--a+b');
  assert.equal(L.nodeHref({ id: 'malware--1' }), '#/intel?tab=actors&kind=malware&id=malware--1');
  assert.equal(L.nodeHref({ id: 'report--1', type: 'report' }), '#/intel?tab=reports&id=report--1');
  assert.equal(L.nodeHref({ id: 'ip:203.0.113.7' }), '#/intel?tab=indicators&q=203.0.113.7');
  assert.equal(L.nodeHref({ id: 'attack-pattern--1', type: 'attack-pattern' }), '#/intel?tab=graph&id=attack-pattern--1');
});

test('only addresses, domains, hashes and URLs get the enrichment panel', () => {
  assert.deepEqual(['ip', 'domain', 'hash', 'url', 'host', 'user', 'email'].map(L.enrichable), [true, true, true, true, false, false, false]);
});

test('markup helpers escape indicator values, details, sources and node labels', () => {
  const evil = '<script>alert(1)</script>';
  const ind = { score: 55, evidence: [{ rule: evil, points: 5, detail: evil }], sources: [{ source: evil, reliability: 'B', confidence: 1, count: 1 }], tags: [evil] };
  for (const html of [evidenceTable(ind.evidence), scoreCell(ind, 'x'), sourceBadges(ind), nodeLinks([{ id: 'malware--1', type: 'malware', label: evil }]), tagBadges(ind.tags)]) {
    assert.ok(!html.includes('<script'), html);
    assert.ok(html.includes('&lt;script&gt;'), html);
  }
  assert.match(scoreCell(ind, 'x'), /popovertarget="ev-x"/);
  assert.match(scoreCell(ind, 'x'), /<div popover id="ev-x"/);
  assert.match(evidenceTable([]), /No evidence recorded/);
});
