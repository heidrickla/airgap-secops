import test from 'node:test';
import assert from 'node:assert/strict';
import * as u from '../../ui/util.js';

test('esc escapes markup and quotes', () => {
  assert.equal(u.esc(`<a href="x">'&`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;');
  assert.equal(u.esc(null), '');
});

test('hash routes round trip, including entity ids with colons', () => {
  const h = u.buildHash(['entities', 'ip:10.0.0.1'], { a: '1', empty: '' });
  assert.equal(h, '#/entities/ip%3A10.0.0.1?a=1');
  assert.deepEqual(u.parseHash(h), { parts: ['entities', 'ip:10.0.0.1'], query: { a: '1' } });
  assert.deepEqual(u.parseHash(''), { parts: [], query: {} });
  assert.deepEqual(u.parseHash('#/search?q=a%20%7C%20b').query, { q: 'a | b' });
});

test('click-to-filter adds field=value to the search stage only, once', () => {
  assert.equal(u.addFilter('', 'host', 'web1'), 'host=web1');
  assert.equal(u.addFilter('sshd', 'user', 'root'), 'sshd user=root');
  assert.equal(u.addFilter('sshd | stats count by host', 'user', 'root'), 'sshd user=root | stats count by host');
  assert.equal(u.addFilter('user=root', 'user', 'root'), 'user=root');
  assert.equal(u.addFilter('a', 'message', 'two words'), 'a message="two words"');
  assert.equal(u.quoteValue('say "hi"'), '"say \\"hi\\""');
});

test('number, byte and duration formats', () => {
  assert.equal(u.fmtNum(950), '950');
  assert.equal(u.fmtNum(12400), '12.4k');
  assert.equal(u.fmtNum(1260000), '1.3M');
  assert.equal(u.fmtNum(NaN), '-');
  assert.equal(u.fmtBytes(0), '0 B');
  assert.equal(u.fmtBytes(1536), '1.5 KB');
  assert.equal(u.fmtMinutes(45), '45m');
  assert.equal(u.fmtMinutes(125), '2h 05m');
  assert.equal(u.fmtMinutes(60 * 50), '2d 2h');
});

test('relative times and SLA text', () => {
  const now = Date.parse('2026-01-01T12:00:00Z');
  assert.equal(u.ago('2026-01-01T11:35:00Z', now), '25m ago');
  assert.equal(u.ago('2026-01-01T13:00:00Z', now), 'in 60m');
  assert.equal(u.dueText('2026-01-01T14:00:00Z', now), 'due in 2h 00m');
  assert.equal(u.dueText('2026-01-01T10:50:00Z', now), '1h 10m overdue');
  assert.equal(u.fmtTime('2026-01-01T12:00:05.123Z'), '2026-01-01 12:00:05');
});

test('incident numbers, entities and status helpers', () => {
  assert.equal(u.incNumber(42), 'INC-0042');
  assert.equal(u.entStr({ kind: 'user', value: 'bob' }), 'user:bob');
  assert.equal(u.entStr('host:web1'), 'host:web1');
  assert.equal(u.isClosed('closed_benign'), true);
  assert.equal(u.isClosed('active'), false);
  assert.match(u.sevBadge('critical'), /badge bad solid/);
  assert.match(u.statusBadge('closed_true_positive'), /closed true positive/);
});

test('entity and event-id searches', () => {
  assert.equal(u.entityQuery('user:bob'), 'user=bob');
  assert.equal(u.entityQuery('ip:10.0.0.1'), 'src_ip=10.0.0.1 OR dst_ip=10.0.0.1');
  assert.equal(u.entityQuery('ip:2001:db8::42'), 'src_ip="2001:db8::42" OR dst_ip="2001:db8::42"');
  assert.equal(u.entityQuery('domain:site.example'), 'domain=site.example OR dns.query=site.example OR dns.question.name=site.example OR url.domain=site.example OR http.host=site.example OR tls.client.server_name=site.example');
  assert.equal(u.entityQuery('hash:012abc'), 'hash=012abc OR file.sha256=012abc OR file.md5=012abc');
  assert.equal(u.entityQuery('host:workstation'), 'host=workstation');
  assert.equal(u.entityQuery('user:alice@example.org'), 'user="alice@example.org"');
  assert.equal(u.entityQuery('process:my app'), 'process="my app"');
  assert.equal(u.eventsQuery(['a', 'b']), 'id=a OR id=b');
  assert.equal(u.searchHref('host=web1', '-1h'), '#/search?q=host%3Dweb1&from=-1h&to=now');
});
