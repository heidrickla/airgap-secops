import test from 'node:test';
import assert from 'node:assert/strict';
import { sourcesHTML } from '../../ui/pages/sources.js';

function page(listeners, graylog = { enabled: false }) {
  return sourcesHTML({ listeners, graylog, by_source: [], retention: { days: 30, partitions: [] } });
}

const local = { proto: 'syslog-tcp', port: 1514, address: '127.0.0.1', events_1h: 0, errors_1h: 0 };

test('a new server gives a working local example without a fictional Graylog feed', () => {
  const h = page([local]);
  assert.match(h, /This server/);
  assert.match(h, /logger --tcp --server 127\.0\.0\.1 --port 1514/);
  assert.match(h, /#\/search\?q=source%3Dsyslog/);
  assert.doesNotMatch(h, /Graylog/);
  const remote = page([{ ...local, address: '0.0.0.0', port: 11514 }]);
  assert.match(remote, /All interfaces/);
  assert.match(remote, /--port 11514/);
});

test('the command is omitted if local TCP is unavailable', () => {
  assert.doesNotMatch(page([]), /logger --tcp/);
  for (const input of [{ proto: 'syslog-udp' }, { address: '192.0.2.3' }, { port: '123<script>' }]) {
    assert.doesNotMatch(page([{ ...local, ...input }]), /logger --tcp|<script>/);
  }
});

test('an enabled pull retains the original feed, lag and error details', () => {
  const h = page([local], { enabled: true, lag_seconds: 25, events_1h: 5, error: 'access denied', url: 'https://example.org' });
  assert.match(h, /Graylog pull error/);
  assert.match(h, /access denied/);
  assert.match(h, /Graylog lag/);
  assert.match(h, /Graylog events/);
  assert.doesNotMatch(h, /logger --tcp/);
});
