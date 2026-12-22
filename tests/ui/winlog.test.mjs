import test from 'node:test';
import assert from 'node:assert/strict';
import { tableHTML } from '../../ui/ui.js';
import { isWindows, osIcon, channelRates, channelTable, eventName, winlogView } from '../../ui/winlog.js';

const win = {
  os: 'Windows 11 Pro 23H2', uptime_s: 600,
  stats: { collectors: { 'winlog:Security': 3000, 'winlog:System': 60, process: 5 }, errors: { 'winlog:Microsoft-Windows-AppLocker/EXE and DLL': 'not enabled' } },
};

test('the OS mark and per-channel rates come from the heartbeat', () => {
  assert.ok(isWindows(win) && !isWindows({ os: 'Debian 13' }) && !isWindows(null));
  assert.match(osIcon(win), /aria-label="Windows"/);
  assert.match(osIcon({ os: 'Arch Linux' }), /aria-label="Linux or other"/);
  const r = channelRates(win);
  assert.deepEqual(r.map((x) => x.channel), ['Security', 'System', 'Microsoft-Windows-AppLocker/EXE and DLL']);
  assert.equal(r[0].per_min, 300);
  assert.equal(r[2].error, 'not enabled');
  const t = channelTable(win, tableHTML);
  assert.match(t, />300</);
  assert.match(t, /t-bad">not enabled/);
  assert.match(channelTable({ os: 'Windows', stats: {} }, tableHTML), /not reported any event log channel/);
});

test('a Windows record reads as its channel, id and data fields', () => {
  assert.equal(eventName('Microsoft-Windows-Sysmon/Operational', 1), 'Process created');
  assert.equal(eventName('Security', '4625'), 'Logon failed');
  assert.equal(eventName('Application', 1000), '');
  const ev = {
    fields: {
      'winlog.channel': 'Microsoft-Windows-Sysmon/Operational', 'winlog.event_id': '1', 'winlog.provider': 'Microsoft-Windows-Sysmon',
      'winlog.computer': 'WS-FIN-07', 'winlog.record_id': '9001',
      'winlog.event_data.CommandLine': 'powershell.exe -enc ' + 'A'.repeat(200), 'winlog.event_data.Image': 'C:\\Windows\\<x>.exe',
      'winlog.user_data.Channel': 'System', 'process.pid': '1',
    },
  };
  const h = winlogView(ev);
  assert.match(h, /Microsoft-Windows-Sysmon\/Operational 1 <span class="dim">Process created/);
  assert.match(h, /<span>CommandLine<\/span><b class="wrap-any"><pre class="json">powershell/, 'a long value is kept whole');
  assert.match(h, /<span>Image<\/span><b class="wrap-any">C:\\Windows\\&lt;x&gt;\.exe/, 'values are escaped');
  assert.match(h, /<span>Channel<\/span>/, 'UserData leaves too');
  assert.ok(!h.includes('process.pid'));
  assert.equal(winlogView({ fields: { 'process.pid': '1' } }), '', 'not a Windows record');
  assert.equal(winlogView(null), '');
});
