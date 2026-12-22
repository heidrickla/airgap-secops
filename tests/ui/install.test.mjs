import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { tableHTML } from '../../ui/ui.js';
import { KINDS, pick, obstacle, command, installerTable } from '../../ui/install.js';

const sha = (s) => createHash('sha256').update(s).digest('hex');
const f = (name, sha256) => ({ name, platform: 'x', size: 10, sha256 });
const list = [
  f('airgap-agent.exe', 'ab'.repeat(32)), f('ca.pem', 'cd'.repeat(32)), f('airgap-agent-linux-x86_64', 'ef'.repeat(32)),
  f('airgap-sensor-linux-x86_64', '12'.repeat(32)), f('airgap-sensor-linux-aarch64', '34'.repeat(32)),
];
const server = 'https://soc.example:8443';

test('each kind gets the programs the server has for it, and its CA', () => {
  assert.equal(pick('windows', list).x86_64.name, 'airgap-agent.exe');
  assert.equal(pick('linux', list).aarch64, undefined);
  assert.equal(pick('sensor', list).aarch64.name, 'airgap-sensor-linux-aarch64');
  assert.equal(pick('sensor', list).ca.name, 'ca.pem');
  assert.equal(pick('linux', [f('ca.pem', '')]), undefined);
  assert.match(installerTable(list, tableHTML), /href="\/api\/agent\/installers\/airgap-agent\.exe" download/);
});

test('the Windows command checks every download before anything runs and holds no token', () => {
  const c = command('windows', server, pick('windows', list));
  assert.ok(!c.includes('\n'));
  assert.ok(c.includes(`'airgap-agent.exe'='${'ab'.repeat(32)}'`) && c.includes(`'ca.pem'='${'cd'.repeat(32)}'`));
  assert.ok(c.indexOf('Get-FileHash') < c.indexOf(' install --server-url'));
  assert.match(c, /curl\.exe -fsSk /);
  assert.ok(!/token/i.test(c));
  // Without a CA of its own the server must have a certificate the computer already trusts.
  const pub = command('windows', server, { ...pick('windows', list), ca: undefined });
  assert.match(pub, /curl\.exe -fsS /);
  assert.ok(!pub.includes('ca.pem'));
});

test('a server name or hash that a shell could run gives no command', () => {
  const files = pick('linux', list);
  assert.equal(command('linux', "https://x';reboot;'", files), '');
  assert.equal(command('linux', 'http://soc.example', files), '');
  assert.equal(command('linux', server, { x86_64: f('airgap-agent-linux-x86_64', '$(reboot)') }), '');
  assert.notEqual(command('linux', 'https://[fd00::5]:8443', files), '');
});

test('what keeps other computers away is said before a command is shown', () => {
  assert.equal(obstacle({ protocol: 'https:', hostname: 'soc.example' }, 'ca'), null);
  assert.ok(obstacle({ protocol: 'http:', hostname: 'soc.example' }, 'ca').stop);
  assert.ok(obstacle({ protocol: 'https:', hostname: 'localhost' }, 'ca').stop);
  assert.equal(obstacle({ protocol: 'https:', hostname: 'soc.example' }, 'unknown').stop, false);
});

// Runs the Linux command with stand-ins for id, uname, mktemp and curl.
function run(kind, { arch = 'x86_64', wrong = false, down = false } = {}) {
  const d = mkdtempSync(join(tmpdir(), 'add-computer-'));
  const program = `#!/bin/sh\necho "ran $*" >> ${d}/log\nls ${d}/work >> ${d}/log\n`;
  const files = { ca: f('ca.pem', sha('the ca')) };
  for (const [a, name] of Object.entries(KINDS[kind].files)) files[a] = f(name, sha(program));
  mkdirSync(join(d, 'bin'));
  const bin = (name, text) => { writeFileSync(join(d, 'bin', name), `#!/bin/sh\n${text}\n`); chmodSync(join(d, 'bin', name), 0o755); };
  writeFileSync(join(d, 'program'), program);
  bin('id', 'echo 0');
  bin('uname', `echo ${arch}`);
  bin('mktemp', `mkdir ${d}/work; echo ${d}/work`);
  // curl -fsSk --connect-timeout 15 -o FILE URL
  bin('curl', down ? 'exit 7' : `case "$6" in */ca.pem) printf 'the ca' > "$5";; *) cat ${d}/program > "$5"; ${wrong ? 'echo x >> "$5"' : ':'};; esac`);
  const r = spawnSync('sh', ['-c', command(kind, server, files)], { env: { PATH: `${d}/bin:${process.env.PATH}` }, encoding: 'utf8' });
  const log = existsSync(join(d, 'log')) ? readFileSync(join(d, 'log'), 'utf8') : '';
  const left = existsSync(join(d, 'work'));
  rmSync(d, { recursive: true });
  return { ...r, log, left, dir: d };
}

test('the Linux command downloads, checks, runs the installer and leaves nothing behind', () => {
  for (const [kind, verb, arch] of [['linux', 'install', 'x86_64'], ['sensor', 'setup', 'arm64']]) {
    const r = run(kind, { arch });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.log.startsWith(`ran ${verb} --server-url ${server} --ca-file ${r.dir}/work/ca.pem\n`), r.log);
    assert.equal(r.left, false);
  }
});

test('a changed file, a server out of reach or an unknown processor stops the Linux command with a sentence', () => {
  for (const [how, says] of [[{ wrong: true }, /is not the file the console named/], [{ down: true }, /Could not download airgap-agent-linux-x86_64 from https:\/\/soc\.example:8443/], [{ arch: 'riscv64' }, /no program for a riscv64 processor/]]) {
    const r = run('linux', how);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, says);
    assert.equal(r.log, '', 'nothing ran');
    assert.equal(r.left, false);
  }
});
