// Adding a computer from the Endpoints page: which program it needs, and the one command that
// downloads it, checks it and starts its guided install. Pure functions; no DOM.
import { esc, fmtBytes } from './util.js';

const LINUX = { x86_64: 'x86_64', aarch64: 'aarch64 | arm64' };

// What can be added. `files` are the programs' names, by processor on Linux.
export const KINDS = {
  windows: {
    label: 'Windows', what: 'the agent for Windows', where: 'Open PowerShell as administrator (right-click Start, then Terminal (Admin) or Windows PowerShell (Admin)) and paste this command.',
    files: { x86_64: 'airgap-agent.exe' },
  },
  linux: {
    label: 'Linux', what: 'the agent for Linux', where: 'Open a terminal and paste this command. It asks for your password if you are not root.',
    files: { x86_64: 'airgap-agent-linux-x86_64', aarch64: 'airgap-agent-linux-aarch64' }, run: 'install',
  },
  sensor: {
    label: 'Network sensor', what: 'the network sensor', where: 'On a Linux computer with a network port connected to a mirror (SPAN) port of your switch, open a terminal and paste this command. It lists the ports and asks which one to listen on.',
    files: { x86_64: 'airgap-sensor-linux-x86_64', aarch64: 'airgap-sensor-linux-aarch64' }, run: 'setup',
  },
};

// The listed files a kind needs, as { x86_64, aarch64, ca }; undefined without any program.
export function pick(kind, list) {
  const file = (name) => (list || []).find((f) => f.name === name);
  const found = Object.entries(KINDS[kind].files).map(([arch, name]) => [arch, file(name)]).filter(([, f]) => f);
  return found.length ? { ...Object.fromEntries(found), ca: file('ca.pem') } : undefined;
}

// What stands in the way of other computers reaching this server: { stop, text }, or null.
export function obstacle({ protocol, hostname }, trust) {
  if (protocol !== 'https:') return { stop: true, text: 'Computers report only over HTTPS. On the server, run sudo airgap-secops setup --https, then open the console at its https:// address.' };
  if (/^(localhost|127\.|\[::1\])/.test(hostname)) return { stop: true, text: `Other computers cannot reach ${hostname}. Open the console at the address they use for this server, and copy the command there.` };
  if (trust === 'unknown') return { stop: false, text: 'This server does not have the CA certificate its own certificate comes from. If that CA is private, put it in the agent-installers folder of the data directory as ca.pem; without it, computers do not trust this server.' };
  return null;
}

// The command an administrator pastes into PowerShell. The server's certificate may come from a
// private CA this computer does not know yet, so with a CA the downloads accept any certificate:
// the SHA-256 this signed-in page puts in the command is what makes them safe. The agent itself
// then trusts only that CA. The token is asked for by the installer, never part of the command.
function windowsCommand(server, { x86_64: exe, ca }) {
  const files = [exe, ca].filter(Boolean);
  const say = (text) => `Write-Host "${text}" -ForegroundColor Red; return`;
  return [
    '& {',
    `$s='${server}';`,
    "if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){",
    say('This needs an administrator. Right-click Start, open Terminal (Admin) or Windows PowerShell (Admin), and paste the command there.'),
    '}',
    '$d="$env:ProgramFiles\\airgap-agent-setup";',
    'try{',
    'New-Item -ItemType Directory -Force $d | Out-Null;',
    `foreach($f in @{${files.map((f) => `'${f.name}'='${f.sha256}'`).join(';')}}.GetEnumerator()){`,
    '$n=$f.Key;',
    `curl.exe -fsS${ca ? 'k' : ''} --connect-timeout 15 -o "$d\\$n" "$s/api/agent/installers/$n";`,
    `if($LASTEXITCODE){${say('Could not download $n from $s. Check that this computer can reach that address. Nothing was installed.')}}`,
    // An antivirus may hold a new program for some seconds while it looks at it.
    '$h=$null; for($i=0;$i -lt 60 -and -not $h;$i++){if($i){Start-Sleep 1}; $h=(Get-FileHash "$d\\$n" -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash}',
    `if(-not $h){${say('Could not read $n after the download; an antivirus may have taken it. Allow it there by its SHA-256, shown under Endpoints. Nothing was installed.')}}`,
    `if($h -ne $f.Value){${say('$n is not the file the console named. Nothing was installed. Reload the Endpoints page and copy the command again.')}}`,
    '}',
    `& "$d\\${exe.name}" install --server-url $s${ca ? ` --ca-file "$d\\${ca.name}"` : ''}`,
    '}finally{Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue}',
    '}',
  ].join(' ');
}

// The same for a Linux shell. It works in /root, which others cannot read or run from.
function linuxCommand(server, files, run) {
  const programs = Object.entries(LINUX).filter(([arch]) => files[arch])
    .map(([arch, names]) => `${names}) f=${files[arch].name} h=${files[arch].sha256};;`);
  const { ca } = files;
  const script = [
    `s=${server}`,
    'die() { echo "$1" >&2; exit 1; }',
    'umask 077',
    `case $(uname -m) in ${programs.join(' ')} *) die "This server has no program for a $(uname -m) processor.";; esac`,
    'd=$(mktemp -d /root/airgap-setup.XXXXXX) || exit 1',
    'trap "rm -rf $d" EXIT',
    'trap "exit 130" INT TERM HUP',
    `if command -v curl >/dev/null; then get() { curl -fsS${ca ? 'k' : ''} --connect-timeout 15 -o "$1" "$2"; }`,
    `elif command -v wget >/dev/null; then get() { wget -q${ca ? ' --no-check-certificate' : ''} --connect-timeout=15 --tries=2 -O "$1" "$2"; }`,
    'else die "Install curl or wget first, then paste this command again."',
    'fi',
    'fetch() { get "$d/$1" "$s/api/agent/installers/$1" || die "Could not download $1 from $s. Check that this computer can reach that address. Nothing was installed."',
    'echo "$2  $d/$1" | sha256sum -c >/dev/null 2>&1 || die "$1 is not the file the console named. Nothing was installed. Reload the Endpoints page and copy the command again."',
    '}',
    'fetch $f $h',
    ...(ca ? [`fetch ${ca.name} ${ca.sha256}`] : []),
    'chmod 700 $d/$f',
    `$d/$f ${run} --server-url "$s"${ca ? ` --ca-file $d/${ca.name}` : ''}`,
  ].join('; ');
  return `sh -c 'if [ "$(id -u)" = 0 ]; then exec sh -c "$0"; else exec sudo sh -c "$0"; fi' '${script}'`;
}

// `server` is this page's origin. Anything in it or in a hash that a shell could read as more
// than text would be a command of its own, so such a value gives no command at all.
export function command(kind, server, files) {
  const plain = [files.x86_64, files.aarch64, files.ca].filter(Boolean).every((f) => /^[0-9a-f]{64}$/i.test(f.sha256));
  if (!plain || !/^https:\/\/[\w.:[\]-]+$/.test(server)) return '';
  return kind === 'windows' ? windowsCommand(server, files) : linuxCommand(server, files, KINDS[kind].run);
}

export function installerTable(list, tableHTML) {
  return tableHTML({
    head: ['File', 'Platform', 'Size', 'SHA-256'],
    empty: 'No programs yet.',
    rows: (list || []).map((f) => [
      { h: `<a href="/api/agent/installers/${encodeURIComponent(f.name)}" download>${esc(f.name)}</a>`, c: 'm' },
      esc(f.platform), { h: esc(fmtBytes(f.size)), c: 'n' }, { h: esc(f.sha256), c: 'wrap-any m small' },
    ]),
  });
}
