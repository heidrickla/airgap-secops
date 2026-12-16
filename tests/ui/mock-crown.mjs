// Sample answer for GET /api/crown/sources in the mock server: one source of
// each state, one live connector and one switched off. Values are invented.
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');

export function crownSources(now = Date.now()) {
  const MIN = 60000, HOUR = 3600000;
  const src = (id, label, why, state, expected, ageMs, n, setup, dashboard) => ({
    id, label, why, state, expected_seconds: expected,
    last_seen: ageMs === null ? null : iso(now - ageMs),
    age_seconds: ageMs === null ? null : Math.round(ageMs / 1000),
    events_24h: n, setup, dashboard,
  });
  return {
    sources: [
      src('vault-broker', 'Vault broker audit log', 'Every credentialed operation in the estate goes through the broker; its audit log says who asked for what.', 'ok', 21600, 4 * MIN, 312, 'vault-broker-audit-log', 'crown-vault'),
      src('vaultwarden', 'Vaultwarden (password store)', 'The password store behind the broker; a login that is not the broker\'s is someone reading secrets directly.', 'ok', 21600, 4 * MIN, 96, 'vaultwarden', 'crown-vault'),
      src('forge', 'Forge (Gitea)', 'Holds every repository and the CI that builds and deploys them.', 'ok', 3600, 2 * MIN, 5400, 'forge', 'crown-forge'),
      src('vcenter', 'vCenter events', 'Controls every VM: power, snapshots, consoles and permissions.', 'silent', 3600, 3 * HOUR, 0, 'vcenter-events', 'crown-vsphere'),
      src('esxi', 'ESXi host syslog', 'The hypervisors under everything.', 'ok', 1800, 40000, 22100, 'esxi-syslog', 'crown-vsphere'),
      src('homeassistant', 'Home Assistant', 'Runs the locks, the alarm and the cameras.', 'ok', 21600, 9 * MIN, 1430, 'home-assistant', 'crown-homeassistant'),
      src('cloudflare', 'Cloudflare Access and audit', 'The front door from the internet.', 'waiting', 86400, null, 0, 'cloudflare', 'crown-cloudflare'),
      src('linux', 'Linux hosts (sshd, sudo, PAM)', 'sshd, sudo and PAM on every server.', 'ok', 3600, 30000, 8800, 'linux-hosts', 'crown-linux'),
    ],
    connectors: [
      { name: 'vcenter', target: 'https://vcsa.example', enabled: true, last_pull: iso(now - 50000), last_success: iso(now - 3 * HOUR), cursor: iso(now - 3 * HOUR - 5000), pulled: 1840, error: 'vCenter answered 503 Service Unavailable' },
      { name: 'cloudflare', target: 'account 00000000000000000000000000000000', enabled: false, last_pull: null, last_success: null, cursor: null, pulled: 0, error: null },
    ],
    work_hours: '07-23',
    learning_days: 7,
    sensitive_vms: ['vault', 'soc', 'forge'],
    crown_hosts: ['vault', 'forge'],
  };
}
