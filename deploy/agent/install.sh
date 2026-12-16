#!/usr/bin/env bash
# Installs or upgrades airgap-agent on a Linux host. Run as root:
#   install.sh <airgap-agent binary> [agent.toml] [ca.pem] [enrollment token file]
# The token is the one an admin created under Endpoints; it is used once and
# removed after enrollment. On an upgrade, give only the binary.
set -euo pipefail
bin=${1:?binary} cfg=${2:-} ca=${3:-} token=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
for tool in nft journalctl systemctl; do
  command -v "$tool" >/dev/null || echo "warning: $tool is missing; some agent features will not work" >&2
done
install -d -m 0700 -o root -g root /etc/airgap-agent /var/lib/airgap-agent
install -m 0755 "$bin" /usr/local/bin/airgap-agent
[ -n "$cfg" ] && install -m 0600 -o root -g root "$cfg" /etc/airgap-agent/agent.toml
[ -n "$ca" ] && install -m 0644 -o root -g root "$ca" /etc/airgap-agent/ca.pem
[ -n "$token" ] && install -m 0600 -o root -g root "$token" /etc/airgap-agent/enroll.token
[ -f /etc/airgap-agent/agent.toml ] || install -m 0600 -o root -g root "$here/agent.toml" /etc/airgap-agent/agent.toml
/usr/local/bin/airgap-agent --config /etc/airgap-agent/agent.toml check
install -m 0644 "$here/airgap-agent.service" /etc/systemd/system/airgap-agent.service
systemctl daemon-reload
systemctl enable airgap-agent >/dev/null
systemctl restart airgap-agent
systemctl --no-pager --lines=5 status airgap-agent
