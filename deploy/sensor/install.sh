#!/usr/bin/env bash
# Installs or upgrades airgap-sensor on a sensor host. Run as root from a checkout:
#   install.sh <airgap-sensor binary> [config.toml] [ca.pem] [ingest.token]
# The service runs as airgap-sensor with CAP_NET_RAW and CAP_NET_ADMIN only.
set -euo pipefail
bin=${1:?binary} cfg=${2:-} ca=${3:-} token=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
id airgap-sensor >/dev/null 2>&1 || useradd --system --home-dir /srv/airgap-sensor --shell /usr/bin/nologin airgap-sensor
install -d -m 0750 -o airgap-sensor -g airgap-sensor /srv/airgap-sensor /srv/airgap-sensor/ring
install -d -m 0750 -o root -g airgap-sensor /etc/airgap-sensor
install -m 0755 "$bin" /usr/local/bin/airgap-sensor
[ -n "$cfg" ] && install -m 0640 -o root -g airgap-sensor "$cfg" /etc/airgap-sensor/config.toml
[ -n "$ca" ] && install -m 0644 -o root -g airgap-sensor "$ca" /etc/airgap-sensor/ca.pem
[ -n "$token" ] && install -m 0640 -o root -g airgap-sensor "$token" /etc/airgap-sensor/ingest.token
[ -f /etc/airgap-sensor/config.toml ] || install -m 0640 -o root -g airgap-sensor "$here/config.toml" /etc/airgap-sensor/config.toml
install -m 0644 "$here/airgap-sensor.service" /etc/systemd/system/airgap-sensor.service
systemctl daemon-reload
systemctl enable airgap-sensor >/dev/null
systemctl restart airgap-sensor
systemctl --no-pager --lines=5 status airgap-sensor
# Pull one flow from the ring:
#   sudo -u airgap-sensor airgap-sensor extract --config /etc/airgap-sensor/config.toml --id '<community_id>' --out /tmp/flow.pcap
