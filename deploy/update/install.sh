#!/usr/bin/env bash
# Installs or upgrades the update helper on one appliance. Run as root from a checkout:
#   install.sh <airgap-update binary> <config.toml> <release.pub> <appliance token file> [ca.pem]
# The release public key is pinned here, once per box. The token file is the value of
# updates.appliance_token_file on the secops server.
set -euo pipefail
bin=${1:?binary} cfg=${2:?config.toml} pub=${3:?release.pub} token=${4:?appliance token file} ca=${5:-}
here=$(cd "$(dirname "$0")" && pwd)
grep -q '^ed25519:' "$pub" || { echo "$pub is not an airgap-bundle public key" >&2; exit 2; }
role=$(sed -n 's/^role *= *"\(.*\)"/\1/p' "$cfg")
case "$role" in server|soc|graylog|sensor) ;; *) echo "config role must be server, graylog or sensor" >&2; exit 2 ;; esac

install -d -m 0700 -o root -g root /etc/airgap-update /var/lib/airgap-update
install -m 0755 -o root -g root "$bin" /usr/local/sbin/airgap-update
install -m 0600 -o root -g root "$cfg" /etc/airgap-update/config.toml
install -m 0644 -o root -g root "$pub" /etc/airgap-update/release.pub
install -m 0600 -o root -g root "$token" /etc/airgap-update/appliance.token
[ -n "$ca" ] && install -m 0644 -o root -g root "$ca" /etc/airgap-update/ca.pem
# paccache keeps the last three package versions, the downgrade path for a rollback.
pacman -Q pacman-contrib >/dev/null 2>&1 || echo "warning: install pacman-contrib for paccache" >&2

units=(airgap-update.service airgap-update.timer airgap-boot-health.service)
if [ "$role" = server ] || [ "$role" = soc ]; then
  # The server writes request files here as its own user; only the helper acts on them.
  install -d -m 0750 -o airgap-secops -g airgap-secops /srv/airgap-secops/updates /srv/airgap-secops/updates/bundles \
    /srv/airgap-secops/updates/inbox /srv/airgap-secops/updates/requests
  install -d -m 0750 -o root -g airgap-secops /srv/airgap-secops/updates/status /srv/airgap-secops/backups
  install -m 0644 -o root -g root "$pub" /etc/airgap-secops/release.pub
  install -m 0640 -o root -g airgap-secops "$token" /etc/airgap-secops/appliance.token
  units+=(airgap-update-request.path airgap-update-request.service)
fi
for u in "${units[@]}"; do install -m 0644 "$here/$u" "/etc/systemd/system/$u"; done
systemctl daemon-reload
systemctl enable --now airgap-update.timer >/dev/null
systemctl enable airgap-boot-health.service >/dev/null
if [ "$role" = server ] || [ "$role" = soc ]; then systemctl enable --now airgap-update-request.path >/dev/null; fi
/usr/local/sbin/airgap-update --config /etc/airgap-update/config.toml status
echo "airgap-update installed ($role); the first check-in runs within the hour"
