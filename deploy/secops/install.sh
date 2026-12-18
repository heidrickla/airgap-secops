#!/usr/bin/env bash
# Installs or upgrades airgap-secops on the soc server. Run as root from a checkout:
#   install.sh <airgap-secops binary> <ui directory> [config.toml]
# The shipped rules and playbooks come from the checkout's rules/ and playbooks/.
set -euo pipefail
bin=${1:?binary} ui=${2:?ui dir} cfg=${3:-}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
if [ -e /usr/bin/airgap-secops ]; then
  echo "Use the installed package and sudo /usr/bin/airgap-secops setup. Mixing install methods would leave two copies." >&2
  exit 1
fi
# Upgrade from the airgap-soc name: move its user, data, config and service across once.
if id airgap-soc >/dev/null 2>&1 && ! id airgap-secops >/dev/null 2>&1; then
  systemctl disable --now airgap-soc 2>/dev/null || true
  rm -f /etc/systemd/system/airgap-soc.service
  usermod -l airgap-secops -d /srv/airgap-secops airgap-soc
  groupmod -n airgap-secops airgap-soc
  [ -d /srv/airgap-soc ] && [ ! -e /srv/airgap-secops ] && mv /srv/airgap-soc /srv/airgap-secops
  [ -d /etc/airgap-soc ] && [ ! -e /etc/airgap-secops ] && mv /etc/airgap-soc /etc/airgap-secops
  [ -f /etc/airgap-secops/config.toml ] && sed -i 's#/airgap-soc/#/airgap-secops/#g' /etc/airgap-secops/config.toml
  rm -rf /usr/local/share/airgap-soc /usr/local/bin/airgap-soc
fi
install -d -m 0755 /usr/local/bin /usr/local/share/airgap-secops
install -m 0755 "$bin" /usr/local/bin/airgap-secops
rm -rf /usr/local/share/airgap-secops/ui && cp -r "$ui" /usr/local/share/airgap-secops/ui
for d in rules playbooks; do
  rm -rf "/usr/local/share/airgap-secops/$d" && cp -r "$repo/$d" "/usr/local/share/airgap-secops/$d"
done
chmod -R a+rX /usr/local/share/airgap-secops/ui /usr/local/share/airgap-secops/rules /usr/local/share/airgap-secops/playbooks
install -m 0644 "$here/airgap-secops.service" /etc/systemd/system/airgap-secops.service
systemctl daemon-reload
if [ -z "$cfg" ] && [ ! -e /etc/airgap-secops/config.toml ]; then
  echo "Installed. Run sudo /usr/local/bin/airgap-secops setup to create your account and start the service."
  exit 0
fi
# Explicit appliance configuration or a source upgrade. Keep the original paths.
id airgap-secops >/dev/null 2>&1 || useradd --system --user-group --home-dir /srv/airgap-secops --shell "$(command -v nologin)" airgap-secops
install -d -m 0750 -o airgap-secops -g airgap-secops /srv/airgap-secops /srv/airgap-secops/data /srv/airgap-secops/intel /srv/airgap-secops/intel/inbox /srv/airgap-secops/sigma /srv/airgap-secops/sigma/inbox
install -d -m 0750 -o root -g airgap-secops /etc/airgap-secops
[ -n "$cfg" ] && install -m 0640 -o root -g airgap-secops "$cfg" /etc/airgap-secops/config.toml
if [ ! -f /etc/airgap-secops/integrity.key ]; then
  if [ -e /etc/airgap-secops/integrity.pub ] || [ -e /srv/airgap-secops/data/soc.db ]; then
    echo "Restore the original integrity key before continuing." >&2
    exit 1
  fi
  /usr/local/bin/airgap-secops --config /etc/airgap-secops/config.toml integrity-key
fi
systemctl enable airgap-secops >/dev/null
systemctl restart airgap-secops
systemctl --no-pager --lines=5 status airgap-secops
echo "For first sign-in, run sudo /usr/local/bin/airgap-secops setup."
