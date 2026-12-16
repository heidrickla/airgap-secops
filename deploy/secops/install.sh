#!/usr/bin/env bash
# Installs or upgrades airgap-secops on the soc server. Run as root from a checkout:
#   install.sh <airgap-secops binary> <ui directory> [config.toml]
# The shipped rules and playbooks come from the checkout's rules/ and playbooks/.
set -euo pipefail
bin=${1:?binary} ui=${2:?ui dir} cfg=${3:-}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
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
id airgap-secops >/dev/null 2>&1 || useradd --system --home-dir /srv/airgap-secops --shell /usr/bin/nologin airgap-secops
install -d -m 0750 -o airgap-secops -g airgap-secops /srv/airgap-secops /srv/airgap-secops/data /srv/airgap-secops/intel /srv/airgap-secops/intel/inbox /srv/airgap-secops/sigma /srv/airgap-secops/sigma/inbox
install -d -m 0750 -o root -g airgap-secops /etc/airgap-secops /usr/local/share/airgap-secops
install -m 0755 "$bin" /usr/local/bin/airgap-secops
rm -rf /usr/local/share/airgap-secops/ui && cp -r "$ui" /usr/local/share/airgap-secops/ui
for d in rules playbooks; do
  rm -rf "/usr/local/share/airgap-secops/$d" && cp -r "$repo/$d" "/usr/local/share/airgap-secops/$d"
done
chmod -R a+rX /usr/local/share/airgap-secops/ui /usr/local/share/airgap-secops/rules /usr/local/share/airgap-secops/playbooks
[ -n "$cfg" ] && install -m 0640 -o root -g airgap-secops "$cfg" /etc/airgap-secops/config.toml
# The integrity signing key, made once (root-only); its public key goes beside the config.
[ -f /etc/airgap-secops/integrity.key ] || /usr/local/bin/airgap-secops --config /etc/airgap-secops/config.toml integrity-key
install -m 0644 "$here/airgap-secops.service" /etc/systemd/system/airgap-secops.service
systemctl daemon-reload
systemctl enable airgap-secops >/dev/null
systemctl restart airgap-secops
systemctl --no-pager --lines=5 status airgap-secops
# The first admin, once: put the password in a root-only file, then
#   sudo -u airgap-secops airgap-secops --config /etc/airgap-secops/config.toml user add <name> admin --password-file <file>
