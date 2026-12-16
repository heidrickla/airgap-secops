#!/usr/bin/env bash
# Sets up Graylog, its data node and MongoDB as podman quadlets on the hardened
# Arch graylog server. Run as root from this directory:
#   setup.sh <admin-password-file>
# Data lives under /srv/graylog; container storage under /srv/containers.
set -euo pipefail
passfile=${1:?usage: setup.sh <admin-password-file>}
here=$(cd "$(dirname "$0")" && pwd)

# Keep images and container layers on the data volume, not the 40 GiB root.
mkdir -p /etc/containers /srv/containers/storage /srv/containers/run
cat > /etc/containers/storage.conf <<'EOF'
[storage]
driver = "overlay"
graphroot = "/srv/containers/storage"
runroot = "/run/containers/storage"
EOF

# The images run as fixed users: graylog 1100, data node and MongoDB 999.
install -d -m 0750 /srv/graylog
install -d -m 0700 -o 999 -g 999 /srv/graylog/mongodb /srv/graylog/mongodb-config /srv/graylog/datanode
install -d -m 0700 -o 1100 -g 1100 /srv/graylog/server /srv/graylog/journal

if [ ! -f /srv/graylog/secrets.env ]; then
  secret=$(head -c 72 /dev/urandom | base64 -w0 | tr -d '/+=')
  sha=$(tr -d '\n' < "$passfile" | sha256sum | cut -d' ' -f1)
  umask 077
  printf 'GRAYLOG_PASSWORD_SECRET=%s\nGRAYLOG_DATANODE_PASSWORD_SECRET=%s\nGRAYLOG_ROOT_PASSWORD_SHA2=%s\n' \
    "$secret" "$secret" "$sha" > /srv/graylog/secrets.env
fi
chmod 0600 /srv/graylog/secrets.env

install -m 0644 "$here"/quadlet/* /etc/containers/systemd/ 2>/dev/null || {
  mkdir -p /etc/containers/systemd && install -m 0644 "$here"/quadlet/* /etc/containers/systemd/
}
systemctl daemon-reload
systemctl start graylog-mongodb graylog-datanode graylog-server
echo "graylog started; web on :9000"
