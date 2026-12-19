#!/usr/bin/env bash
# Ships this host's journal to Graylog as RFC 5424 syslog over TCP. Run as root:
#   setup.sh <graylog-host> [port]
# Arch: syslog-ng reads the journal; its cursor survives restarts, so an outage
# resumes where it stopped. (The shipped AppArmor profile refuses a disk
# buffer.) Debian and Ubuntu: rsyslog, which journald already feeds, forwards
# everything through a disk-assisted queue that keeps messages through an
# outage and a restart.
set -euo pipefail
target=${1:?graylog host} port=${2:-1514}

ship_syslog_ng() {
  pacman -S --needed --noconfirm syslog-ng >/dev/null
  mkdir -p /etc/syslog-ng/conf.d /var/lib/syslog-ng
  cat > /etc/syslog-ng/syslog-ng.conf <<CONF
@version: current
@include "scl.conf"
options { chain_hostnames(no); keep_hostname(yes); use_dns(no); stats(freq(0)); };
source s_journal { systemd-journal(prefix(".journald.")); };
destination d_graylog {
  syslog("$target" transport("tcp") port($port) log-fifo-size(100000));
};
log { source(s_journal); destination(d_graylog); };
CONF
  syslog-ng --syntax-only
  install -m 0644 "$(dirname "$0")/apparmor-local-sbin.syslog-ng" /etc/apparmor.d/local/sbin.syslog-ng
  apparmor_parser -r /etc/apparmor.d/sbin.syslog-ng
  # The profile cannot reach systemd's notify socket (a disconnected path that a
  # local include cannot allow), so start the unit as simple instead of notify.
  mkdir -p /etc/systemd/system/syslog-ng@.service.d
  printf '[Service]\nType=simple\n' > /etc/systemd/system/syslog-ng@.service.d/simple.conf
  systemctl daemon-reload
  systemctl reset-failed syslog-ng@default.service 2>/dev/null || true
  systemctl enable syslog-ng@default.service >/dev/null 2>&1
  systemctl restart syslog-ng@default.service
  systemctl is-active syslog-ng@default.service
}

ship_rsyslog() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog >/dev/null
  cat > /etc/rsyslog.d/60-airgap-graylog.conf <<CONF
# Written by airgap-secops deploy/logship/setup.sh: every message to Graylog.
*.* action(type="omfwd" target="$target" port="$port" protocol="tcp"
  template="RSYSLOG_SyslogProtocol23Format" TCP_Framing="octet-counted"
  queue.type="LinkedList" queue.filename="airgap_graylog" queue.maxDiskSpace="1g"
  queue.saveOnShutdown="on" action.resumeRetryCount="-1")
CONF
  rsyslogd -N1 >/dev/null 2>&1 || rsyslogd -N1
  systemctl enable rsyslog.service >/dev/null 2>&1
  systemctl restart rsyslog.service
  systemctl is-active rsyslog.service
}

if command -v pacman >/dev/null; then
  ship_syslog_ng
elif command -v apt-get >/dev/null; then
  ship_rsyslog
else
  echo "setup.sh: no pacman or apt-get here; ship the journal another way" >&2
  exit 1
fi
