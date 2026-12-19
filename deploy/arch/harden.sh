#!/usr/bin/env bash
# Runs inside arch-chroot from install.sh: base configuration and hardening.
# Arguments: host ip/cidr gateway dns user role root-uuid
set -euo pipefail
host=$1 ip=$2 gw=$3 dns=$4 user=$5 role=$6 rootuuid=$7 ssh_password=${8:-no}

ln -sf /usr/share/zoneinfo/UTC /etc/localtime
hwclock --systohc
echo 'en_US.UTF-8 UTF-8' > /etc/locale.gen
locale-gen >/dev/null
echo 'LANG=en_US.UTF-8' > /etc/locale.conf
echo "$host" > /etc/hostname
printf '127.0.0.1 localhost\n::1 localhost\n%s %s\n' "${ip%/*}" "$host" > /etc/hosts

# Network: one static interface through systemd-networkd and resolved. It is
# matched by MAC: the interface that reaches the gateway directly now, so a
# second interface (a sensor's mirror port) never takes the address.
lan_if=$(ip -o route get "$gw" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
lan_mac=$(cat "/sys/class/net/$lan_if/address")
cat > /etc/systemd/network/10-lan.network <<EOF
[Match]
MACAddress=$lan_mac

[Network]
Address=$ip
Gateway=$gw
DNS=$dns
Domains=example.com
IPv6AcceptRA=no
LinkLocalAddressing=no
EOF

# Every other interface comes up with no address, ARP or IPv6: on a sensor
# these are mirror ports that only listen.
cat > /etc/systemd/network/20-listen-only.network <<EOF
[Match]
Name=en*

[Link]
ARP=no
RequiredForOnline=no

[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
DHCP=no
EOF

# Boot: systemd-boot, linux-hardened, AppArmor and the kernel's own hardening switches.
bootctl install
cat > /boot/loader/loader.conf <<'EOF'
default arch-hardened*
timeout 0
editor no
EOF
cat > /boot/loader/entries/arch-hardened.conf <<EOF
title Arch Linux (hardened)
linux /vmlinuz-linux-hardened
initrd /initramfs-linux-hardened.img
sort-key arch
version 2
options root=UUID=$rootuuid rw quiet panic=10 lsm=landlock,lockdown,yama,integrity,apparmor,bpf apparmor=1 lockdown=integrity slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 pti=on randomize_kstack_offset=on vsyscall=none debugfs=off oops=panic module.sig_enforce=1 audit=1 audit_backlog_limit=8192
EOF
sed -i 's/^HOOKS=.*/HOOKS=(base systemd autodetect microcode modconf kms keyboard block filesystems fsck)/' /etc/mkinitcpio.conf
mkinitcpio -P >/dev/null

# Kernel and network sysctls.
cat > /etc/sysctl.d/90-hardening.conf <<'EOF'
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.printk = 3 3 3 3
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
dev.tty.ldisc_autoload = 0
vm.unprivileged_userfaultfd = 0
kernel.kexec_load_disabled = 1
kernel.sysrq = 0
kernel.perf_event_paranoid = 3
kernel.yama.ptrace_scope = 2
kernel.randomize_va_space = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.log_martians = 1
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
if [ "$role" = sensor ]; then
  # The mirror port takes in other hosts' broadcasts, which the kernel calls
  # martians; log martians on the LAN interface only.
  printf 'net.ipv4.conf.all.log_martians = 0\nnet.ipv4.conf.%s.log_martians = 1\n' "$lan_if" > /etc/sysctl.d/92-sensor-martians.conf
fi
if [ "$role" = graylog ]; then
  # OpenSearch (inside the Graylog data node) needs many memory maps, and podman needs forwarding.
  printf 'vm.max_map_count = 262144\nnet.ipv4.ip_forward = 1\n' > /etc/sysctl.d/91-graylog.conf
fi
printf 'install usb-storage /bin/false\ninstall firewire-core /bin/false\ninstall thunderbolt /bin/false\ninstall bluetooth /bin/false\ninstall cramfs /bin/false\ninstall freevxfs /bin/false\ninstall hfs /bin/false\ninstall hfsplus /bin/false\ninstall jffs2 /bin/false\ninstall udf /bin/false\ninstall dccp /bin/false\ninstall sctp /bin/false\ninstall rds /bin/false\ninstall tipc /bin/false\n' > /etc/modprobe.d/90-blacklist.conf

# Firewall: drop by default; SSH and the role's ports from the private ranges only.
if [ "$role" = soc ]; then
  ports='tcp dport { 22, 443, 8443, 1514, 12201 } accept
    udp dport { 514, 12201, 2055 } accept'
elif [ "$role" = sensor ]; then
  # A sensor only sends: SSH in, events out over HTTPS to the secops server.
  ports='tcp dport 22 accept'
else
  ports='tcp dport { 22, 443, 9000, 1514, 12201, 5044 } accept
    udp dport { 514, 12201 } accept'
fi
# Containers resolve each other through aardvark-dns on the podman bridge.
podman_dns=""
[ "$role" = graylog ] && podman_dns='    iifname "podman*" meta l4proto { udp, tcp } th dport 53 accept'
cat > /etc/nftables.conf <<EOF
#!/usr/bin/nft -f
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state invalid drop
    ct state { established, related } accept
    iif lo accept
$podman_dns
    ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept
    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } jump lan
    # Broadcast and multicast discovery from other LAN devices (the gateway,
    # phones) is dropped without a log line, so the log rule sees only traffic
    # aimed at this host.
    meta pkttype { broadcast, multicast } drop
    log prefix "nft-drop " level info limit rate 5/second drop
  }
  chain lan {
    $ports
  }
  chain forward {
    type filter hook forward priority filter; policy $( [ "$role" = graylog ] && echo accept || echo drop );
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
}
EOF

# Accounts: root locked, one admin in wheel; sudo asks for the password.
passwd -l root >/dev/null
useradd -m -G wheel -s /bin/bash "$user"
echo "$user:$(cat /root/dev.pass)" | chpasswd
install -d -m 0700 -o "$user" -g "$user" "/home/$user/.ssh"
install -m 0600 -o "$user" -g "$user" /root/keys.pub "/home/$user/.ssh/authorized_keys"
echo '%wheel ALL=(ALL:ALL) ALL' > /etc/sudoers.d/10-wheel
echo 'Defaults use_pty,log_output,logfile=/var/log/sudo.log,passwd_timeout=1,timestamp_timeout=5' > /etc/sudoers.d/00-defaults
chmod 0440 /etc/sudoers.d/*
groupadd -f proc
# hidepid on /proc: logind must still see sessions.
mkdir -p /etc/systemd/system/systemd-logind.service.d
printf '[Service]\nSupplementaryGroups=proc\n' > /etc/systemd/system/systemd-logind.service.d/hidepid.conf
sed -i 's/^#\?\s*deny = .*/deny = 5/; s/^#\?\s*unlock_time = .*/unlock_time = 900/' /etc/security/faillock.conf
sed -i 's/^UMASK.*/UMASK\t\t027/' /etc/login.defs
mkdir -p /etc/security/limits.d
echo '* hard core 0' > /etc/security/limits.d/90-nocore.conf
mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/disable.conf

# SSH: keys only for the one user. The password is for sudo, never for login;
# pass --ssh-password at install time to allow it during first bring-up.
cat > /etc/ssh/sshd_config.d/10-hardening.conf <<EOF
PermitRootLogin no
AllowUsers $user
PasswordAuthentication $ssh_password
KbdInteractiveAuthentication no
PubkeyAuthentication yes
HostKey /etc/ssh/ssh_host_ed25519_key
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519
EOF

# Audit rules: identity, privilege, SSH and time changes, module loads.
cat > /etc/audit/rules.d/90-soc.rules <<'EOF'
-D
-b 8192
-f 1
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /etc/sudoers.d/ -p wa -k privilege
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /etc/nftables.conf -p wa -k firewall
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root-exec
-e 2
EOF

# Journald: persistent, bounded by size; forwarding to the SIEM is configured per role later.
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=persistent\nSystemMaxUse=4G\nMaxRetentionSec=90day\nCompress=yes\n' > /etc/systemd/journald.conf.d/90-retention.conf

systemctl enable systemd-networkd systemd-resolved systemd-timesyncd sshd nftables auditd apparmor vmtoolsd fstrim.timer >/dev/null 2>&1
[ "$role" = graylog ] && systemctl enable podman.socket >/dev/null 2>&1
chmod 0700 /root
echo "harden done: $host"
