#!/usr/bin/env bash
# Installs a hardened Arch Linux server from the Arch live ISO onto one disk.
# Run as root in the live environment:
#   install.sh --host soc --ip 10.0.10.61/24 --gw 10.0.10.1 --dns 10.0.10.1 \
#              --disk /dev/sda --user socdev --password-file /root/dev.pass \
#              --ssh-key-file /root/keys.pub --role soc|graylog|sensor [--snapshot 2026-12-14]
# The data volume is mounted at /srv; the role decides which ports are open.
# Packages come from one dated Arch Linux Archive snapshot (yesterday by default), and the
# box stays pinned to it: airgap-update moves the pin forward (deploy/update/README.md).
set -euo pipefail

host="" ip="" gw="" dns="" disk="" user="" passfile="" keyfile="" role="" ssh_password=no snapshot=""
archive=${ARCHIVE_URL:-https://archive.archlinux.org}
while [ $# -gt 0 ]; do
  case "$1" in
    --host) host=$2 ;; --ip) ip=$2 ;; --gw) gw=$2 ;; --dns) dns=$2 ;;
    --disk) disk=$2 ;; --user) user=$2 ;; --password-file) passfile=$2 ;;
    --ssh-key-file) keyfile=$2 ;; --role) role=$2 ;; --snapshot) snapshot=$2 ;;
    --ssh-password) ssh_password=yes; shift; continue ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift 2
done
for v in host ip gw dns disk user passfile keyfile role; do
  [ -n "${!v}" ] || { echo "missing --$v" >&2; exit 2; }
done
case "$role" in soc|graylog|sensor) ;; *) echo "role must be soc, graylog or sensor" >&2; exit 2 ;; esac
[ -n "$snapshot" ] || snapshot=$(date -u -d yesterday +%Y-%m-%d)
[[ "$snapshot" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "--snapshot must be YYYY-MM-DD" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)

timedatectl set-ntp true
umount -R /mnt 2>/dev/null || true

# Partitions: 1 GiB EFI, 40 GiB root, the rest data. Separate filesystems let
# /srv and /var/log carry nodev,nosuid,noexec and fill up without stopping the OS.
wipefs -af "$disk"
sgdisk --zap-all "$disk"
sgdisk -n1:0:+1G -t1:ef00 -c1:EFI -n2:0:+40G -t2:8304 -c2:root \
       -n3:0:+20G -t3:8300 -c3:log -n4:0:0 -t4:8300 -c4:data "$disk"
partprobe "$disk"; udevadm settle
p() { if [[ "$disk" =~ nvme ]]; then echo "${disk}p$1"; else echo "${disk}$1"; fi; }
mkfs.fat -F32 -n EFI "$(p 1)"
mkfs.ext4 -q -L root "$(p 2)"
mkfs.ext4 -q -L log "$(p 3)"
mkfs.ext4 -q -L data "$(p 4)"
mount "$(p 2)" /mnt
mkdir -p /mnt/boot /mnt/var/log /mnt/srv
mount -o umask=0077 "$(p 1)" /mnt/boot
mount "$(p 3)" /mnt/var/log
mount "$(p 4)" /mnt/srv

pkgs=(base linux-hardened mkinitcpio openssh sudo nftables audit apparmor
      open-vm-tools vim less ca-certificates curl jq rsync lsof pacman-contrib)
# Pin to the snapshot before pacstrap, which copies this mirrorlist into the new system.
echo "Server = $archive/repos/${snapshot//-//}/\$repo/os/\$arch" > /etc/pacman.d/mirrorlist
pacman -Sy --noconfirm archlinux-keyring
[ "$role" = graylog ] && pkgs+=(podman netavark aardvark-dns crun fuse-overlayfs)
pacstrap -K /mnt "${pkgs[@]}"

genfstab -L /mnt > /mnt/etc/fstab
# Harden mount options: data and logs never execute, /tmp is a private tmpfs.
sed -i -E 's#(LABEL=log\s+/var/log\s+ext4\s+)\S+#\1rw,relatime,nodev,nosuid,noexec#' /mnt/etc/fstab
if [ "$role" != graylog ]; then
  sed -i -E 's#(LABEL=data\s+/srv\s+ext4\s+)\S+#\1rw,relatime,nodev,nosuid,noexec#' /mnt/etc/fstab
else
  # podman keeps container storage under /srv, which needs exec.
  sed -i -E 's#(LABEL=data\s+/srv\s+ext4\s+)\S+#\1rw,relatime,nodev,nosuid#' /mnt/etc/fstab
fi
cat >> /mnt/etc/fstab <<'EOF'
tmpfs /tmp tmpfs rw,nodev,nosuid,noexec,mode=1777,size=2G 0 0
tmpfs /dev/shm tmpfs rw,nodev,nosuid,noexec 0 0
proc /proc proc rw,nosuid,nodev,noexec,hidepid=invisible,gid=proc 0 0
EOF

install -m 0755 "$here/harden.sh" /mnt/root/harden.sh
install -m 0600 "$passfile" /mnt/root/dev.pass
install -m 0644 "$keyfile" /mnt/root/keys.pub
arch-chroot /mnt /root/harden.sh "$host" "$ip" "$gw" "$dns" "$user" "$role" "$(blkid -s UUID -o value "$(p 2)")" "$ssh_password"
# arch-chroot bind-mounts resolv.conf, so the resolved stub link is made outside it.
ln -sf ../run/systemd/resolve/stub-resolv.conf /mnt/etc/resolv.conf
rm -f /mnt/root/harden.sh /mnt/root/dev.pass /mnt/root/keys.pub
umount -R /mnt
echo "install done: $host ($role) $ip, pinned to the $snapshot snapshot"
