#!/usr/bin/env bash
# Package the server and its matching UI, rules, playbooks and service.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
binary=$(realpath "${1:?usage: packaging/debian.sh BINARY OUTPUT_DIRECTORY}")
out=$(realpath -m "${2:?output directory}")
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $("$binary" --version) == "airgap-secops $version" ]]
[[ $(readelf -h "$binary") == *"X86-64"* ]] || { echo "Expected an x86-64 Linux binary" >&2; exit 1; }
glibc=$(readelf --version-info "$binary" | awk '/Name: GLIBC_/ {print $3}' | sort -V | tail -1)
[[ "$glibc" == GLIBC_* && $(printf '%s\n' "$glibc" GLIBC_2.35 | sort -V | tail -1) == GLIBC_2.35 ]] ||
    { echo "Build for Linux glibc 2.35 or earlier. See docs/development.md." >&2; exit 1; }
# Generated Rust sources can retain build paths even after stripping symbols.
# The server also contains intentional /home/*/ patterns for monitored files.
if LC_ALL=C grep -aE '/(home|Users)/[^/*[:cntrl:]]+/|/root/\.(cargo|rustup|cache)/' "$binary" >/dev/null; then
    echo "Server includes a home directory. Rebuild with path remapping as in docs/development.md." >&2
    exit 1
else
    [[ $? == 1 ]] || { echo "Could not check server build paths." >&2; exit 1; }
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root="$work/package"
share="$root/usr/share/airgap-secops"
doc="$root/usr/share/doc/airgap-secops"
unit="$root/usr/lib/systemd/system"
install -d -m755 "$root/DEBIAN" "$share" "$doc" "$unit" "$out"
install -Dm755 "$binary" "$root/usr/bin/airgap-secops"
install -m644 LICENSE "$doc/copyright"
install -m644 docs/SETUP.md "$doc/"
sed 's|/usr/local/bin/airgap-secops|/usr/bin/airgap-secops|' deploy/secops/airgap-secops.service > "$unit/airgap-secops.service"
# Only ship tracked assets. Ignore local test output or extra files in a checkout.
git ls-files -z ui rules playbooks | while IFS= read -r -d '' file; do
    [[ -f $file && ! -L $file ]]
    install -Dm644 "$file" "$share/$file"
done
for asset in ui/index.html ui/login.html rules playbooks; do test -e "$share/$asset"; done
cat > "$root/DEBIAN/control" <<EOF
Package: airgap-secops
Version: $version-1
Architecture: amd64
Maintainer: Airgap SecOps <heidrickla@users.noreply.github.com>
Section: admin
Priority: optional
Depends: libc6 (>= 2.35), coreutils, systemd (>= 247), passwd, util-linux, bsdutils, iproute2
Description: Self-hosted security event console
 Run sudo airgap-secops setup after installation to configure the service.
EOF
cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu
if [ "$1" = configure ]; then
    if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
    if [ -e /etc/airgap-secops/config.toml ]; then
        echo "When ready, restart airgap-secops and run sudo airgap-secops setup --check."
    else
        echo "To create your administrator and start the console, run sudo airgap-secops setup."
    fi
fi
EOF
chmod 0755 "$root/DEBIAN/postinst"
package="airgap-secops_${version}-1_amd64.deb"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
dpkg-deb --root-owner-group --threads-max=2 -Zxz -z4 --build "$root" "$out/$package"
(cd "$out" && sha256sum "$package" > "$package.sha256")
