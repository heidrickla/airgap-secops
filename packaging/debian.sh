#!/usr/bin/env bash
# Package the server, its UI, rules, playbooks and service, and the agent and sensor programs it offers.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
usage="usage: packaging/debian.sh PROGRAMS_DIRECTORY OUTPUT_DIRECTORY (packaging/build.sh fills the first)"
programs=$(realpath "${1:?$usage}")
out=$(realpath -m "${2:?$usage}")
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $("$programs/airgap-secops" --version) == "airgap-secops $version" ]]
fail() { echo "$1" >&2; exit 1; }
# check FILE MACHINE GLIBC: this version, for this processor, and for a C library no newer than this.
check() {
    local file="$programs/$1" glibc
    [[ -f $file ]] || fail "$1 is missing. Build the programs with packaging/build.sh."
    if [[ $2 != Windows ]]; then
        [[ $(readelf -h "$file") == *"$2"* ]] || fail "$1 is not a Linux program for $2"
        glibc=$(readelf --version-info "$file" | awk '/Name: GLIBC_/ {print $3}' | sort -V | tail -1)
        [[ $glibc == GLIBC_* && $(printf '%s\n' "$glibc" "GLIBC_$3" | sort -V | tail -1) == "GLIBC_$3" ]] ||
            fail "$1 needs a newer glibc than $3. See docs/development.md."
    fi
    # Error messages name source files by path, even after stripping symbols. Only such paths
    # count: the programs also name /home itself, next to other text.
    if LC_ALL=C grep -aE '/(home|Users)/([[:alnum:]_.@+-]+/)+[[:alnum:]_.-]+\.(rs|c|h|cc|cpp)|/root/\.(cargo|rustup|cache)/' "$file" >/dev/null; then
        fail "$1 includes a home directory. Rebuild with path remapping as in docs/development.md."
    else
        [[ $? == 1 ]] || fail "Could not check the build paths of $1."
    fi
}
check airgap-secops X86-64 2.35
agents=(airgap-agent-linux-x86_64 airgap-sensor-linux-x86_64 airgap-agent-linux-aarch64 airgap-sensor-linux-aarch64 airgap-agent.exe)
for name in "${agents[@]}"; do
    case $name in
        *x86_64) check "$name" X86-64 2.28 ;;
        *aarch64) check "$name" AArch64 2.28 ;;
        *) check "$name" Windows - ;;
    esac
    # Every one of them names itself to the server this way.
    LC_ALL=C grep -aqF "airgap-agent/$version" "$programs/$name" || fail "$name is not version $version"
done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root="$work/package"
share="$root/usr/share/airgap-secops"
doc="$root/usr/share/doc/airgap-secops"
unit="$root/usr/lib/systemd/system"
install -d -m755 "$root/DEBIAN" "$share" "$doc" "$unit" "$out"
install -Dm755 "$programs/airgap-secops" "$root/usr/bin/airgap-secops"
# The server hands these to the computers people add from its console.
for name in "${agents[@]}"; do install -Dm644 "$programs/$name" "$share/agents/$name"; done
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
