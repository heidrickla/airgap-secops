#!/usr/bin/env bash
# Run as an unprivileged user with Arch base-devel. Only the verified payload is repackaged.
set -euo pipefail
umask 022
deb=$(realpath "${1:?usage: packaging/arch.sh FILE.deb OUTPUT_DIRECTORY}")
out=$(realpath -m "${2:?output directory}")
[[ ${deb##*/} =~ ^airgap-secops_([0-9]+\.[0-9]+\.[0-9]+)-([1-9][0-9]*)_amd64\.deb$ ]]
version=${BASH_REMATCH[1]} release=${BASH_REMATCH[2]}
read -r digest file < "$deb.sha256"
[[ "$file" == "${deb##*/}" && "$digest" =~ ^[0-9a-f]{64}$ ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
install -Dm644 "$deb" "$work/secops.deb"
cd "$work"
printf '%s  secops.deb\n' "$digest" | sha256sum --strict --check -
bsdtar -xOf secops.deb control.tar.xz | bsdtar -xf - ./control
grep -Fxq 'Package: airgap-secops' control
grep -Fxq 'Architecture: amd64' control
grep -Fxq "Version: $version-$release" control
printf "pkgver=%s\npkgrel=%s\nsha256sums=('%s')\n" "$version" "$release" "$digest" > PKGBUILD
cat > secops.install <<'EOF'
post_install() {
    echo "To set up or check the console, run sudo airgap-secops setup."
}
post_upgrade() {
    echo "When ready, restart airgap-secops and run sudo airgap-secops setup --check."
}
EOF
cat >> PKGBUILD <<'EOF'
pkgname=airgap-secops
pkgdesc='Self-hosted security event console. Run sudo airgap-secops setup after installation.'
arch=('x86_64')
license=('MIT')
install=secops.install
depends=('glibc>=2.35' 'systemd' 'coreutils' 'shadow' 'util-linux' 'iproute2')
options=('!strip' '!debug')
source=('secops.deb')
noextract=('secops.deb')
package() {
    bsdtar -xOf "$srcdir/secops.deb" data.tar.xz | bsdtar -xpf - -C "$pkgdir" ./usr
    install -Dm644 "$pkgdir/usr/share/doc/$pkgname/copyright" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
    rm -- "$pkgdir/usr/share/doc/$pkgname/copyright"
}
EOF
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(stat -c %Y control)}
export PKGDEST="$work"
makepkg --clean --noconfirm --nosign --nodeps
package="airgap-secops-$version-$release-x86_64.pkg.tar.zst"
install -Dm644 "$package" "$out/$package"
(cd "$out" && sha256sum "$package" > "$package.sha256")
