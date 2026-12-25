#!/usr/bin/env bash
# Build the programs of one release for packaging/debian.sh: the server, and the agent and sensor for every kind of computer it serves.
# Name one or more of the systems below to build only their programs.
# Needs cargo-zigbuild with Zig, nasm, and the Rust targets named below.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(realpath -m "${1:?usage: packaging/build.sh OUTPUT_DIRECTORY [linux-x86_64|linux-aarch64|windows-x86_64]...}")
shift
target=${CARGO_TARGET_DIR:-$PWD/target}
export CARGO_TARGET_DIR="$target" CARGO_PROFILE_RELEASE_STRIP=symbols
# Error messages name neutral paths, not the builder's.
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/build/cargo --remap-path-prefix=$PWD=/src/airgap-secops --remap-path-prefix=$target=/build/target"
build() { cargo zigbuild --locked --release "$@"; }
mkdir -p "$out"
[[ $# -gt 0 ]] || set -- linux-x86_64 linux-aarch64 windows-x86_64
for system; do
    case $system in
        linux-x86_64)
            build -p secops-server -p secops-agent -p secops-ndr --target x86_64-unknown-linux-gnu.2.28
            install -m755 "$target/x86_64-unknown-linux-gnu/release/airgap-secops" "$out/" ;;
        linux-aarch64) build -p secops-agent -p secops-ndr --target aarch64-unknown-linux-gnu.2.28 ;;
        windows-x86_64)
            build -p secops-agent --target x86_64-pc-windows-gnu
            install -m644 "$target/x86_64-pc-windows-gnu/release/airgap-agent.exe" "$out/"
            continue ;;
        *) echo "No such system: $system" >&2; exit 1 ;;
    esac
    arch=${system#linux-}
    for program in airgap-agent airgap-sensor; do
        install -m755 "$target/$arch-unknown-linux-gnu/release/$program" "$out/$program-linux-$arch"
    done
done
