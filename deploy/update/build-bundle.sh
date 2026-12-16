#!/usr/bin/env bash
# Builds the release binaries and signs a bundle on the build host:
#   build-bundle.sh --broker --out dist/ [--min-server 0.1.0] [--migration 'id=what']
#   build-bundle.sh --key /path/outside/the/repo/release.key --out dist/
# --broker signs on a remote signing host over SSH (ssh $SIGN_SSH_HOST "$SIGN_COMMAND", by default
# ssh signer 'release.sign {}'): the key stays on that host and only the manifest goes out; the
# signature must verify with deploy/update/release.pub.
# A key file must live outside the repository; only its path comes in.
set -euo pipefail
key="" broker="" out="" extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    --key) key=$2; shift 2 ;;
    --broker) broker=1; shift ;;
    --out) out=$2; shift 2 ;;
    --min-server|--min-sensor|--min-agent|--migration|--agent-windows) extra+=("$1" "$2"); shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
{ [ -n "$key" ] || [ -n "$broker" ]; } && [ -n "$out" ] || { echo "usage: build-bundle.sh (--broker | --key <private key>) --out <dir>" >&2; exit 2; }
[ -n "$key" ] && [ -n "$broker" ] && { echo "give --broker or --key, not both" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
if [ -n "$key" ]; then
  case "$(realpath "$key")" in "$repo"/*) echo "the private key must live outside the repository" >&2; exit 2 ;; esac
  sign=(--key "$key")
else
  sign=(--signer ssh --signer-arg -oBatchMode=yes --signer-arg "${SIGN_SSH_HOST:-signer}" --signer-arg "${SIGN_COMMAND:-release.sign {\}}" \
        --public "$repo/deploy/update/release.pub")
fi
cd "$repo"
version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)
cargo build --release --locked -p secops-server -p secops-ndr -p secops-agent -p secops-update
mkdir -p "$out"
target/release/airgap-bundle build "${sign[@]}" --version "$version" \
  --server target/release/airgap-secops --sensor target/release/airgap-sensor --agent target/release/airgap-agent \
  --ui ui --rules rules --playbooks playbooks "${extra[@]}" --out "$out/airgap-secops-$version.agb"
