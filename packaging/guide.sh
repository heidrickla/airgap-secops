#!/usr/bin/env bash
# Print the one-page setup guide of this version to a PDF with Chrome or Chromium.
set -euo pipefail
cd "$(dirname "$0")/.."
out=$(realpath -m "${1:?usage: packaging/guide.sh OUTPUT_DIRECTORY}")
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
for name in google-chrome chromium chromium-browser; do
    chrome=$(command -v "$name") && break
done
[[ -n $chrome ]] || { echo "Install Chrome or Chromium to print the guide." >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sed "s/@VERSION@/$version/g" packaging/guide.html > "$work/guide.html"
mkdir -p "$out"
# The page is the file above, so Chrome needs no sandbox; many build hosts offer none.
"$chrome" --headless=new --no-sandbox --disable-gpu --user-data-dir="$work/profile" --no-pdf-header-footer \
    --print-to-pdf="$work/guide.pdf" "file://$work/guide.html" 2>"$work/log" || { cat "$work/log" >&2; exit 1; }
install -m644 "$work/guide.pdf" "$out/Airgap-SecOps-setup.pdf"
