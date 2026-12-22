#!/usr/bin/env bash
# List the crates in the released programs with their licenses, and the license files they ship. Needs jq.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
out=$(realpath -m "${1:?usage: packaging/notices.sh OUTPUT_DIRECTORY}")
version=$(awk -F'"' '/^version = "/ {print $2; exit}' Cargo.toml)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cargo tree --locked -p secops-server -p secops-agent -p secops-ndr -e normal --target all --prefix none --format '{p}' |
    awk 'NF {sub(/^v/, "", $2); print $1 "\t" $2}' | sort -u > "$work/used"
cargo metadata --locked --format-version 1 |
    jq -r '.packages[] | select(.source) | [.name, .version, .license // "see its license file", (.manifest_path | rtrimstr("/Cargo.toml"))] | @tsv' |
    sort > "$work/all"
awk -F'\t' 'NR == FNR {used[$1 FS $2]; next} ($1 FS $2) in used' "$work/used" "$work/all" > "$work/crates"
[[ -s $work/crates ]]
mkdir "$work/texts"
while IFS=$'\t' read -r name ver _ dir; do
    while IFS= read -r file; do
        sum=$(sha256sum < "$file")
        sum=${sum%% *}
        cp -- "$file" "$work/texts/$sum"
        echo "$name $ver" >> "$work/texts/$sum.crates"
    done < <(find "$dir" -type f -size +0 \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'unlicense*' \) ! -name '*.rs' ! -name '*.py' ! -name '*.go' | sort)
done < "$work/crates"
mkdir -p "$out"
{
    printf 'Airgap SecOps %s\nThird-party notices\n\n' "$version"
    printf 'The Rust crates in the server, the agent and the network sensor, for every system they are built for.\nTheir license files follow the index. Identical texts are grouped.\n\n'
    awk -F'\t' '{print $1 " " $2 "   " $3 "   https://crates.io/crates/" $1 "/" $2}' "$work/crates"
    for names in "$work"/texts/*.crates; do
        printf '%s\t%s\n' "$(head -1 "$names")" "$names"
    done | sort | cut -f2 | while IFS= read -r names; do
        printf '\n===========================================================================\n'
        uniq "$names"
        echo
        tr -d '\r' < "${names%.crates}"
    done
} > "$out/THIRD-PARTY-NOTICES.txt"
