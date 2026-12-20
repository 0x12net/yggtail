#!/bin/sh
# Check src/ironwood/upstream.sha256 against the upstream Ironwood revision
# named in src/ironwood/ORIGIN (line 1: repository, line 2: revision).
# Needs the network, so CI runs it and scripts/check.sh does not. The pristine
# files are hashed after the import path rewrite of the import (see the Upstream
# sync part of the run-block skill), and LICENSE and COPYRIGHT must match
# byte for byte.
set -eu
cd "$(git rev-parse --show-toplevel)"
origin=src/ironwood/ORIGIN
repo=$(sed -n 1p "$origin")
rev=$(sed -n 2p "$origin")
case "$repo" in https://*) ;; *) echo "ironwood-baseline: bad repository in $origin" >&2; exit 1 ;; esac
case "$rev" in *[!0-9a-f]*|"") echo "ironwood-baseline: bad revision in $origin" >&2; exit 1 ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
git -C "$tmp" fetch -q --depth 1 "$repo" "$rev"
git -C "$tmp" checkout -q FETCH_HEAD
test "$(git -C "$tmp" rev-parse HEAD)" = "$rev" || { echo "ironwood-baseline: fetched revision differs from $rev" >&2; exit 1; }
bad=0
while read -r digest path; do
    up=${path#src/ironwood/}
    got=$(sed 's|github.com/Arceliar/ironwood|github.com/yggdrasil-network/yggdrasil-go/src/ironwood|g' "$tmp/$up" | sha256sum | cut -d ' ' -f 1)
    if [ "$got" != "$digest" ]; then
        echo "ironwood-baseline: $path differs from upstream $rev" >&2
        bad=1
    fi
done < src/ironwood/upstream.sha256
for f in LICENSE COPYRIGHT; do
    cmp -s "$tmp/$f" "src/ironwood/$f" || { echo "ironwood-baseline: src/ironwood/$f differs from upstream $rev" >&2; bad=1; }
done
[ "$bad" = 0 ] || exit 1
echo "ironwood-baseline: ok ($(wc -l < src/ironwood/upstream.sha256 | tr -d ' ') files at $rev)"
