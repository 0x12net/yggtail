#!/bin/sh
# Usage: scripts/fuzz.sh [seconds]
#   Runs every Go fuzz target of yggtail code for the given time each
#   (default 30): src/yt, cmd/yggtail, yggtail_*_test.go in upstream packages
#   and src/ironwood. Stops at the first failure; the failing input is left
#   under the package's testdata/fuzz/ and becomes a regression seed once
#   committed. A manual tool, not part of check.sh or CI (spec section 14).
set -eu
cd "$(git rev-parse --show-toplevel)"
seconds=${1:-30}
case $seconds in
'' | *[!0-9]*) echo "usage: scripts/fuzz.sh [seconds]" >&2; exit 2 ;;
esac

# Only interesting new inputs are minimized; the default minute stalls the
# targets whose seeds are signed envelopes of several kilobytes.
minimize=200x

targets=$( {
    grep -rl --include='*_test.go' '^func Fuzz' src/yt cmd/yggtail src/ironwood 2>/dev/null || true
    find src -name 'yggtail_*_test.go' -not -path 'src/yt/*' -not -path 'src/ironwood/*' \
        -exec grep -l '^func Fuzz' {} + 2>/dev/null || true
} | while read -r file; do
    sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$file" | while read -r name; do
        echo "./$(dirname "$file") $name"
    done
done | sort -u)

if [ -z "$targets" ]; then
    echo "fuzz: no targets found" >&2
    exit 1
fi
log=$(mktemp)
trap 'rm -f "$log"' EXIT
count=$(echo "$targets" | wc -l)
echo "fuzz: $count targets, ${seconds}s each"
echo "$targets" | while read -r pkg name; do
    echo "fuzz: $pkg $name"
    if ! go test -run '^$' -fuzz "^$name\$" -fuzztime "${seconds}s" -fuzzminimizetime "$minimize" "$pkg" </dev/null >"$log" 2>&1; then
        cat "$log" >&2
        echo "fuzz: FAIL $pkg $name" >&2
        exit 1
    fi
    grep 'execs:' "$log" | tail -n 1
done
echo "fuzz: ok"
