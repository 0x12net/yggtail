#!/bin/sh
# Usage: scripts/check.sh [--quick | --full]
#   --quick  gofmt, go vet, unit tests, lint (~15 s). Inner loop, end of a task.
#   default  + golangci-lint and the race detector (~1 min). Before a commit.
#   --full   + govulncheck (needs the network) and the whole netns bench in a
#            privileged container (test/netns/docker.sh, up to an hour). Only
#            on the owner's command; scripts/benches.py names the netns
#            scenarios and container benches a change calls for.
set -eu
cd "$(git rev-parse --show-toplevel)"
mode=${1:-}
PATH="$PATH:$(go env GOPATH)/bin"

# Upstream files that upstream itself leaves unformatted.
unformatted=$(gofmt -l cmd src test | grep -v -x -e cmd/genkeys/main.go || true)
if [ -n "$unformatted" ]; then
    echo "check: gofmt needed:" >&2
    echo "$unformatted" >&2
    exit 1
fi
go build ./...
go vet ./...
# Bench code behind build tags must keep compiling.
go vet -tags 'netns resolved mappingbench' ./test/... ./src/yt/natt/
run() {   # quiet on success, full output on failure
    out=$("$@" 2>&1) || { echo "$out" | grep -v -e '^ok ' -e 'no test files' >&2; exit 1; }
}
run go test ./...
python3 scripts/lint.py
run python3 scripts/lint_test.py
run python3 scripts/benches_test.py
run python3 scripts/status_test.py

if [ "$mode" != "--quick" ]; then
    if command -v golangci-lint >/dev/null; then
        # CI pins the version; another release may judge the code differently.
        pinned=$(sed -n 's/^ *version: *\(v[0-9][0-9.]*\) *$/\1/p' .github/workflows/ci.yml | head -n 1)
        installed=$(golangci-lint version 2>/dev/null | sed -n 's/.* version \([0-9][0-9.]*\) .*/v\1/p')
        if [ "$installed" != "$pinned" ]; then
            echo "check: warning: golangci-lint ${installed:-of unknown version} differs from $pinned pinned in .github/workflows/ci.yml" >&2
        fi
        golangci-lint run ./...
    else
        echo "check: golangci-lint not installed, skipped" >&2
    fi
    run go test -race ./...
fi

if [ "$mode" = "--full" ]; then
    if command -v govulncheck >/dev/null; then
        govulncheck ./...
    else
        echo "check: govulncheck not installed, skipped" >&2
    fi
    test/netns/docker.sh
fi
echo "check: ok${mode:+ ($mode)}"
