#!/bin/sh
# Usage: scripts/check.sh [--quick | --full]
#   --quick  gofmt, go vet, unit tests, lint (~15 s). Inner loop, end of a task.
#   default  + golangci-lint and the race detector (~1 min). Before a commit.
#   --full   + the netns bench in a privileged container (test/netns/docker.sh,
#            up to an hour). Before closing a block. Other benches (test/init,
#            test/resolved, test/proxy, test/router, test/upgrade) are run by
#            the task that needs them; see docs/spec/14-testbench.md.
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
go vet -tags netns ./test/...
run() {   # quiet on success, full output on failure
    out=$("$@" 2>&1) || { echo "$out" | grep -v -e '^ok ' -e 'no test files' >&2; exit 1; }
}
run go test ./...
python3 scripts/lint.py

if [ "$mode" != "--quick" ]; then
    if command -v golangci-lint >/dev/null; then
        golangci-lint run ./...
    else
        echo "check: golangci-lint not installed, skipped" >&2
    fi
    run go test -race ./...
fi

if [ "$mode" = "--full" ]; then
    test/netns/docker.sh
fi
echo "check: ok${mode:+ ($mode)}"
