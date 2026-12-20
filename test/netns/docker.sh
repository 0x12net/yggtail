#!/usr/bin/env bash
# Run the netns bench as root inside a privileged container, for hosts where
# the bench user has Docker but no root. Arguments go to the test binary,
# e.g. "docker.sh -test.run 'TestManifestNetwork|TestDNSAndACL'".
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$repo" && CGO_ENABLED=0 go build -o "$work/yggtail" ./cmd/yggtail &&
    CGO_ENABLED=0 go build -o "$work/yggdrasil" ./cmd/yggdrasil &&
    CGO_ENABLED=0 go test -c -tags netns -o "$work/netns.test" ./test/netns &&
    CGO_ENABLED=0 go test -c -tags netns -o "$work/acl.test" ./src/yt/acl)
image=$(docker build -q "$here")
docker run --rm --privileged --network none --pids-limit 4096 \
    -e YGGTAIL_BIN=/bench/yggtail -e YGGDRASIL_BIN=/bench/yggdrasil -e YT_ACL_TEST_BIN=/bench/acl.test -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$work:/bench:ro" -v "$here:/netns:ro" -w /netns "$image" /bench/netns.test -test.v -test.timeout 60m "$@"
