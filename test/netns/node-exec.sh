#!/usr/bin/env bash
set -euo pipefail
# Called inside "ip netns exec", which creates a private mount namespace.
root=$1
shift
mount --make-rprivate /
mount --bind "$root/etc" /etc
mount --bind "$root/lib" /var/lib
mount --bind "$root/run" /run
exec "$@"
