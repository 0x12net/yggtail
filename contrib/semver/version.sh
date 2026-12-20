#!/bin/sh

# The version comes from the highest yggtail release tag merged into HEAD,
# plus the commits since it in git describe form (v1.2.0-5-gabc1234).
# yggtail tags are plain vX.Y.Z from v1.0.0 on; the v0.x tags come from
# upstream yggdrasil-go and are skipped, so a merged upstream tag nearer
# than the last release never wins (spec section 15 item 150). Without a
# release tag it is v0.0.0 plus the commit count and hash; outside a git
# repository (a vendored source archive) it is v0.0.0.
version=v0.0.0
if git rev-parse --git-dir >/dev/null 2>&1; then
  tag=$(git tag --merged HEAD --sort=-v:refname --list 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null |
    grep -E '^v[1-9][0-9]*\.[0-9]+\.[0-9]+$' | head -n 1)
  if [ -n "$tag" ]; then
    count=$(git rev-list --count "$tag..HEAD")
    if [ "$count" = 0 ]; then
      version=$tag
    else
      version="$tag-$count-g$(git rev-parse --short HEAD)"
    fi
  else
    version="v0.0.0-$(git rev-list --count HEAD)-g$(git rev-parse --short HEAD)"
  fi
fi

case "$*" in
  *--bare*)
    # Remove the "v" prefix
    echo "$version" | cut -c 2-
    ;;
  *)
    echo "$version"
    ;;
esac
