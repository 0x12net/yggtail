#!/bin/sh

# The version comes from the nearest vX.Y.Z tag. Without one (a clone without
# tags), it is v0.0.0 plus the commit count and hash, in git describe form;
# outside a git repository (a vendored source archive) it is v0.0.0.
if ! version=$(git describe --tags --match="v[0-9]*\.[0-9]*\.[0-9]*" 2>/dev/null); then
  if git rev-parse --git-dir >/dev/null 2>&1; then
    version="v0.0.0-$(git rev-list --count HEAD)-g$(git rev-parse --short HEAD)"
  else
    version=v0.0.0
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
