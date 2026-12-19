# contrib

Maintained and tested by yggtail:

- `systemd/yggtail@.service`, `openrc/yggtail`, `busybox-init/S42yggtail`:
  service files, checked by `test/init/run.sh` (spec section 15 item 139);
- `deb/`, `apk/`, `semver/`: packages built by `.github/workflows/pkg.yml`;
- `docker/`: the container image.

Everything else here comes from upstream Yggdrasil and is kept only so that
upstream merges stay cheap: `ansible/`, `apparmor/`, `fish/`, `freebsd/`,
`logo/`, `macos/`, `mobile/`, `msi/`, `yggdrasil-brute-simple/`, the
`yggdrasil*` units in `systemd/`, `openrc/` and `busybox-init/`, and `build`
and `build.bat` at the top of the tree. They are neither maintained nor
tested here and do not apply to yggtail.
