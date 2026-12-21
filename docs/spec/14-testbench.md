# 14. Test bench (`test/netns/`)

- Bash scripts using `ip netns`, `ip link` (veth), `nft`. Running requires
  root. Heavy benches run only on the owner's command, never in CI or git
  hooks; `scripts/benches.py [base]` names the netns scenarios and container
  benches the changed files call for (section 15, item 180).
- Go tests with the `netns` tag (`sudo go test -tags netns ./test/netns/...`)
  bring up the topology, run `yggtail run` in the namespaces and check the
  scenarios.

Topology:

```
        ns "inet" (public segment 203.0.113.0/24, bridge)
         │            │                │
     pub1 (node)   natA (router)    natB (router)
                     │ LAN 192.168.1.0/24   │ LAN 192.168.2.0/24
                   a1, a2 (nodes)         b1 (node)
```

- **cone NAT:** `masquerade persistent`. Preserves the port and gives
  endpoint-independent mapping.
- **symmetric NAT:** `masquerade random`. A new port for each destination.
- **UPnP:** `miniupnpd` in `natA` (task 4.3).
- **Isolated L2** for multicast: `a1`, `a2` with `natA` disabled.
- **systemd-resolved** for tasks 2.0, 2.6 and 6.13: a separate container
  (`test/resolved/`).
- **Other benches:** `test/router/` (miniupnpd router, task 4.3), `test/init/`
  (systemd, OpenRC and BusyBox containers, tasks 1.11 and 6.12; `YGGTAIL_APK=`
  checks OpenRC with the Alpine package (after its `SHA256SUMS` line),
  including its removal), `test/upgrade/run.sh old.deb new.deb` (package
  upgrade with its restart hint, downgrade, restore, removal and purge;
  protocol break check of stage 6), `test/proxy/` (nginx `stream` +
  `ssl_preread` front sharing 443 with an HTTPS site, task 6.0).
- The scenarios a block's tasks name in `PLAN.md` are written as separate
  tests and run locally before the block closes.
- `test/netns/docker.sh [test flags]` runs the netns bench as root inside a
  privileged container (no systemd in it), for a bench host with Docker but
  without root (section 15, item 77).
- **systemd guests never run with `--privileged`** (`test/init`,
  `test/resolved`, `test/upgrade`): a privileged container shares the host's
  `/dev`, and its systemd takes over the host console and kills the desktop
  session. They run with `-t`, `--cap-add SYS_ADMIN`, `--cgroupns private` and
  an entrypoint that remounts the private cgroup tree read-write; getty,
  logind and vconsole units are masked (section 15, item 78).
- **Fuzzing:** the parsers of member and network input (invites, beacons,
  endpoint records, manifest payload and envelope, NAT and manifest-chunk
  messages, handshake metadata, Ironwood wire packets) have Go fuzz targets
  (`Fuzz*` in `src/yt`, `src/ironwood`, `yggtail_fuzz_test.go` in `src/core`)
  whose seeds run with `go test`. `scripts/fuzz.sh [seconds]` (default 30)
  runs each target for that time and stops at the first failure; it is manual,
  not part of `check.sh` or CI. A finding stays as a seed under the package's
  `testdata/fuzz/` with its fix.
