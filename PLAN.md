# Plan

The only task list: the open block and the backlog. How blocks are planned,
executed and closed: the `run-block` skill. Specification: [`docs/spec/`](docs/spec/README.md).

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

No block is open.

## Backlog

Not scheduled. A candidate becomes a task only by the owner's decision.

- Soak test: 12–24 h local run with repeated path changes, resource sampling
  and recovery-time measurement (follow-up of block 4).
- A crash between the two commit writes of package trust cannot strand a
  root change (audit 2026-12-18, P-03; was task 18.4, moved here by the
  owner on 2026-12-18): a manifest signed by a root that it removes leaves
  new roots with the old manifest when the second write fails, and the node
  then refuses that manifest. Needs a choice that reverses section 15 item
  55: write the manifest first and finish the commit in `Open`, or keep
  trust and manifest in one file. Related: `DEFECTS.md` D-07.
- Audit 2026-12-18, waiting for the owner's decision:
  - `net publish` success rule: exit code on partial or stale delivery,
    `--wait` timeout, destinations that are not members of the manifest.
  - Endpoint records with private addresses: dial them only inside the
    node's own prefixes, as punch candidates already are.
  - A pending node dials the cached records of its stored manifest's
    members, or `node` doc says it uses hints only.
  - A member can announce a phantom tree root (section 15 item 114).
  - Instance isolation in the service files: per-instance `ReadWritePaths`,
    readiness (`sd_notify`), `RestartSec`; logs and respawn for OpenRC and
    BusyBox.
  - Upstream leftovers (`build`, `build.bat`, non-Linux `contrib/`, upstream
    units): delete or mark unmaintained.
- Audit 2026-12-18, not scheduled:
  - CLI: `version` command and build stamping (package versions come from
    upstream tags), help with descriptions, errors that name the next step,
    output of destructive commands, `status` without `--id` for the
    `yggtail` group, flag naming.
  - `docs/usage.md`: `net publish` and `--wait`, BusyBox, node key
    replacement, admin directory backup, lost root key, upgrade order,
    `status --json` contract; remove the pre-stage-6 text; the `ssh -t`
    join example.
  - Supply chain: base images by digest, provenance, APK signing key, one
    Go version for CI and packages, actions by SHA, workflow permissions;
    `lint.py` checks dependencies and fails without a base ref; Ironwood
    baseline check in CI; deb purge and dependencies; NOTICE for MPL code.
  - Tests: unit tests for `node` (`tick`, `apply`, `checkFirewall`, NAT,
    admin handlers) and `acl` (`Apply`, `WatchTables`); fuzz targets for
    invites, beacons, endpoint records, NAT messages, chunks and handshake
    metadata; `statefile` tests; ML-DSA benchmarks on the slowest target;
    container benches in scheduled CI.
  - Performance: hybrid sessions under one lock and per-packet policy
    calls; two address hashes per received packet in ipv6rwc; interface
    dump per DNS query and no upstream health memory; per-packet mutex in
    linkmgr `Traffic.Mark`, dial backoff without jitter.
  - Maintainability: split `node.Run` and `syncServices`, document what
    `n.mu` guards; move the Ed25519 helpers of `keys` to tests; a pristine
    Ironwood import commit.
- Known defects: [`DEFECTS.md`](DEFECTS.md); undecided proposals: [`IDEAS.md`](IDEAS.md).
