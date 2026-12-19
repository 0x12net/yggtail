# Plan

The only task list: the open block and the backlog. How blocks are planned,
executed and closed: the `run-block` skill. Specification: [`docs/spec/`](docs/spec/README.md).

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

No block is open.

## Backlog

Not scheduled. A candidate becomes a task only by the owner's decision.

- Simplification review (proposed 2026-12-19, waiting for the owner's
  decision): a table of mechanisms (NAT traversal, two transports, three
  init systems, two system DNS modes, LAN discovery, each limiter) with
  their size and the threat each answers, for the owner to strike out.
- Audit 2026-12-18, not scheduled:
  - CLI: `version` command and build stamping (package versions come from
    upstream tags), help with descriptions, errors that name the next step,
    output of destructive commands, `status` without `--id` for the
    `yggtail` group, flag naming.
  - `docs/usage.md`: node key replacement, admin directory backup, lost root key, upgrade order,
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
