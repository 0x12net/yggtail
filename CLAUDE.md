# yggtail - agent rules

A Tailscale replacement without a coordination server, built as a fork of
yggdrasil-go: a closed peer-to-peer network whose members, names and ACL come
from a root-signed manifest. Linux only. Also follow `CLAUDE.local.md` if
present.

## Rules

- **Code is the authority for behavior**; each package's `doc.go` says what
  it is for and why it is built that way. **The spec (`docs/spec/`, start at
  `README.md`) is the authority for** security invariants (13), decisions
  (2, 15), fork rules (3, 11) and wire formats and protocols (5, 6). A change
  that breaks an invariant, reverses a decision or changes a wire format
  needs the owner's decision and updates the spec in the same commit; a new
  design decision goes to section 15; a changed purpose or rationale goes to
  the package's `doc.go`.
- **Security invariants** (`docs/spec/13-security.md`) hold after every change.
  Threat model: root keys are trusted; everything else is in scope, except
  that a member wasting other members' resources is removed, not limited.
- **Upstream code** (`src/core`, `src/ipv6rwc`, `src/multicast`, `src/address`,
  `src/tun`, `src/admin`, ...): logic goes into `src/yt/*` or `yggtail_*.go`;
  upstream files get short call sites marked `// yggtail: <reason>` and listed
  in `docs/spec/11-core-changes.md`. `cmd/yggdrasil`, `cmd/yggdrasilctl`,
  `cmd/genkeys` must keep building; upstream tests stay green. Lint enforces
  the marker.
- **Dependencies** only from `docs/spec/03-fork.md` section 3.3.
- **English only** in tracked files: code, comments, tests, CLI and log
  text, docs, commit messages. Files git ignores are not checked.
- **Tests with every task**: unit tests always; bench tests where the task's
  check names them. A fixed bug gets a regression test.
- **Never** commit keys, invites or signed manifests; never push (only on the
  owner's command); never run a systemd guest container with `--privileged`
  (it takes over the host console, section 15 item 78).
- A bug found but not fixed goes into `DEFECTS.md`; an own idea for an
  improvement goes into `IDEAS.md` (rules at its top), never straight into code.

## Layout

```
cmd/yggtail/        CLI and daemon; user docs in docs/usage.md
src/yt/<pkg>/       yggtail packages; doc.go = purpose and design;
                    table in docs/spec/03-fork.md 3.4
src/core, ...       upstream packages; fork changes: spec 11
src/yt/acl/testdata nft golden files (package acl doc)
contrib/            systemd, OpenRC, BusyBox, deb, apk
test/netns/         netns bench, `go test -tags netns` (spec 14)
test/{init,resolved,proxy,router,upgrade}/  container benches, run.sh each
docs/spec/          invariants, decisions, fork rules, wire formats
PLAN.md             open work and backlog (the only task list)
DEFECTS.md          known bugs
IDEAS.md            proposals waiting for the owner's decision
scripts/            check.sh, status.sh, lint.py, git-hooks/
```

## Commands

- Inner loop: `go test ./src/yt/<pkg>/` (all unit tests take ~5 s).
- `scripts/check.sh --quick`: gofmt, build, vet, unit tests, lint.
- `scripts/check.sh`: + golangci-lint, `-race` (~1 min). Before each commit.
- Heavy benches (netns, containers, fuzz) run only on the owner's command,
  never in CI or hooks: `scripts/benches.py` names those the changes call
  for; `scripts/check.sh --full` adds govulncheck and the whole netns bench.
  A single scenario: `test/netns/docker.sh -test.run 'TestName'`.
  There is no passwordless sudo; use the Docker runners.
- `scripts/status.sh`: branch, plan, defects, worktrees.
- One-time setup: `git config core.hooksPath scripts/git-hooks`.

## Work

- The `run-block` skill is the procedure: planning, tasks, closing a block,
  release, upstream sync. In short: block N lives on `block/N` (from the main
  branch `yggtail`, never deleted), one commit per task `block N.M: ...`; a
  closed block lands on `yggtail` as one squash commit `block N: ...`. A
  fix that changes only Markdown files (not `CHANGELOG.md`) and no
  behavior, decision, invariant or wire format may land on `yggtail`
  directly as `docs: ...`. Git hooks enforce the subjects.
- Work autonomously through a block; stop only for a decision that belongs to
  the owner (scope, protocol or UX choices the spec does not settle).
- `CHANGELOG.md` changes only in a release.
