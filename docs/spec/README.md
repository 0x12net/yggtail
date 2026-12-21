# yggtail specification

What the code cannot tell about yggtail, the yggdrasil-go fork described in
`01-goal.md`: security invariants, decisions, fork rules and the wire
contract between nodes. These files are authoritative for those; the code is
authoritative for behavior, and each package's `doc.go` explains its purpose
and design. Where neither settles a question, choose the simplest solution
compatible with section 13 and record it in section 15.

Sections keep their numbers. Sections 4 and 7–10 (architecture, subsystems,
config, CLI, admin API) were removed in block 8: their content is in the
package doc comments (`go doc ./src/yt/<pkg>`), `default.hjson` and
`docs/usage.md`; the address scheme moved to 5.8 and the ACL grammar to
5.3.1. Open work is in [`PLAN.md`](../../PLAN.md); closed work is in git.
"Stage N" and "task N.M" mean block N (blocks 0–7 were called stages):
`git log --grep '^stage N'`; the full old plan: `git show 9608012:PLAN.md`.

| § | File | Authoritative for |
| --- | --- | --- |
| 1 | [01-goal.md](01-goal.md) | goal, platform, out of scope, glossary |
| 2 | [02-decisions.md](02-decisions.md) | the core decisions, one paragraph each |
| 3 | [03-fork.md](03-fork.md) | fork rules, allowed dependencies, package table (3.4) |
| 5 | [05-formats.md](05-formats.md) | keys, envelope, manifest, ACL grammar (5.3.1), endpoint record, state files, invite, address scheme (5.8) |
| 6 | [06-protocols.md](06-protocols.md) | ext messages, gossip, beacons, observed address, hole punching, manifest push, hybrid end-to-end sessions |
| 11 | [11-core-changes.md](11-core-changes.md) | the complete list of changes to upstream packages |
| 13 | [13-security.md](13-security.md) | security invariants; every change keeps them |
| 14 | [14-testbench.md](14-testbench.md) | the benches under `test/` |
| 15 | [15-decisions.md](15-decisions.md) | the numbered log of decisions made while implementing, with their reasons; new decisions go here |

Behavior of a package: its `doc.go` and code. `trust`, `linkmgr`, `natt`,
`acl`, `dns`, `config`, `node` (states, startup, membership, transports,
instances, admin API), `cmd/yggtail` (exit codes, command internals).

## Rules for these files

- English only.
- **Current behavior only.** When a decision changes, rewrite the text;
  do not strike it through (the old text is in git). A section 15 item that
  no longer applies keeps its number as "Removed; see item N", so references
  to later items stay valid.
- Section 15 numbers are never reused or renumbered. Some were skipped and
  never used (140-149, 153-159, 163-169, 172-174, 176-179, 183, 186-187);
  a new item takes the highest number plus one.
- Code is referenced by function or type name, never by line number.
- A change of an invariant, a decision or a wire format updates the matching
  section in the same commit. A new decision gets the next number in
  section 15.
