# Plan

The only task list: the open block and the backlog. How blocks are planned,
executed and closed: the `run-block` skill. Specification: [`docs/spec/`](docs/spec/README.md).

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

No block is open.

## Backlog

Not scheduled. A candidate becomes a task only by the owner's decision.

- Measured in task 21.4, not fixed (each under 1-3 % of its path): hybrid
  `Manager.mu` (33 us per parallel write against 28 us serial; the node
  writes from one TUN reader), ipv6rwc address update (2.1 us and 6 allocs
  of a 186 us read path), linkmgr `Traffic.Mark` (304 ns), candidate sort
  (50 us per dial round for 16 endpoints), ACL compile at the limits (19 ms
  per manifest), manifest verify with 8 roots and 250 nodes (26 ms).
- Next upstream sync: a pristine Ironwood import commit (audit 2026-12-18,
  owner's decision of 2026-12-20).
- Known defects: [`DEFECTS.md`](DEFECTS.md); undecided proposals: [`IDEAS.md`](IDEAS.md).
