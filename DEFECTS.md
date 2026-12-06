# Defects

Known bugs found but not fixed in the task that found them.
`[ ]` open, `[x]` fixed, `[-]` won't fix (say why). Newest first.
Fixing a defect is a task in `PLAN.md` that names its id; every fix gets a
regression test.

Format:

```
## D-NN [ ] package: one-line summary
- found: YYYY-MM-DD, task N.M | repro: minimal input, command or test name
- expected / actual: ...
- fix: task N.M, regression test name (when fixed)
```

---

## D-02 [x] cmd/yggtail: text output prints `<nil>` and empty fields
- found: 2026-12-06, owner's review of `status`, `peers`, `nodes` | repro:
  `yggtail nodes` on a manifest with a node without `domains`
- expected / actual: an empty list reads as empty / `domains: <nil>` (a nil
  slice becomes JSON `null`, and `display` prints it with `%v`);
  `status` always prints `acl error:` with an empty value
- fix: task 13.3, TestDisplayNilListsAndEmptyFields

## D-01 [ ] ironwood (upstream): data race in `network.Debug.GetPeers`
- found: 2026-12-04, block 4 (relay failover timing) | repro: race detector
  on the link ownership regression in `src/core` that reads the public peer
  snapshot while a peer updates its timing fields
- expected / actual: no race / concurrent read of the latency fields
- fix: not ours; Ironwood is not forked (section 3.2). A local patch was tried
  (`a15f8ce`) and reverted (`ecee774`). To be reported upstream.
