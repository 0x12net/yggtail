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

## D-06 [x] ipv6rwc test: a delayed probe can outlive the deny phase
- found: 2026-12-10, task 17.4 | repro: `go test -race ./...`, TestManifestPacketPolicy
- expected / actual: after allowing the sender, the test reads its subnet probe (payload 2) / the first delivered packet had payload 1. The test sends repeated probes until the first rejection and switches the filter while later probes can still be in flight.
- fix: block 17 audit, TestManifestPacketPolicy skips in-flight deny-phase probes.

## D-05 [x] core test: global DNS resolver override races background dials
- found: 2026-12-10, task 16.9 | repro: full core race run with TestPeerFilterAfterResolution
- expected / actual: a test's DNS override affects only its instance / a background dial reads the global function concurrently with the test assignment
- fix: task 16.9, TestPeerFilterAfterResolution uses a per-instance immutable resolver override.

## D-04 [x] cmd/yggtail: some valid network IDs are read as numbers in HJSON
- found: 2026-12-09, task 14.2 | repro: `net init --id 31e450` followed by
  `net add-node --name n1 --generate-key` in the same admin directory
- expected / actual: the six-digit hexadecimal ID stays a string / the
  manifest loader rejects the numeric field. Random IDs can hit this in
  `TestInitCreatesAdminFile`.
- fix: task 15.2, TestNumericLookingNetworkID, TestPreviouslyUnquotedNetworkID
  and TestNumericIDOnlyInEditableSource

## D-03 [x] linkmgr test: push completion races a direct manager step
- found: 2026-12-09, task 14.1 | repro: intermittent under
  `go test -race ./src/yt/linkmgr -run TestPushOnlyWithoutLinks`
- expected / actual: the test serializes manager steps with push completion /
  the race detector observed a map read in the test's direct call to
  `Manager.step` concurrent with `pushFirst` completion.
- fix: task 15.1, TestPushOnlyWithoutLinks

## D-02 [x] cmd/yggtail: text output prints `<nil>` and empty fields
- found: 2026-12-06, owner's review of `status`, `peers`, `nodes` | repro:
  `yggtail nodes` on a manifest with a node without `domains`
- expected / actual: an empty list reads as empty / `domains: <nil>` (a nil
  slice becomes JSON `null`, and `display` prints it with `%v`);
  `status` always prints `acl error:` with an empty value
- fix: task 13.3, TestDisplayNilListsAndEmptyFields

## D-01 [x] ironwood (upstream): data race in `network.Debug.GetPeers`
- found: 2026-12-04, block 4 (relay failover timing) | repro: race detector
  on the link ownership regression in `src/core` that reads the public peer
  snapshot while a peer updates its timing fields
- expected / actual: no race / concurrent read of the latency fields
- fix: task 16.1, TestGetPeersDuringQUICChurn.
