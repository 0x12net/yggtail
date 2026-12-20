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

## D-16 [ ] ironwood test: TestNeighborFloodLeavesNodeResponsive is timing-bound under load
- found: 2026-12-20, block 21 (workers C, D) | repro: `scripts/check.sh` while other `go test` runs load the host (load average above 20)
- expected / actual: the test passes on any host / it failed twice with a 116 ms wait behind the flood; it passes alone and on rerun.

## D-15 [ ] node test: TestPushAcceptAndAnnounce waits 5 s for the announce
- found: 2026-12-20, task 21.6 | repro: `scripts/check.sh` under parallel load; `-race -count=5` alone passes
- expected / actual: the accepted manifest is announced / "accepted manifest not announced" after the 5 s wait, once in two loaded runs.

## D-14 [ ] dns test: TestResolvedRetry counts resolvectl calls by time
- found: 2026-12-20, task 21.3 | repro: `scripts/check.sh` under parallel load; `-race -count=3` alone passes
- expected / actual: three resolved calls after registration / only the domain call seen at `server_test.go` (the retry assertion), twice in loaded runs.

## D-13 [x] multicast: a replayed beacon takes the dial slot of the member at that address
- found: 2026-12-18, task 18.23 | repro: `go test -count=1 -run TestBeaconReplayKeepsMemberSlot ./src/multicast/`
- expected / actual: a beacon with a member's own key and port from that member's address leads to a dial / a stranger's replayed beacon from the same address costs a dial (about 11 ms) and holds the ten second slot, so the member is not dialed. With spoofed sources each new source also costs a `GetPeers` and a dial (table cap 4096 per 10 s); that part needs raw sockets and is not reproduced.
- fix: task 19.2, TestBeaconReplayKeepsMemberSlot, TestBeaconDialBudgetIsShared

## D-12 [-] ironwood: unverifiable path notifications empty the delivering neighbor's verify budget
- found: 2026-12-18, task 18.23 | repro: `YGGTAIL_KNOWN_DEFECTS=1 go test -count=1 -run TestNotifyFloodKeepsHonestNotifies ./src/ironwood/network/` (test removed in task 19.1)
- expected / actual: a correctly signed notification of a known source arrives after a flood of garbage over the same neighbor / the budget (128/s, burst 256) is charged before the signature check, 512 garbage notifications empty it in under 4 ms and the honest one is dropped; a single-homed node stops learning and refreshing paths.
- won't fix: owner's decision 2026-12-19, task 19.1: a member's attacks on availability are answered by removal (section 13 item 10, section 15 item 133); the removing manifest still arrives, TestNeighborFloodLeavesNodeResponsive.

## D-11 [-] ironwood: relayed tree announcements spend the delivering neighbor's own tree budget
- found: 2026-12-18, task 18.23 | repro: `YGGTAIL_KNOWN_DEFECTS=1 go test -count=1 -run TestRelayedAnnouncementsSpareNeighborTreeBudget ./src/ironwood/network/` (test removed in task 19.1)
- expected / actual: announcements a neighbor relays for remote nodes do not consume the budget of its own tree messages, and traffic behind them is not delayed / 543 relayed announcements empty the neighbor's verify bucket (256/s, burst 1024), its own announcement gets no credit, and a traffic frame behind 128 more waits 1.0 s, because the link reader sleeps for credit. One member with up to 256 phantom IDs can hold a link in permanent lag.
- won't fix: owner's decision 2026-12-19, task 19.1: a member's attacks on availability are answered by removal (section 13 item 10, section 15 item 133); the removing manifest still arrives, TestNeighborFloodLeavesNodeResponsive.

## D-10 [x] node: a trickled push body holds a concurrency slot for 10 s
- found: 2026-12-18, task 18.9 | repro: four sources in distinct `/64`s send the length prefix, then one byte per second
- expected / actual: a push that makes no progress loses its slot early (a deadline that follows the declared size) / each holds one of the 4 slots for the fixed 10 s, so pushes of others are refused meanwhile.
- fix: task 19.3, TestPushTricklingSources, TestPushBodyDeadline

## D-09 [-] ironwood hybrid: Probe retries to dead destinations drain the shared retransmit budget
- found: 2026-12-18, review of task 18.20 | repro: local demand to about 100 unreachable members, then a setup to a live peer that loses one flight
- expected / actual: retries of attempts that hold no slot use a budget of their own / they share the setup partition's 64/s retransmit bucket, so the live attempt cannot retransmit until it refills. Not measured.
- won't fix: owner's decision 2026-12-19, task 19.1: a member's attacks on availability are answered by removal (section 13 item 10, section 15 item 133); the removing manifest still arrives, TestNeighborFloodLeavesNodeResponsive.

## D-08 [x] node: `tls` observations of a member with two `tls` links are dropped
- found: 2026-12-18, task 18.10 | repro: a member linked over IPv4 and IPv6 `tls` reports observed addresses; `acceptObservations` in `src/yt/node/nat.go`
- expected / actual: the rows count for that member (since task 18.10 the count is per member key) / `tls` rows carry no link ID, are treated as ambiguous and dropped, so dual-stack members never back a `tls` observed address.
- fix: task 19.9, TestTLSObservedLinkID, TestOneMemberWithTwoLinksPlantsNothing

## D-07 [x] trust: a failing `manifest.signed` write repeats the whole commit on every offer
- found: 2026-12-18, review of task 18.3 | repro: a nearly full disk where `trust.json` fits and the envelope does not; push or relay the newest envelope repeatedly
- expected / actual: the node backs off after a failed second write / each offer rewrites and syncs `trust.json` and flushes the unknown-signer cache again; a non-member can repeat it over push. Related to task 18.4.
- fix: task 19.4, TestCommitWriteFailure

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
