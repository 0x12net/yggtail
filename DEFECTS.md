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

## D-30 [x] acl, test: `TestACLExamplesOnWire` is never run by any runner
- found: 2026-12-20, task 23.11 | repro: `test/netns/docker.sh` builds only `./test/netns` (`go test -c -tags netns ./test/netns`), so the scenario in `src/yt/acl/netns_test.go` runs only by hand in the netns image
- expected / actual: the acl `doc.go` says it runs through the netns bench / no runner, CI or `scripts/benches.py` line runs it; task 23.11 ran it by hand (pass).
- fix: task 24.2, netns scenario TestACLExamplesOnWire (test/netns/acl_examples_test.go)

## D-29 [x] node: a subnet router refuses to restart because of its own LAN route
- found: 2026-12-20, task 23.2 | repro: a node with `<subnet>::1/64 dev lan0` (usage 8.7) restarts; `checkRoute` sees a route inside fd<id>::/32 that is not on tun
- expected / actual: the node's own subnet routed to a LAN is no conflict / the start is refused with a prefix conflict.
- fix: task 23.2 and 23.11 (exempt only with `subnet.interfaces` set), TestMeshRouteConflicts

## D-28 [-] trust: a floor manifest signed only outside its own `root_keys` cannot be restored
- found: 2026-12-20, review of task 23.5 | repro: not reproduced, by reading `newer`/`accept` in `src/yt/trust/trust.go`; accept a manifest with `root_keys: {b}` signed only by the then-trusted `a` (allowed by section 15 item 119), then damage the stored envelope
- expected / actual: any trusted envelope of the floor's payload restores the node / restoring needs a signature from a root in the floor's own `root_keys`, so no envelope of that payload does and only `trust reset --manifest-file` recovers it.
- won't fix: owner's decision 2026-12-20; a damaged `trust.json` is recovered with `trust reset --manifest-file` by design, and a hand-off signed only by an outgoing root is a rare rotation step.

## D-27 [x] node, linkmgr: a punch probe that ends can cancel linkmgr's call to the same member
- found: 2026-12-20, review of task 23.10 | repro: not reproduced, by reading `probePeer` in `src/yt/node/nat.go` and `RemoveCall`; the probe's call fails, linkmgr dials the same member on the same URI (same pin), the probe times out and removes the call
- expected / actual: ending a probe removes only the probe's own call / `RemoveCall` matches by URI and pin set, not by caller, so linkmgr's call to that member is closed and its endpoint backed off. Only links to the same member are affected (not D-25). A per-call token returned by `CallPeer` would fix it.
- fix: task 24.1, TestRemoveCallSamePin, TestRemoveCallStaleID, TestCancelKeepsSamePinCall, TestAlreadyConfiguredKeepsNoAttempt, TestProbeRemovesOnlyItsCalls

## D-26 [x] acl: forwarding into tun takes a subnet source from any interface
- found: 2026-12-20, review of the audit (block 23) | repro: by reading the forward chain in `src/yt/acl/testdata/active.nft` (`iifname != tun oifname tun ip6 saddr != <subnet> drop`); on a subnet router with forwarding on, a host on the uplink segment sends a frame to the router's MAC with a member as destination and a source inside the router's /64
- expected / actual: only the LAN behind the node can speak as `subnet:<node>` / any L2 neighbor of any interface of the router can, one way (replies go to the LAN interface).
- fix: task 23.11, TestSubnetInterfaces, TestACLForwardSpoof, TestWarnings, TestMeshRoutingUnroutedSubnet

## D-25 [x] core, node, linkmgr: `RemovePeer` by URI can close a link another call established
- found: 2026-12-20, audit (block 23) | repro: TestRemoveCallKeepsAnotherCallersLink; first found by reading `src/core/link.go` (`RemovePeer`), `probePeer` in `src/yt/node/nat.go`, `linkmgr.cancel`
- expected / actual: ending a punch probe or a cancelled dial removes only its own call / the link that currently holds the URI is closed whatever its key, so a member whose PunchOffer names another member's endpoint can get the later link to that member closed.
- fix: task 23.10, TestRemoveCallKeepsAnotherCallersLink, TestRemoveCallPins, TestCancelKeepsAnotherCallersLink, TestIdleCloseMatchesPin

## D-24 [x] dns: a forwarded query keeps the client's ID and the answer's question is not compared
- found: 2026-12-20, audit (block 23) | repro: not reproduced, by reading `forward` in `src/yt/dns/server.go`
- expected / actual: an upstream answer is relayed only for the question asked, under an ID the node chose / the client's ID goes upstream and any answer with that ID is relayed.
- fix: task 23.9, TestForwardMatchesAnswer, TestForwardQuestionlessError

## D-23 [x] dns: with `firewall: "none"` the resolver serves a query that came over tun with a local source
- found: 2026-12-20, audit (block 23) | repro: a node with an address inside a member's /64 and `firewall: "none"`; that member sends a query whose source is the node's LAN address (kernel delivery confirmed in a namespace, the whole path is by reading)
- expected / actual: the resolver never answers another machine (section 13 item 15) / `localClient` sees an interface address and the query is served and forwarded; the answer goes to the local address.
- fix: task 23.8, TestMeshSourceRefused, TestArrivalCheck, TestRoutedAddr, TestStartFailsClosed

## D-22 [x] ipv6rwc: packet-too-big is sent before the address checks
- found: 2026-12-20, audit (block 23) | repro: a member sends an oversized packet with the node as destination and another member X as source; `readPC` in `src/ipv6rwc/ipv6rwc.go`
- expected / actual: no ICMP for a source the sender does not own / X gets a packet-too-big from the node with up to 472 bytes the sender chose.
- fix: task 23.7, TestPacketTooBigAfterAddressChecks

## D-21 [x] trust: a pushed envelope's payload is parsed before a trusted signature
- found: 2026-12-20, audit (block 23) | repro: push an envelope of an unknown signer; `e.Header()` in `src/yt/trust/trust.go` runs before `pushed` is tested
- expected / actual: nothing of a non-member's payload is read (package trust doc) / the payload (at most 40 KiB) is parsed and discarded; no state changes.
- fix: task 23.6, TestPushedUnknownSignerPayloadUnread

## D-20 [x] trust: the rollback floor pins the hash of a malleable envelope
- found: 2026-12-20, audit (block 23) | repro: append a well-formed entry of an unknown signer to the newest envelope and push it before the original; then damage the stored envelope
- expected / actual: any trusted envelope of the floor's payload restores the node / the variant is accepted and its hash becomes the floor, the original bytes are "not newer", and after damage only the exact variant is taken at that serial.
- fix: task 23.5, TestFloorVariantThenOriginal, TestFloorVariantRestoresDamagedState, TestRelayedVariantNotPenalized

## D-19 [x] natt: four spoofed SSDP answers hide the router's own
- found: 2026-12-20, audit (block 23) | repro: a responder that answers the M-SEARCH with four dead Locations on the gateway address before the router answers (now TestSSDPSpoofedLocationsKeepRouter)
- expected / actual: a spoofed answer with a dead Location does not hide the router (package natt doc) / the read loop stops at four accepted Locations, no mapping is made and leases lapse.
- fix: task 23.4, TestSSDPSpoofedLocationsKeepRouter, TestKnownLocationSurvivesFailure, TestSSDPHangingSpoofedLocationsKeepRouter

## D-18 [x] multicast: a stale or forged beacon with a member's key holds that member's dial slot
- found: 2026-12-20, audit (block 23) | repro: from the member's address send 20 beacons per second with the member's key and a dead port, and the member's real beacon once per second (now TestStaleBeaconKeepsMemberSlot)
- expected / actual: the member's own beacon leads to a dial (section 15 item 134) / the slot id has no port, the dead port is dialed and the real one never is while the stale beacon repeats.
- fix: task 23.3, TestStaleBeaconKeepsMemberSlot, TestBeaconRotatingPortsDoNotDrainReserve, TestBeaconStaleKnownPortAgesOut, TestBeaconCallFailed

## D-17 [x] acl, node: a LAN host's Router Advertisement takes routes to members off tun
- found: 2026-12-20, audit (block 23) | repro: in a namespace with the golden active table, a veth neighbor sends an RA with a prefix option for a member's /64 (L and A set), then answers for the member's address
- expected / actual: mesh addresses are reachable only through tun, and a LAN host cannot speak as a member (section 13 item 10) / the kernel installs an on-link /64 on the LAN interface, the node's connection to the member goes to the LAN in clear and is answered there; without the RA a packet with a member's source is accepted on the LAN address of the machine.
- fix: task 23.2, TestMeshPrefixPinned (netns and acl unit, with task 23.1), TestMeshRouting, TestMeshRoutingRestored

## D-16 [x] ironwood test: TestNeighborFloodLeavesNodeResponsive is timing-bound under load
- found: 2026-12-20, block 21 (workers C, D) | repro: `scripts/check.sh` while other `go test` runs load the host (load average above 20)
- expected / actual: the test passes on any host / it failed twice with a 116 ms wait behind the flood; it passes alone and on rerun.
- fix: task 27.2, TestNeighborFloodLeavesNodeResponsive freezes the credit, waits until the reader is in waitTreeWork, then requires the actors to answer; no latency bound

## D-15 [x] node test: TestPushAcceptAndAnnounce waits 5 s for the announce
- found: 2026-12-20, task 21.6 | repro: `scripts/check.sh` under parallel load; `-race -count=5` alone passes
- expected / actual: the accepted manifest is announced / "accepted manifest not announced" after the 5 s wait, once in two loaded runs.
- fix: task 27.2, TestPushAcceptAndAnnounce: late route probes no longer share (and fill) the channel of the announcement

## D-14 [x] dns test: TestResolvedRetry counts resolvectl calls by time
- found: 2026-12-20, task 21.3 | repro: `scripts/check.sh` under parallel load; `-race -count=3` alone passes
- expected / actual: three resolved calls after registration / only the domain call seen at `server_test.go` (the retry assertion), twice in loaded runs.
- fix: task 27.2, TestResolvedRetry waits for the logged calls and states it checks; the call log is read by offset, not removed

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
