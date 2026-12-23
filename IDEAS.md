# Ideas

Proposals nobody has decided on yet: the agent's own, or rough notes of the
owner. Not a task list: an idea becomes work only by the owner's decision,
then it moves to `PLAN.md` (backlog or a block task). Newest first.

Rules:

- Ideas go here, not into code, `PLAN.md` or the spec.
- Record one only when it addresses an evident problem and carries evidence.
  Check this file first; a rejected idea is not proposed again without new
  evidence.
- New ideas are listed in the block report, one line each. Workers and
  reviewers put ideas in their reports; the orchestrator records them here.

Format:

```
## IDEA-NN [ ] title (YYYY-MM-DD)
- problem: what is wrong or missing, with evidence (file:line, test, bench
  measurement, audit finding)
- idea: the change, in a few lines; spec sections it would touch
- cost / risk: size, compatibility, security invariants (section 13) at stake
- decision: owner's answer and date; when accepted, the block/task it became
```

Status: `[ ]` waiting, `[+]` accepted (moved to PLAN.md), `[-]` rejected (say
why, keep the entry so it is not proposed again).

---

## IDEA-10 [ ] Hard fork: stop keeping the upstream core mergeable (2026-12-20)
- problem: the fork pays for mergeability with upstream yggdrasil-go
  (section 3.2) but no longer gets much from it. yggtail cannot talk to
  Yggdrasil nodes (ML-DSA-65 identities, 32-byte IDs, address scheme v2,
  link minor `0xD005`), and Ironwood is already a local fork that a plain
  merge cannot update (`src/ironwood`, the backlog item on a pristine
  import). `upstream/develop` has no commits past the fork point `c26760b`
  (2026-12-02); of its 70 commits in 2026 only a few touch code yggtail
  runs (QUIC close on session failure, multicast read spin), the rest are
  ws/socks, macOS/BSD, mobile, yggdrasilctl, packaging and dependencies.
  The costs are constant: +6322/-206 lines in 60 upstream files, 30 of
  them upstream files rather than `yggtail_*.go`; `// yggtail:` markers,
  their lint and spec 11 as a sync checklist; `cmd/yggdrasil`,
  `cmd/yggdrasilctl`, `cmd/genkeys` must build and upstream tests stay
  green. Every core option keeps an "upstream behavior unchanged" path
  that yggtail never runs (`KeyFilter`, `SharedQUIC`,
  `AuthenticatedHandshake`, address scheme v1, ed25519 identities,
  `tcp`/`ws`/`wss`/`socks`/`unix` transports, the debug protocol, admin
  `addPeer`/`removePeer`), yet it is code to test and to audit. No yggtail
  release exists, so nothing needs compatibility.
- idea: own the core. In blocks, each with tests:
  1. decision in the spec: rewrite 3.2 and 3.3, a new item in section 15,
     spec 11 becomes a short provenance note; drop the marker and upstream
     build rules from `CLAUDE.md`, `scripts/lint.py` and the hooks;
     upstream fixes are then picked by a periodic manual review of
     yggdrasil-go, Ironwood and quic-go for security fixes;
  2. delete `cmd/yggdrasil`, `cmd/yggdrasilctl`, `cmd/genkeys`,
     `contrib/mobile`, upstream packaging and the unused transports;
  3. collapse the dual paths: only ML-DSA, scheme v2 and the authenticated
     handshake; options that are always on become plain behavior; the
     ed25519 path leaves Ironwood; `yggtail_*.go` logic may move back into
     the main files;
  4. optional, last: own module path and package layout (every import
     changes).
- cost / risk: large, touches core and Ironwood; reverses the owner's
  decision of 2026-12-05 (section 3.2). Upstream fixes become manual
  cherry-picks, harder after restructuring. Security invariants
  (section 13) must hold through each step: reviewer on every task, netns
  bench per block. Gain: less code and attack surface, no "without the
  option, upstream behavior" caveats in the spec and audits.
- decision:

## IDEA-09 [-] Reset a manifest reassembly on a total-length mismatch (2026-12-20)
- problem: a solicited neighbor can stall its own manifest request until
  the deadline: a chunk under the right hash with another total length
  fixes the reassembly length, and the real chunks are then refused
  (`addChunk` in `src/yt/node/manifest_chunks.go`; why `FuzzManifestChunks`
  of task 21.3 cannot require completion).
- idea: a chunk whose total length differs from the reassembly's drops the
  reassembly and the request moves to the next neighbor at once.
- cost / risk: small. Only the neighbor's own request is delayed today, and
  a member wasting resources is removed, not limited (section 13 item 10).
- decision: rejected by the owner on 2026-12-23: the same neighbor can cause
  the same delay by not answering at all, so the change removes no attack;
  the loss is one request of at most 10 s, and a member that disturbs others
  is removed, not limited (section 13 item 10).

## IDEA-08 [+] Idle hybrid session manager stops its tick (2026-12-20)
- problem: the hybrid session manager ticks at 40 Hz even without sessions:
  387 ns per tick, about 15 us of CPU and 40 wake-ups per second on an idle
  node (task 21.4, `yggtail_manager_bench_test.go`); wake-ups matter on
  battery devices.
- idea: the loop sleeps while it has no session and no pending work and
  wakes on Write or Receive. Ironwood fork change (spec 11).
- cost / risk: small to medium; a missed wake-up would stall session setup,
  covered by the hybrid tests and netns TestHybridReceiverRestart.
- decision: accepted by the owner on 2026-12-23 and widened to quiet
  sessions, which a linked node always has; task 28.1, section 15 item 189.

## IDEA-07 [-] Re-register split DNS after systemd-resolved restarts (2026-12-18)
- problem: since task 18.17 the 30 s ticker retries a failed registration,
  but when systemd-resolved itself restarts its per-link settings may be
  lost while the node still counts as registered (`registered` in
  `src/yt/dns/server.go`); names under `base_domain` would then go to the
  machine's normal DNS until the next manifest. Not verified.
- idea: the ticker reads `resolvectl dns <tun>` and registers again when the
  setting is gone; first reproduce it in `test/resolved`.
- cost / risk: small; one more `resolvectl` call per 30 s. No invariant at
  stake (invariant 29 is about the resolver's own answers).
- decision: accepted by the owner on 2026-12-20 if a bench reproduces it;
  task 20.3 did not: on systemd 252 (Debian 12) `systemctl restart
  systemd-resolved` keeps the link's DNS server and `~mesh.test` routing
  domain, because resolved restores its per-link settings itself. Not
  needed; `test/init/sandbox.sh` keeps the restart as a regression step.

## IDEA-06 [+] The listener proves its key only after the dialer did (2026-12-18)
- problem: task 18.6 applies `KeyFilter` to the claimed key before the
  listener signs its link proof, which saves the signature for non-members
  but makes the answer a membership oracle: a stranger that completes TLS
  or QUIC learns whether a key it does not own is a member (proof sent, or
  closed without one; section 15 item 129, spec 11 item 1). The listener
  also still signs and sends its 5.3 KB ML-DSA metadata before it reads
  anything (`links.handler` in `src/core/link.go`).
- idea: on inbound, read the dialer's metadata and verify the dialer's proof
  first, with `KeyFilter` on the claim before the verification, then sign
  and send. A refused claim and a bad proof end the same way and the
  listener never signs for an unproven key. No bytes or formats change,
  only the order: spec 11 item 10 (diagram), section 13 invariant 11.
- cost / risk: small in code, but a protocol ordering change in core; the
  dialer waits half a round trip more; the oracle on the dialing side (a
  listener that a member dials) stays unless the dialer drops its early
  check.
- decision: accepted by the owner on 2026-12-19, task 19.5 (done: the proof
  is verified before `KeyFilter`, so a bad proof and a refused claim also
  take the same time).

## IDEA-05 [-] Manifest exchange at the link level (2026-12-10)
- problem: manifest gossip between two neighbors uses ext messages over
  ironwood (spec 6.2), and ironwood looks up the path along the spanning tree
  (`_sendMulticast` in its `network/bloomfilter.go`), not over the direct
  link. When the neighbors are not adjacent in the tree, a malicious member
  between them can drop the lookup and hold back the manifest that removes
  it, by reading the code for up to about 5 min (`routerTimeout`); not
  reproduced. Ext messages are also lost for about 9 s after a link comes up
  while ironwood converges (spec 15 item 86).
- idea: carry `ManifestHave`, `ManifestGet` and `ManifestData` between
  neighbors in their own message type on the authenticated link, outside
  routing and sessions. Routing stays unfiltered by membership (block 16
  design rules). Spec 6.1, 6.2, 11, 13.
- cost / risk: medium. Possible only with ironwood in the tree (task 16.1);
  a new wire message and a larger difference from upstream. The rules for
  `pending`, the 10 s grace, "only on request" and size and rate limits
  (invariants 1, 5, 12, 13) must hold on the new path. Overlaps with the
  chunked transfer of task 16.7. Reproduce the delay on the bench first.
- decision: rejected by the owner on 2026-12-20: the removing manifest already
  arrives by `net publish` over a push connection of its own (section 13
  item 10), so a faster gossip path alone does not pay for a new wire
  message and a larger difference from upstream.

## IDEA-04 [-] Userspace mode (2026-12-06)
- problem: a node needs root, `/dev/net/tun` and nftables; it cannot run in
  an unprivileged container or as a plain user. Listed as stage 5 and out of
  scope in spec 1.3.
- idea: a mode without tun: the node exposes the network as a local SOCKS5
  / HTTP CONNECT proxy and forwards listed local ports into the network;
  incoming traffic reaches only listed local services. Needs a userspace
  TCP/IP stack or a stream-level protocol between nodes.
- cost / risk: large. A netstack (gVisor) is a new dependency (spec 3.3).
  The ACL moves from nft into the process: invariants 6, 16 and 28 are
  stated for nft and tun and need a userspace equivalent; the proxy port
  must not be reachable by other local users (invariant 10 puts them in
  scope).
- decision:

## IDEA-03 [-] Exit node (2026-12-06)
- problem: members cannot send internet traffic through another member, a
  common Tailscale use case. Listed as stage 5 and out of scope in spec 1.3.
- idea: the manifest marks nodes allowed to be exit nodes and an ACL target
  for the internet; a client sets a default route through tun to the chosen
  node, which forwards and masquerades to its uplink.
- cost / risk: large. The network is IPv6 only (spec 1.3): IPv4 internet
  needs IPv4 inside the network or a translator; the exit node turns on host
  forwarding (in IPv6 it is global and disables RA on the uplink) and must
  not forward between its other interfaces; the client needs a route
  exception for its own peer endpoints (otherwise links loop through tun,
  against invariant 7's intent) and DNS without leaks. New invariants in
  13.
- decision: rejected by the owner on 2026-12-20: out of scope (spec 1.3); an
  IPv6-only network makes an exit node need IPv4 inside or a translator,
  host-wide forwarding and leak protection.

## IDEA-02 [ ] LAN devices without yggtail (2026-12-06)
- problem: a LAN behind a node is an admin procedure (spec 15 item 59,
  usage 8.7); printers, NAS boxes and cameras without yggtail cannot be
  named in the ACL. Planned as block 14 on 2026-12-06 (subnet router with
  its own RA, plus a device map with DNAT and stateless IPv4 translation),
  then moved here after review found:
  - stateless RFC 7915 with EAM cannot translate arbitrary IPv6 sources to
    IPv4 (replies of two members with the same source port collide);
    needs stateful NAT64, a per-member pool or a proxy;
  - IPv6 forwarding is host-wide (`all.forwarding`; per-interface only via
    `force_forwarding` on new kernels) and disables RA on the uplink;
  - RA: router lifetime must be 0, then Linux hosts ignore the RIO by
    default (`accept_ra_rt_info_max_plen=0`); the RFC 4862 two-hour rule
    keeps SLAAC addresses after stop;
  - device addresses inside the SLAAC `/64` are covered by `subnet:<node>`
    and can be claimed by any LAN host;
  - IPv4 devices contradict spec 1.3 (no IPv4 inside the network); DNAT
    contradicts invariant 16; the unit needs `CAP_NET_RAW` and sysctl
    write access for every install.
- idea (simplified): devices only, no subnet router mode. The manifest lists
  `devices` of a node (address = hash of the name inside the node subnet,
  selector `node/device` only in `to`, concrete ports only); the node puts
  the device addresses on tun and runs a TCP (later UDP) proxy on the ports
  the ACL allows, dialing the LAN address from `lan.devices { name: ip }`
  in the config. No forwarding, NAT, translator, RA or sysctl; IPv4 and IPv6
  devices alike; "accept only" holds by construction. DNS
  `<device>.<node>.<base_domain>`. Loses ICMP to the device, the client
  source address and dynamic-port protocols. Spec: 5.x, 5.3.1, 13, 15 item
  59, new package `src/yt/lan`.
- cost / risk: medium (about 6 tasks). The proxy must close flows the new
  ACL denies (conntrack revoke alone leaves the LAN leg open), cap
  connections and time out (invariant 9); `lan.devices` targets must not be
  loopback, the host's own, multicast, link-local, overlay or
  `169.254.0.0/16` addresses. Reverses the owner's 2026-12-06 choice of
  both modes and an own RA sender.
- decision: kept as an idea by the owner on 2026-12-20; not scheduled.

## IDEA-01 [+] Pin the golangci-lint version in CI (2026-12-05)
- problem: `.github/workflows/ci.yml` runs golangci-lint-action without
  `version:`, so CI takes the latest release (2.15.0) while
  `scripts/check.sh` uses whatever is installed locally (2.13.1). The newer
  errcheck failed CI on `src/core/yggtail_handshake_test.go:317` although
  the local check passed (block 11.1).
- idea: set `version: v2.15.0` in the lint step and name the same version in
  `scripts/check.sh` (warn on mismatch, or run the pinned Docker image when
  the local binary differs); bump both together.
- cost / risk: two lines plus a version check; lint upgrades become
  deliberate commits. No security invariants involved.
- decision: accepted by the owner on 2026-12-20, task 20.2.
