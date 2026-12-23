# 15. Decisions made during implementation

The numbered log of decisions taken while the specification was detailed and
the code written: what was chosen and why. Section 2 holds the core
decisions; an item here may be revisited with the owner like any decision.
Numbering rules: [README](README.md#rules-for-these-files).

1. A single binary `yggtail` (daemon and CLI). The upstream Go module is not
   renamed.
2. TOFU and `join --bootstrap` are removed (owner's decision): nodes join only
   via an invite. (`join --manifest` for the first node was removed by item
   68.) The daemon always starts with a ready `trust.json`.
3. Ext messages are a single type `0x80` with subtypes and a JSON body except
   manifest chunk exchange (§6.2). The body limit is 60 KiB. The manifest
   payload remains limited to 40 KiB and its envelope is transferred in
   chunks. List responses are split into several messages.
4. Key fingerprint: 20 base32 characters (RFC 4648, a–z and 2–7) of SHA-256,
   in groups of 4.
5. The beacon has not only a MAC but also encryption of the port (AEAD
   XChaCha20-Poly1305), so that beacons cannot be linked to each other by
   port.
6. The resolver always listens on the node address (port 53 or `auto:<port>`)
   and answers only queries from its own machine; an ACL rule additionally
   closes the port to the network. The `127.90.<id>.53` option was rejected:
   resolved cannot reach a loopback server through a socket bound to tun.
7. For names from the manifest we answer only AAAA with the node address.
   Subnet addresses are not served in DNS (this used to be an option).
8. After an ACL change, only conntrack entries forbidden by the new rules are
   deleted; new TCP without SYN is dropped. The limitation for UDP is
   described in package acl.
9. The `acl` field is mandatory (owner's decision); `net init` writes an
   "allow-all" rule. An empty array means everything is denied.
10. Hole punching: the client is the side with the smaller key; probe packets
    are non-QUIC (first byte `0x00`).
11. UPnP: if the port is taken, +1…+9 are tried, then `AddAnyPortMapping`. PCP
    is not implemented.
12. Integration with resolved and nftables is via `resolvectl` and `nft`,
    without D-Bus and nftables netlink libraries.
13. The local Debian test bench (systemd-resolved 252.39, task 2.0) confirmed
    that a link with `~.` receives unmatched queries exclusively over a
    default-route-only link. Resolvers on the local tun address answered on
    port 53 and via `[addr]:5353`. With `~.` on two links, both received the
    same query; the first successful answer was returned. The same bench
    verified the running DNS server in `domains`, `all` and `off` modes (task
    2.6), routing updates after manifest changes, and cleanup after shutdown.
    Run `test/resolved/run.sh` to repeat the probes.
14. Removed; see item 53.
15. Duplicate links (including from blind beacons) are closed by the node with
    the larger key: it closes its own outgoing links when an incoming one
    exists.
16. Bootstrap hints are stored in `peers.cache.bootstrap` (up to 8), survive
    restarts and are used only when there are no links.
17. The admin API is accessible only to root and the `yggtail` group.
18. Known limitation: there is no synchronization between multiple admins.
    (The former "two networks with the same id cannot coexist on one machine"
    practically disappears with the random 24-bit id, item 57.)
19. Removed; see item 54.
20. Unencrypted TCP is not used at all (owner's decision): neither as a
    listener, nor in endpoints, nor for outgoing connections.
21. Proxies for outgoing connections are not supported (owner's decision):
    neither a config parameter nor `ALL_PROXY`/`NO_PROXY`; the
    `socks`/`sockstls` schemes are forbidden.
22. Removed; see item 54.
23. The manifest field `network.dns` is renamed to `network.nameservers`
    (owner's decision), for consistency with `dns.nameservers` in the local
    config.
24. Removed; see item 58.
25. The ACL gets the `subnet:*` selector — subnets of all nodes; "allow all" =
    `to: ["*", "subnet:*"]`. The rule from `net init` opens only nodes, not
    subnets.
26. Until a subsystem is implemented, its config fields have no effect; in
    stage 1 only `firewall: "none"` is allowed (section 12).
27. The commented local config template is part of the product (owner's
    decision): `src/yt/config/default.hjson` via `go:embed`; `join` creates
    the config from it, `config default` prints it; a test keeps the template
    in sync with `config.Default()`.
28. Endpoint records are forwarded immediately upon receiving a new record (to
    all neighbors except the source), like the manifest; the periodic
    `EndpointDigest` is a safety net.
29. A node removed from the manifest receives the new manifest before its
    links are closed (owner's decision): new links with its key are refused at
    once, existing ones are kept for a 10 s grace in which it may still fetch
    the manifest, and closed when the grace ends (package node).
30. `ManifestData` is processed only as a response to the node's own
    `ManifestGet`; unsolicited envelopes are dropped (owner's decision,
    section 6.2).
31. Own beacons are dropped by source address (the machine's interface
    addresses), since the v1 beacon contains no key (section 6.4). Beacon v2
    (task 6.4) also drops them by key.
32. Only core, ipv6rwc and tun use the global address scheme; `src/yt/*` code
    computes addresses with pure functions taking an explicit network id. For
    `address` tests — `resetNetworkForTest()` (section 5.8; was
    `resetPrefixForTest()` before item 57).
33. The ACL rule that closes the DNS resolver to the network uses the actual
    node address and resolver port and is generated only with
    `dns.enabled: true` (package acl).
34. A node's readiness for hole punching is announced by the `punch` field in
    the endpoint record (owner's decision, section 5.4).
35. Decryption of beacons by members and removed nodes (they know the root
    public key) is an accepted limitation (owner's decision, section 6.4).
36. The upstream init systems are supported: systemd, OpenRC, BusyBox init
    (owner's decision). `join` only prints the start commands for the detected
    system (item 63).
37. systemd-resolved is not required; the integration is the explicit field
    `dns.system` (item 58). `join` sets `"off"` in the new config if resolved
    is not found.
38. Default is `dns.system: "resolved"` (owner's decision, like Tailscale's
    split DNS): only the network's domains go to the resolver, the machine's
    other DNS does not depend on yggtail.
39. Removed; see item 54.
40. `config check` accepts either an explicit file or an instance ID.
    `config default --json` prints the effective defaults as a JSON object.
41. Removed; see item 55.
42. A second initial manifest announcement four seconds after a link appears
    lets the encrypted session finish establishing before waiting for periodic
    reconciliation.
43. The firewall also drops new TCP packets without SYN on mesh-bound output
    and forwarded egress. This prevents a server keepalive from recreating a
    revoked conntrack flow in the reverse direction.
44. Until a peer first advertises its serial, repeat the initial Have after
    session establishment. Exchange endpoint digests on activation and
    convergence to recover records missed while pending.
45. Direct-link activity sampling discounts control traffic by checking
    traffic at the IPv6 packet boundary. Gossip alone cannot keep an idle
    direct link open.
46. ObservedResp carries a transport array `t` parallel to the addresses in
    `a`, so each observed port is tied to its transport when peers have
    several link types; rows are attributed by link ID (item 137).
47. Root keys are outside the threat model (owner's decision, stage 6).
    Consequently there is no k-of-n root threshold, `base_domain` and external
    `domains` keep their routing behavior, and `net init`/`net sign` keep
    trusting an existing `root.key`.
48. The authenticated link handshake is one mechanism for all transports: a
    challenge-response signature in the metadata exchange. The channel binding
    is a TLS exporter for `tls` and `quic`, the only transports after item 53.
    This breaks link compatibility with earlier yggtail builds; the whole
    network is upgraded together (owner's decision).
49. The invite KDF is scrypt N=2¹⁶ (64 MiB, the ceiling for small routers);
    the decoder accepts log2n 15–16 (task 18.15). Invite format: item 68.
50. There is no bound on how far ahead a manifest serial may be (owner's
    decision, 2026-12-05); a serial pushed ahead by mistake is fixed with
    `trust reset`.
51. Beacon replay protection relies on key pinning (stage 6, task 6.4), not on
    timestamps or signatures in the beacon.
52. Removed; see item 53.
53. WebSocket (`ws`, `wss`) is removed (owner's decision, 2026-12-05, task
    6.0). Its only purpose was to sit behind a reverse proxy; `tls` with SNI
    passthrough covers that, keeps TLS end-to-end with channel binding and
    needs no trusted proxy–node segment. Lost: hosting behind an HTTP-only CDN
    or proxy. Upstream ws code in core is left untouched and unreachable.
54. DNS rework (owner's decision, 2026-12-05, task 6.13). Regular expressions
    in `domains`, the regex suffix derivation, the public TLD list and `all`
    mode (`~.`) are removed; `domains` holds exact names (only that name) and
    wildcards (names under the suffix, not the suffix). The forwarder stays so
    that minimal systems can point `/etc/resolv.conf` at the node: upstream is
    `network.nameservers` from the manifest, or the local `dns.nameservers`,
    which replaces it when not empty; the `system` keyword and reading
    `resolv.conf` are removed. `dns.systemd_resolved` became `dns.system`
    (item 58); with `"resolved"` the network's domains and the two reverse
    zones of the network (section 5.8) are registered, so PTR lookups for
    network addresses reach the resolver and do not leak to external DNS.
55. The stored manifest is not re-verified at startup (owner's decision,
    2026-12-05, task 6.14). It was verified when accepted, and the state
    directory is `0700` root, whose compromise is out of scope anyway. This
    removes the rotation receipt of item 41: the roots may have rotated away
    from its signer. Envelopes received from the network, manifests inside
    invite files and files passed to `trust reset --manifest-file` are always
    verified.
56. The `stale-trust` state is replaced by a "missed rotation" record in
    `status` (owner's decision, 2026-12-05, task 6.7): same information, no
    threshold, timer or extra state.
57. Address scheme v2 (owner's decision, 2026-12-05, task 6.15): `fd` + 24-bit
    random network id + 4-bit type (0 nodes, 1 subnets) + hash bits of the
    key, network `/32`. The former `fd5a:<id><ones>` scheme had a fixed marker
    byte `5a` with no recorded rationale, a 7-bit id (128 networks) and the
    Yggdrasil "leading ones" byte, which only matters when addresses must
    resist forgery; here the manifest maps addresses to keys. There are no
    deployed networks, so no compatibility is kept.
58. `dns.system: "resolved" | "resolv.conf" | "off"` replaces
    `dns.systemd_resolved` (owner's decision, 2026-12-05, task 6.13).
    `"resolv.conf"` is Tailscale's direct mode: the node overwrites
    `/etc/resolv.conf` with only its resolver and `search <base_domain>`,
    keeps the original under the state directory, reclaims the file every 30 s
    if something rewrites it, and restores it on stop, on `pending` and via
    `ExecStopPost` after a crash. The file is rewritten in place so the
    systemd sandbox needs write access only to that file. It is not taken over
    when it is a symlink, the resolver is not on port 53 or there is no
    upstream. An empty file or a cut of the node's marker line, left by an
    interrupted takeover, counts as the node's while the original is saved;
    `Restore` parks the original as `resolv.conf.orig.restoring` while it
    writes it back, so an interrupted restore is finished by the next restore
    or takeover. A shorter file written by another program stays foreign and
    becomes the new original (task 18.17).
59. Subnet routing behind a node is not configured by yggtail (added while
    reviewing the plan, 2026-12-05): forwarding, the LAN address, router
    advertisements and the route to `fd<id>::/32` on LAN hosts are an admin
    procedure documented in docs/usage.md (section 8.7 there).
60. Leaving a network has no command; docs/usage.md documents stopping the
    service and deleting the instance directories. Only `node.key` needs a
    backup (section 5.5).
61. The nft example in package acl follows the generator
    (`src/yt/acl/firewall.go`) and its golden files: every accept rule matches
    the node address or subnet as destination, one line per port entry,
    `auto-merge` sets, and the non-SYN rule also on traffic leaving through
    tun (item 43). The earlier hand-written example without destination
    matches and output chain is replaced.
62. `src/admin` is an upstream package changed by the fork (section 11, item
    11); the shared QUIC socket, QUIC liveness and link ownership changes are
    listed under section 11, item 2.
63. yggtail never manages services (owner's decision, 2026-12-05, task 6.16):
    `join` only prints the start commands for the detected init system; there
    is no `--no-start` and no `leave` command. Enabling, starting, stopping
    and removing services is the admin's job, documented in docs/usage.md. The
    one exception is in the packages, not the binary (owner's decision on
    audit finding I5, 2026-12-06): removing the deb or apk package stops and
    disables every systemd instance or OpenRC service (not on upgrade) and
    keeps configuration and state, so no node keeps running a deleted binary.
64. No yggtail node is deployed yet (owner's statement, 2026-12-05):
    protocols, formats and the address scheme may change without compatibility
    or migration until the first deployment. The upgrade procedure for a
    protocol break is not documented.
65. Node key replacement has no command (owner's decision, 2026-12-05): the
    procedure in docs/usage.md edits `key` in `network.hjson` and swaps
    `node.key` on the node.
66. `domains` entries may not equal or lie under `base_domain`, `ip6.arpa` or
    `in-addr.arpa` (owner's decision, 2026-12-05, section 5.3). The resolver
    answers NXDOMAIN and NODATA in its three own zones with a synthetic SOA so
    they can be cached (package dns); answers for `domains` names carry no
    SOA.
67. The minimum invite passphrase is 8 characters (owner's decision,
    2026-12-05; was 12). Trade-off: whoever intercepts the invite file can
    brute-force the passphrase offline at about 0.2 s per guess per CPU core
    (scrypt N=2¹⁶); 8 random lowercase letters take thousands of core-years, a
    short dictionary word much less. The passphrase travels over a separate
    channel from the invite.
68. Invites are files, always encrypted with a passphrase, with the signed
    manifest and the node name inside (owner's decision, 2026-12-05, task
    6.5). The first node joins by an invite like any other, so
    `join --manifest` is removed; the keyless "join first, send the key later"
    `net invite` is removed (a node that keeps its key runs `keygen` and the
    admin uses `net add-node --key`); `net invite --name N` re-issues an
    invite for a node already in the manifest. A joining node is `active`
    immediately and links only with members. The file format is JSON so it
    stays readable and extensible; it is read from a path or stdin, which also
    removes the length limits of a command-line string.
69. A node logs its own endpoints as ready bootstrap URIs with `?key=`
    whenever they change, and `status` shows them (owner's decision,
    2026-12-05, task 6.17), so the admin can fill `admin.hjson` without
    composing URIs by hand.
70. `net init` creates a commented `admin.hjson` with an empty `bootstrap`
    list (owner's decision, 2026-12-05, task 6.18), so the admin edits a file
    instead of creating one.
71. `net add-node --address` writes the node's dialable addresses into
    `admin.hjson` as pinned bootstrap URIs, and `net remove-node` removes them
    (owner's decision, 2026-12-05, task 6.19). The admin then rarely needs to
    copy URIs from `status`.
72. `net add-node` does not write invites; `net invite --name N` is the only
    command that writes them (owner's decision, 2026-12-05). Several nodes can
    be added (with `--address`) before any invite is issued, so their invites
    list each other as bootstrap. Keys from `--generate-key` wait in
    `keys/<name>.key` in the admin directory.
73. A node delivers a newer manifest to a member by itself before linking,
    over a separate ALPN connection that never becomes a link (owner's
    decision, 2026-12-05, task 6.20). The manifest's root signature is what
    makes it trusted, so the sender's membership does not matter; only pinned,
    key-proving destinations get a push, so the member list does not leak.
    Adding a node therefore needs no `net publish`.
74. `net publish` runs on the admin machine and pushes `network.signed`
    directly to members over the push protocol (owner's decision, 2026-12-05,
    task 6.21). The manifest is trusted by its root signature, so the admin
    machine needs no node key and no node; publishing through a node's admin
    socket stays as `net publish --local`.
75. `net invite` and `net publish` verify `network.signed` and refuse to use
    it while `network.hjson` has unsigned edits (owner's decision, 2026-12-05,
    task 6.22), so a forgotten `net sign` cannot ship a stale manifest. The
    comparison is on the parsed structure, so comments and formatting do not
    count.
76. The SNI passthrough check of task 6.0 runs in a container bench
    (`test/proxy/run.sh`, two namespaces `srv` and `cli` plus nginx) rather
    than on `pub1` of `test/netns/`, so the netns bench host does not need
    nginx (decision made during task 6.0, like `test/router/`). Both nodes
    listen on loopback only, so the proxy is the only path; the check also
    requires the accepted link to show the proxy's address and the website to
    keep answering on the same port.
77. The netns bench can run inside a privileged Docker container
    (`test/netns/docker.sh`) when the bench host has Docker but no root
    (decision made during task 6.15). The container runs only the test binary
    and the bench scripts; it has its own network namespaces and no systemd.
78. systemd guests of the container benches run without `--privileged`
    (incident during task 6.15, 2026-12-05): with `--privileged` the guest
    sees the host's `/dev/console`, VTs and input devices, and starting its
    systemd closed the owner's GNOME session three times and once powered the
    machine off. The guests get only `SYS_ADMIN` (to remount their private
    cgroup tree), `NET_ADMIN` and `/dev/net/tun`; terminal units are masked as
    a second barrier.
79. Ext message handling (task 6.2): 8 workers and a queue of 256 messages; a
    message dropped on a full queue still counts against the sender's 50/s
    limit. Membership is checked without `n.mu`, again under it.
80. The missed rotation record (task 6.7) holds serial, signer fingerprints,
    the relaying member's name and time; it lives in memory only and is lost
    on restart.
81. A stored manifest that fails to decode, carries another id or does not
    match the floor's hash is ignored with a warning and the node starts in
    `pending` (task 6.14); the `.manifest.pending` journal of earlier builds
    is gone.
82. UPnP validation: the node runs the SSDP search itself and uses an answer
    only if its sender is the default-route gateway and its `Location` host is
    the gateway's IPv4 literal (any port, no userinfo), before any HTTP
    request; one search fetches at most 128 distinct Locations (item 184), the
    search and the description fetches share a 12 s deadline, and the first
    device with a usable WAN service is used. The device description and SOAP
    use a client with no proxy, no redirects, a timeout and a 256 KiB body
    limit, and the control URL must point to the gateway (task 18.14). A
    mapping is published only while a member observation newer than 11 minutes
    confirms its IP (any transport, any port).
83. A non-empty `tun.name` must also not be `.` or `..` (task 6.10). If the
    kernel returns another interface name, the firewall is rebuilt for it
    before the link is configured.
84. Own endpoints are shown with `source` from section 6.5.1 (`advertise`,
    `upnp`, `observed`, `local`); CGNAT addresses have `scope=lan`; a change
    of NAT type alone does not log a new block (task 6.17).
85. Outbound link handshakes keep the upstream 6 s deadline; inbound ones end
    by the 10 s admission deadline (item 112). `MaxInboundPerKey` counts
    inbound links on all listeners, local ones included (task 6.1).
86. Bench finding (2026-12-05): after a link comes up, ext messages to that
    neighbor are lost for about 9 s while ironwood converges; gossip recovers
    through the warmup resends and the 50–70 s digest round. Since task 6.5
    nodes join `active` with the manifest of their invite, so
    test/netns/stage3.sh waits up to 90 s for endpoint records instead of 10
    s.
87. The 6.12 OpenRC script runs the daemon as `root:yggtail` (`command_user`),
    like `Group=yggtail` in the systemd unit: without `CAP_CHOWN` the daemon
    can hand its socket only to its own group.
88. A pending node with a stored manifest dials and answers manifest gossip of
    member keys only and accepts no inbound links (task 6.3); "stored
    manifest" means serial ≠ 0. Bootstrap URIs accept exactly
    `?key=<64 lowercase hex>` (length limit 270); endpoint records still carry
    no query. linkmgr matches dial attempts without the query, because core
    reports links without it.
89. Beacon v2 (task 6.4) keeps the key label `yggtail-beacon-v1`; v1 is told
    apart by the version field and the length. Without any manifest a node
    dials any beacon key; with a manifest only members.
90. Task 6.9: "private" punch candidates are those `endpoints.Public` rejects
    (RFC 1918, ULA, 100.64/10); they are used only inside the masked prefixes
    of our own interfaces.
91. Invite files and CLI (tasks 6.5, 6.16, 6.18, 6.19, 6.22):
    `net invite --out` replaces an existing file; `--generate-key` never
    overwrites `keys/<name>.key`; at most 8 bootstrap URIs go into an invite;
    check failures in 6.22 exit with 1, a bad `--address` is a usage error
    (2). Without `network.hjson` in `--dir` there is nothing to compare, so
    the unsigned-edit check is skipped. The `admin.hjson` template lives in
    `src/yt/config/admin.hjson`.
92. The systemd unit (task 6.12) adds `ProtectHostname`, `RestrictRealtime`,
    `SystemCallArchitectures=native` and `SystemCallErrorNumber=EPERM`, uses
    `RuntimeDirectory=yggtail` (mode 0750, preserved) and no
    `PrivateDevices`/`ProtectClock` (they would block `/dev/net/tun`);
    `ExecStartPre=-+/sbin/modprobe -q tun`. `systemd-analyze security` rates
    it 2.8 (OK). OpenRC drops every capability except `cap_net_admin` and
    `cap_net_bind_service` from the bounding set.
93. DNS (task 6.13): names inside `fd<id>::/32` outside the two reverse zones
    are answered locally without SOA and never forwarded; the zone apex and
    empty intermediate names give NODATA with SOA. Upstreams equal to the
    resolver itself or inside any local yggtail network are skipped with a
    warning. In `"resolv.conf"` mode a missing original is saved and restored
    as an empty file; the refusal rules are re-checked on every manifest
    update and every 30 s. Status reports `dns.system`, `registered` and
    `resolv_conf`.
94. Manifest push (tasks 6.20–6.21): the admin client presents no certificate
    (TLS 1.3 key exchange is ephemeral); a declared length over the envelope
    limit (111,517 bytes) gets verdict 2 unread and is not cached; verdict 1
    is not cached; a push without a verdict is retried once per dial round; a
    node without a stored manifest does not push; the admin output for verdict
    2 is a fixed text, since the server returns only the byte. The per-IP
    limit also applies to admin publishes, so quic and tls URIs of one node
    from one IP give one verdict and one error line.
95. The OpenRC script ships in an Alpine package (owner's decision,
    2026-12-05). `contrib/apk/generate.sh` runs on Alpine with `abuild` (CI:
    an `alpine:3` container, x86_64 and aarch64), takes a prebuilt static
    binary via `YGGTAIL_BIN`, maps git-describe versions to `<base>_git<N>`,
    depends on `nftables`, creates the `yggtail` group in `pre-install` and
    installs the binary, `/etc/init.d/yggtail`, the config example,
    `/etc/yggtail` and `/var/lib/yggtail` (0700). Without `PACKAGER_PRIVKEY`
    it signs with a throwaway key that is not shipped (item 160); `SHA256SUMS`
    is written next to the `.apk`. `YGGTAIL_APK=<apk> test/init/run.sh openrc`
    checks the sum, installs the package with `--allow-untrusted` and runs the
    OpenRC checks on it. BusyBox init: the script is copied from the
    repository.
96. A pending node without a stored manifest dials any key and accepts no
    inbound links: it has nothing to leak and relies on pinned bootstrap keys
    against eclipse. A node that becomes pending closes all its links, not
    only those to removed keys, and then reconnects to members (block 8 review
    of package node).
97. `tls` behind a reverse proxy works only with SNI passthrough: the PROXY
    protocol is not supported, links through a proxy show the proxy's address
    as their remote address (observed reports are filtered as in section 6.5),
    QUIC is not proxied, and an advertised `tls` host must be a DNS name
    because the dialer sends the URI host as SNI.
98. Several instances per machine: every per-instance resource carries the
    network id; the multicast port (`SO_REUSEADDR`) and `/etc/resolv.conf`
    (one owner) are shared; each instance treats the prefixes of all networks
    on the machine as forbidden underlay, rescanned every minute.
99. linkmgr steps every 1 s (100 ms while dials are in flight) and at once on
    each update; a dial that has not authenticated within 10 s fails;
    per-member-and-endpoint failure counters are capped at 10 and persist in
    `peers.cache`.
100. When endpoints leave a member's record, linkmgr cancels pending dials to
     them but keeps established links: revoking a member is the node's job,
     which keeps it linked briefly to deliver the manifest that removes it
     (item 29).
101. Happy eyeballs tries the endpoint that last succeeded first, then
     addresses inside our own interface prefixes, then `quic`, then `tls`
     (+250 ms).
102. Hole punching is requested only for on-demand members, at most once per 2
     min per key.
103. UPnP and NAT-PMP map IPv4 listeners only (bound to all addresses or to
     the LAN address facing the router). NAT-PMP does not try ports +1…+9
     (item 11 is UPnP only); the router picks the port. An IGD mapping is
     deleted only if it still matches our internal port, host and description;
     a mapping whose removal failed is no longer advertised and is retried on
     the next refresh or at shutdown.
104. After a new nft table is loaded, a failed conntrack revocation counts as
     a failed apply and the node closes TUN before attempting the deny-all
     fallback. Both packet pumps pause during policy installation; TUN resumes
     only after successful installation and revocation. Under deny-all every
     network-origin flow to the node address and subnet is deleted, and flows
     to the resolver port are always deleted.
105. `acl check` and conntrack revocation treat the `icmp` port entry as any
     ICMPv6 flow, while nft accepts only echo-request; established and related
     flows and ICMPv6 errors make the difference harmless.
106. `200::/7`, the address range of the public Yggdrasil network, is
     forbidden as an underlay address together with the prefixes of this
     machine's networks (section 13, item 7): yggtail never carries its links
     over another overlay (the public Yggdrasil network is out of scope,
     section 1.3), and a member cannot make other nodes dial into it through
     its endpoint record. It also covers a regular `yggdrasil` daemon running
     on the same machine.
107. Manifests and invites have no expiry (`not_after`) (owner's decision,
     2026-12-06, audit finding I2): an expiry would need clocks that agree and
     a re-signing schedule. A member is revoked by removing it from the
     manifest (section 13 item 20); an invite only lets in a node the current
     manifest lists, and a node removed later is refused at once, so an old
     invite admits nobody the admin has removed.
108. `join`, `trust reset --manifest-file` and `net verify` verify a file
     against the root keys inside the same file (owner's decision, 2026-12-06,
     audit finding I3). The file comes from the admin over a channel the admin
     chooses, like an invite (decision 4), so it is the trust anchor, not
     something to check against one. This is not trust on first use over the
     network: nothing received from the network is trusted this way.
109. On yggtail instances the admin socket drops the upstream `addPeer` and
     `removePeer` handlers (owner's decision, 2026-12-06, audit finding I4):
     `connect` adds and forgets bootstrap hints under the instance policy, and
     `removePeer` could drop any dial, including the pinned dials to members.
     The read-only upstream handlers stay.
110. Every member knows the spanning tree of the network, that is, the parent
     of each node (found while reviewing task 13.9, 2026-12-06; a known limit,
     not changed): ironwood routing spreads it to all nodes, and `getTree` on
     a node's own admin socket shows it. Only links that are not tree edges
     and routing entries stay private to their node (section 11 item 13).
     Hiding the tree would need a different routing layer.
111. With nftables enabled, the node compares the stateless kernel table
     (including handles) with the last installation on table events and every
     5 s. An external reload can remove filtering until detection. On a
     mismatch or read failure it closes TUN and restores the current signed
     policy, or deny-all while pending. Loss of the event monitor leaves
     polling active and the monitor restarts.
112. Incoming TLS and QUIC listeners share a node-wide limit of 32 pending
     handshakes and manifest pushes, at most 8 per source (IPv4 address, IPv6
     `/64`, or a link-local address with its interface). QUIC listeners always
     validate the source address with a Retry before a slot is taken; a
     NEW_TOKEN token vouches for an address for 2 minutes. One 10 s deadline
     from admission covers the TLS or QUIC handshake, metadata and proof, or
     the whole push (task 18.5). Per-source limits narrow a flood but do not
     stop it: 4 sources can hold all 32 slots, and hosts sharing one source
     share its slots. Failed listeners retry on their original numeric address
     and port, with backoff from 25 ms to 5 s (section 11 item 14).
113. The owner approved the hybrid end-to-end session protocol in section 6.8
     for task 16.5 on 2026-12-10. Setup and authenticated rekey have
     independent Cookie budgets. Idle sending stops at 180 s and receive keys
     expire at 210 s. Failed rekeys retry below hard limits; silence or a hard
     limit switches outbound demand to fresh setup.
114. Task 16.6 keeps inline public keys in signed routing proofs. The 32-node
     benchmark converged with both suites; a key directory was unnecessary for
     that topology. The inline-key suite uses independent per-neighbor budgets
     and a bounded allowance of nonmember routing entries (section 11).
     Routing admission remains independent of the current manifest.
115. Task 16.7 uses 40 KiB manifest chunks and a bounded per-neighbor
     reassembly keyed by the announced SHA-256, with a 10 s deadline. The same
     111,517-byte envelope limit applies to gossip, push and invite content;
     the invite file limit accounts for both layers of base64, JSON metadata
     and AEAD overhead.
116. Task 16.8 switches manifest roots to ML-DSA-65. Root IDs are SHA-256 of
     raw public keys; manifest source, envelope, trust and invite use version
     2, beacon uses version 3. Unknown roots are skipped by the acceptance
     verifier; only the authenticated-member missed-rotation diagnostic
     verifies roots listed in a rejected document.
117. Task 16.9 switches node keys to ML-DSA-65 and derives node IDs from their
     raw public keys. Manifest payload, trust and invite use version 3, the
     signature envelope uses version 2, endpoint payload uses version 2,
     beacon version 4, and peer cache version 2. The overlay requires the
     ML-DSA authenticated link version and hybrid endpoint sessions.
118. Each direction of a routing link retains up to 1,024 key IDs, allowing
     for the 256 nonmember routes and several hundred manifest members.
     Hash-validated keys enter the receive table before verification or quota
     decisions so that later references follow the ordered stream
     independently of local routing policy. For block 17 the owner accepted
     3.42 MB median convergence traffic on the 32-node benchmark (26.1% below
     the historical 4.63 MB) in place of the original 30% target.
119. A signing key outside `root_keys` still signs in `net sign` when at least
     one listed root signs too; a signature set with no listed root is refused
     before anything is written (task 18.2).
120. trust.json keeps the rollback floor, the serial and the SHA-256 of the
     signed payload of the last accepted manifest, also after a join; only
     `trust reset` replaces it. Any envelope of the floor's payload with a
     signature of a currently trusted root is accepted again while the stored
     manifest is older or unreadable (task 18.3); while it is loaded such an
     envelope is neither a commit nor a rejection (`ErrAlreadyAccepted`, a
     pusher reads it as not newer). The floor is keyed on the payload, not the
     envelope, because an envelope is malleable: anyone can append a
     well-formed entry of an unknown signer, and a variant accepted first made
     the original bytes a rollback and, after damage, the only way back (D-20,
     owner's decision, 2026-12-20). Equal payload means equal root_keys, id,
     serial and policy, so this takes nothing new. A version 4 trust.json does
     not open; `trust reset` replaces it (no release kept it). Since task 19.4
     the envelope lives in trust.json too: one atomic replace commits roots,
     floor and manifest, so no crash leaves new roots with the old manifest
     (owner's decision, 2026-12-19). A failed write changes nothing in memory,
     and for 1 min after it no commit of that serial or a lower one writes
     again, so repeated offers of the envelope do not repeat the write (D-07);
     a newer serial still writes, so an older envelope cannot hold the node
     back. A failed write is logged as a warning, and a push that hits it gets
     no verdict, so the pusher tries again.
121. linkmgr keeps dial state per (member key, endpoint URI);
     `ErrLinkAlreadyConfigured` is no failure. Per member, surviving record
     changes: a changed endpoint list is used at most once per 10 s; a member
     backoff (one step per backoff period, cleared by any link, ended by a
     used changed list while its failure count stays, so a member back with a
     new address is dialed within 10 s); a dial budget of 16 at once and one
     per 15 s, which with the 10 s interval bounds a churning record. Gossip
     still accepts and forwards every record by sequence number; its cost is
     bounded by the checks of task 18.11. Backoffs carry up to 25% jitter
     (owner's decision, 2026-12-19; tasks 18.7, 18.8).
122. Observed addresses are counted per member key: the backing of an address
     is the size of a maximum matching between its members and the distinct
     IPs each reported from, per socket and address family; a member reporting
     conflicting addresses does not vote. The address backed by at least 2
     that beats every other address gives `none` or `cone`; a tie gives
     `unknown`; `symmetric` needs at least 2 independent observers, no address
     backed by 2 and different ports. `tls` and `quic` addresses enter the
     signed record only with a backing of 2; a `quic` punch candidate needs
     one member's view, as it goes only to members over the session and passes
     the receiver's filter (task 18.10).
123. Forwarding into tun from another interface accepts only sources inside
     the node subnet. LAN hosts behind a subnet router use `/64` addresses;
     NAT of other sources to the node address is not supported (owner's
     decision, 2026-12-19; task 18.13).
124. A UPnP or NAT-PMP refresh without an answer keeps the leases, still
     advertised, until they expire (the loop wakes at the earliest expiry to
     withdraw them) and retries after 30 s doubling to 5 min while such a
     lease is held, and at start until the backoff reaches 5 min; then every
     20 min. A refusal removes unrenewed leases. UPnP error 725 falls back to
     a permanent lease (lease time 0). IGD entries carry
     `yggtail-<id>-<first 8 hex digits of the node key>`; at the first fully
     answered IGD refresh the node lists up to 256 entries (10 s) and deletes
     those with its description and protocol that it did not just create or
     renew, whatever their internal client (owner's decision, 2026-12-19; task
     18.14).
125. Manifest envelopes must be in strict form (section 5.2): exactly the
     signer's compact encoding with well-formed entries and no repeated
     payload keys. Signatures from unknown keys stay allowed up to 8 for
     rotation, so a relay can still add up to seven of its own or reorder them
     (task 18.15).
126. The missed rotation record keeps the lowest serial, so it cannot carry a
     serial that no manifest reaches, and is cleared by any accepted manifest.
     A member can still raise a record with a key of its own below a genuine
     one; that stays within invariant 24 (task 18.15).
127. Hybrid session candidates per mode are split 16 local and 16 inbound; a
     local attempt reserves its slot on its first Cookie, so destinations that
     do not answer hold none (a forged or unfinished Cookie exchange still
     holds one slot per destination for 8 s); after an expired local setup the
     next one to that peer waits 1 s doubling to 16 s, reset by any confirmed
     epoch; inbound setup is not delayed (owner's decision, 2026-12-19; task
     18.20).
128. linkmgr takes over any authenticated outgoing link to an active member
     that is not a persistent target, whatever its URI, including punched and
     bootstrap links and demoted persistent targets; after
     `direct_idle_timeout` without traffic it closes every such link to the
     member. The node's last up non-link-local link (either direction) is
     never closed as idle, so the node does not redial its bootstrap hints and
     flap; it is closed once another link is up. Link-local links stay with
     multicast discovery (owner's decision, 2026-12-19; task 18.21).
129. `KeyFilter` runs before the link proof is signed (outbound on the
     listener's claimed key, inbound on the key the dialer just proved) and
     again in `links.handler`; it must stay a pure function of key and
     direction, free of side effects. The listener verifies the dialer's proof
     before the filter and before it signs (owner's decision, 2026-12-19,
     IDEA-06, task 19.5): any claim without a valid proof ends with the same
     error, work and silence, so there is no membership oracle; a refused
     claim costs one verification and no signature. Outbound the filter runs
     after the listener's TLS certificate proved the claimed key. What
     remains: the listener still signs and sends its metadata before it reads
     anything, one ML-DSA signature per admitted connection, bounded by
     admission; with ed25519 identities, which yggtail does not use, a dialed
     listener could still test a claimed key. Admitted inbound connections are
     rate-limited per source: burst 32, refill 2 per second, 1,024 tracked
     sources, the rest sharing one bucket. pprof from `PPROFLISTEN` exists
     only in builds with the `debug` tag (task 18.6).
130. Push admission counts one push per IPv4 address, IPv6 `/64` or link-local
     address per 10 s, recorded when the length prefix arrives, so a silent
     connection does not lock its network out; the prefix must arrive within 2
     s and only then is one of the 4 concurrency slots taken (owner's
     decision, 2026-12-19; task 18.9). The body must arrive at 20 KiB/s after
     a 2 s grace, so a trickled body loses its slot in about 2 s instead of 10
     s (task 19.3, D-10). A stranger that sends most of a body at once and
     then stalls still holds a slot up to about 7.5 s, so keeping all 4 slots
     busy costs about 60 KB/s from at least 6 sources; an honest push of the
     largest envelope needs about 164 kbit/s (before: about 95).
131. Manifest requests are limited to one per (serial, hash), not one per
     serial; turns apply among neighbors offering the same serial and hash. A
     neighbor that sends no chunk keeps its request until the 10 s deadline: a
     shorter one would loop on slow links (task 18.12).
132. Firewall, tun and DNS changes run on one service worker under its own
     lock, never under the node lock. A manifest change closes the packet gate
     and swaps the view at once; the worker installs the latest view's policy
     and reopens the gate only for that view. A node that became pending has
     its packets gated at once and its tun closed by the worker, after a pass
     in progress (at most the 10 s `nft` timeout). A pass redoes only the part
     that changed or failed: a DNS error is retried every minute without
     touching the firewall or conntrack. After startup a failed tun start is
     retried, never fatal. The node refuses to start when `tun.name` is an
     existing interface that is not a tun device. The drift digest of item 111
     ignores the nft metainfo object (owner's decision, 2026-12-19; task
     18.19).
133. A member's attacks on the availability of other members (floods of
     relayed tree announcements or path notifications, setup retries that
     drain shared budgets, a phantom tree root) are answered by removing the
     member, not by budgets against members (owner's decision, 2026-12-19;
     D-09, D-11, D-12 won't fix). The node guarantees that the removing
     manifest arrives: `net publish` to the node uses its own push connection,
     and a link reader waiting for tree credit waits outside the router and
     peers actors, so the node keeps working and closes the flooding link at
     once (`TestNeighborFloodLeavesNodeResponsive`, task 19.1).
134. Beacon dials are limited per source address, interface, sender key and
     advertised port (one per 10 s, 4,096 slots; no cap of keys or ports per
     address, which would let replays from a member's address lock the member
     out), so a replayed beacon, or a stale or forged one with the member's
     key and a dead port, no longer takes a member's slot (D-13, D-18). A slot
     exists only after a dial was paid from the budget, so a port per beacon
     costs the attacker the same shared budget as a key per beacon and
     multiplies nothing; the known-pair memory stays per source, interface and
     key, and remembers the port of the beacon whose link came up (a stale
     beacon seen while the link is up does not replace it): only that port may
     use the reserve, so ports rotated by a sender that spoofs a known pair
     pay from the shared budget and cannot drain the reserve. A dial the
     dialer refused at once (a bad URL) frees its slot and returns the dial; a
     dial already in progress (`ErrLinkAlreadyConfigured`) returns the dial
     but keeps the slot, so repeats of the beacon are dropped; one that fails
     later (a refused connection, the handshake) keeps the slot for its 10 s,
     which differs from the plan's wording (task 23.3). A link we did not dial
     (inbound) shows the peer's ephemeral port, so it sets the known port only
     for a new pair and refreshes the entry only at that port: once a stale or
     replayed first beacon stops, it no longer holds the port past the
     one-hour memory. A sender that keeps replaying a captured beacon from the
     member's link-local address while an inbound link is up keeps the reserve
     on the dead port; the real port then pays from the shared budget.
     Accepted. A shared budget of 32 dials at once and 32 per 10 s bounds what
     beacons from spoofed or added link-local addresses cost; a reserve of the
     same size serves pairs that once had an up link (1,024 remembered for an
     hour), so such a flood narrows discovery of new nodes but does not stop
     the redial of known members. A LAN host that keeps the shared budget
     empty delays first contact of a node with no known pair, and a pair whose
     link came up while the budget was empty does not become known; both are
     accepted (task 19.2).
135. A member's record may list any address, so a private or CGNAT address in
     it is dialed only inside a prefix of the node's own interfaces (owner's
     decision, 2026-12-19): a private address elsewhere belongs to some other
     network, and dialing it would probe that network for the member. Members
     on a routed private network are reached through other members, by a DNS
     name or public address in `advertise`, or by hole punching; a bootstrap
     hint helps only a node without links (task 19.7). The rule covers literal
     addresses: a name in a record is dialed whatever it resolves to, so a
     member can still point the node at a private address through DNS. This is
     accepted (owner's decision, 2026-12-19); closing it would need a check
     after resolution in core (invariant 7 checks only the overlay, `200::/7`,
     loopback, multicast and link-local there).
136. A pending node with a stored manifest hands linkmgr the cached endpoint
     records of that manifest's members besides its bootstrap hints, so stale
     hints do not strand a node that missed the manifest re-adding it. With no
     tun traffic it dials only persistent targets, members whose record has a
     public endpoint; a member reachable only inside the node's own private
     prefixes is not dialed, an accepted limit (owner's decision, 2026-12-19):
     a public member or LAN discovery reaches it. It still dials only member
     keys (invariant 12) and accepts no inbound links (invariant 19). Without
     a stored manifest it has no members and dials only its hints (owner's
     decision, 2026-12-19; task 19.8).
137. Every observed-address row names its link by an exporter ID, `tls` links
     included, and rows without a known ID are dropped (no release exists, so
     no older format is kept): a member with two `tls` links (IPv4 and IPv6)
     backs an observed address like any other member.
138. `net publish` succeeds only when every pinned member took the manifest
     (accepted, or already holds this or a newer one) unless `--require N`
     lowers the bar; it exits 4 for a partial delivery, 3 when nobody took it
     and 5 when `--local --wait` saw no public neighbor confirm it, so scripts
     never mistake a stale network for a published one. A destination pinned
     to a key outside the manifest is refused before anything is sent: it is a
     typo or a stale `admin.hjson` entry, and a push to it could never be
     accepted. A member pinned on several URIs (quic and tls) counts once and
     its URIs are tried one after another, because it takes one push per
     source address per 10 s.
139. The service files supervise the daemon; the binary only reports readiness
     (item 63 stays true: yggtail starts no service). systemd: `Type=notify`
     (READY=1 once the admin socket serves, STOPPING=1 on a signal; the few
     lines of the protocol are written in the binary instead of a dependency,
     and NOTIFY_SOCKET is removed from the environment of nft and resolvectl),
     `Restart=on-failure` after 5 s (giving up after 5 failures within 2 min),
     and each instance writes only `/var/lib/yggtail/<id>` besides the shared
     `/run/yggtail` and `/etc/resolv.conf`. OpenRC: `supervise-daemon`
     respawns after 5 s and sends output to syslog through `logger`. BusyBox:
     the init script supervises each instance itself, sends output to
     `logger`, runs `dns restore` after every exit and restarts after 5 s.
150. yggtail releases are plain `vX.Y.Z` tags from `v1.0.0` on, above every
     upstream `v0.x` tag (owner's decision, 2026-12-20).
     `contrib/semver/version.sh` takes the highest such tag merged into HEAD,
     not the nearest one, and ignores `v0.x` tags and pre-release suffixes, so
     an upstream sync never moves the version back; before the first release
     the version is `v0.0.0` plus the commit count and hash. The build, deb,
     apk and Docker builds stamp it into `src/version` with `-ldflags -X`
     (Docker takes it as the `VERSION` build argument, since `.git` is not in
     the build context). `status` shows the version of the running node
     (upstream `getSelf`), which after an upgrade differs from
     `yggtail version` until the node restarts (task 21.7).
151. Without `--id`, a caller that cannot read `/var/lib/yggtail` (`0700`, it
     holds the node keys) picks the instance from the admin sockets in
     `/run/yggtail` (`0750 root:yggtail`): the only one is used, several are
     listed in the error. Only running nodes are found this way, which is all
     a group member can query; a node with a custom `admin` socket path needs
     `--id` (task 21.9).
152. CLI options that take a file path end in `-file` (`join --key-file`,
     `net sign/add-node/remove-node --root-key-file`,
     `trust reset --manifest-file`, `--passphrase-file`,
     `config check --file`); `--key` and `--root` always take hex IDs, and
     `keygen --for-root` selects a root key (owner's decision, 2026-12-20).
     `--out` names an output path and stays. With `--json` an error is a
     single object `{"error": "...", "code": N}` on stdout, the stream scripts
     already parse, with the exit code repeated; `net publish --json` adds
     `error` and `code` to its summary object instead of printing a second
     value. `run` has no `--json`. No release exists, so the old spellings are
     gone without aliases (task 21.11).
160. Packages and release assets have no long-term signing key (owner's
     decision, 2026-12-20; task 21.14). Releases publish `SHA256SUMS` for the
     deb and apk files; the apk is signed by a throwaway key that is not
     shipped, so it is installed with `--allow-untrusted` after
     `sha256sum -c`. CI actions are pinned by commit SHA (the tag in a
     comment, the SHAs in `.github/workflows/actions.lock`) and base images by
     digest; Dependabot stays off, a bump is a commit of its own.
161. The deb package targets amd64 and arm64, depends on `nftables`, and
     `apt purge` removes `/etc/yggtail`, `/var/lib/yggtail` (node keys
     included) and the `yggtail` group, as Debian expects of purge (owner's
     decision, 2026-12-20). An upgrade restarts nothing: `postinst` names the
     running instances and the command to restart them.
162. `NOTICE` names the Mozilla Public License 2.0 Ironwood code under
     `src/ironwood`; the deb, the apk and the Docker image install it with the
     Ironwood `LICENSE`. `scripts/lint.py` fails without an upstream base ref
     and for a direct `go.mod` requirement that neither the merge base nor
     section 3.3 names; `scripts/ironwood-baseline.sh` (CI) hashes the
     upstream Ironwood revision of `src/ironwood/ORIGIN` against
     `src/ironwood/upstream.sha256` (task 21.13).
170. An upstream DNS server that did not answer (timeout or no connection) is
     tried after the others for 30 s, so a dead first server adds its 2 s
     timeout to one query, not to every query; any answer, SERVFAIL and
     REFUSED included, clears the hold, and when every server is held all are
     still tried in list order (task 21.5, audit F-04). The memory is per
     process and drops servers that left the list at the next configuration
     change.
171. The local-client check of the DNS resolver reuses the machine's interface
     address listing for 2 s (task 21.5, audit F-04: a query from a source
     other than the resolver's own address or loopback cost about 45 times a
     local answer, from a foreign source too). The reused listing only
     refuses: a source it has is admitted only after a fresh listing still has
     it, so a removed address is refused at once and a new one is admitted
     within 2 s; a failed listing is not reused and admits no client.
     Invariant 15 thus holds exactly, failing closed for at most 2 s.
175. A node identity's `Sign` returns `([]byte, error)` (task 21.6):
     `keys.MLDSA65Identity` no longer turns a failure (a context over 255
     bytes, a missing key) into an empty signature that only the peer would
     reject. Core and the session handshake return the error; the Ironwood
     router has no error path for its signed announcements, so it signs once
     under each of its fixed contexts at construction and refuses an identity
     that fails, and a later failure panics as a broken identity. ML-DSA-65
     signing fails only for those deterministic reasons, so a key that passed
     construction does not fail later. The package `keys` keeps no Ed25519 key
     API; tests that need a key file of the old format build it themselves.
180. Heavy benches (the netns bench, the container benches under `test/`,
     `scripts/fuzz.sh`) run only on the owner's command (owner's decision,
     2026-12-20; task 21.16). CI runs gofmt, build, vet, unit and race tests,
     lint, govulncheck and the Ironwood baseline; the pre-commit hook on
     `yggtail` runs `scripts/check.sh`. Both name the benches a change calls
     for instead of running them: `scripts/benches.py` maps changed paths to
     netns scenarios and container benches, so a block report lists only the
     domains it touched.
181. The nftables table pins the network prefix to tun (task 23.1, D-17;
     owner's decision, 2026-12-20): outside the node subnet, a source in
     `fd<id>::/32` is accepted only from tun or `lo` (input, forward), and a
     destination in it leaves only through tun or `lo` (output, forward), in
     the active and the deny-all table alike. The node subnet is exempt
     because on a subnet router it lives on the LAN side; the node address is
     outside the subnet, so its former source rule is part of the pin. The
     forward pins run before the jump to `fwd_ygg`, whose established accept
     would otherwise pass a flow towards the LAN. A dropped packet to a member
     on another interface fails locally (`EPERM`) instead of leaving in clear;
     the routing side is item 182.
182. The mesh route lives in a routing table of its own (task 23.2, D-17;
     owner's decision, 2026-12-20): table `0x79000000` plus the 24-bit network
     id, selected by `ip -6 rule to fd<id>::/32` at priority 1000, after the
     local table and ahead of the usual policy rules (Tailscale 5210-5270,
     wg-quick 32764-32765) and `main` (32766). Several instances share the
     priority, since their prefixes are disjoint, and each has its table, none
     of them reserved (0, 253-255). The table holds
     `fd<id>::/32 dev tun src <node address>` (metric 1024),
     `unreachable fd<id>::/32` (metric 65535), so mesh traffic never falls
     through to `main` while tun is down or the node is pending, and, on a
     subnet router (`subnet.interfaces` not empty, item 188), `throw` for the
     node subnet, which then follows `main` to its LAN; otherwise the tun and
     unreachable routes cover the subnet too, so a route for it in `main` (an
     RA for that `/64`) cannot take the node's own subnet traffic to the LAN
     (review of task 23.2). The kernel's `/32` prefix route on tun stays in
     `main`. With `subnet.interfaces` set and tun down, the throw route sends
     traffic for the node subnet to `main`, and if the LAN route is missing it
     follows `main`'s default route; only the node's own subnet is affected,
     never a member's prefix, and this is accepted (review of task 23.11).
     Rule and table are installed after the deny-all table and before core and
     tun (invariant 6 keeps its order), the tun route when tun comes up; at
     start every rule into the table and every route of the table are deleted
     first (a crashed run's leftovers; a user's own rule for the prefix into
     another table stays), and shutdown deletes them after tun and before the
     nftables table. `checkRoute` lists `main` only: at start a route inside
     the prefix refuses the start, as before, except one inside the node
     subnet on a subnet router (so its LAN route no longer blocks a restart);
     every 10 s while running such a route, except those on tun, is logged as
     a warning once per change. The same 10 s pass puts back the rule, the
     unreachable route, the throw route where it applies and, while tun is up,
     the tun route when another program deleted them (systemd-networkd removes
     foreign rules by default, also on `networkctl reload` or
     `netplan apply`), with a warning per restore; until then the nftables
     pins of item 181 keep mesh traffic off other interfaces. After a crash
     followed by no restart, the rule and the unreachable route stay until the
     next start or a reboot, so the prefix stays unreachable meanwhile; this
     is accepted (review of task 23.2).
184. UPnP discovery bounds description fetches, not accepted answers (task
     23.4, D-19): the SSDP search listens for its whole 5 s and fetches at
     most 128 distinct Locations of the gateway, one at a time, each within 2
     s, inside the shared 12 s deadline, so four (or sixty-four) spoofed
     answers with dead Locations ahead of the router's own no longer hide it.
     At each refresh the Location that last gave a usable WAN service is
     fetched first by unicast (it must still be the gateway's IPv4 literal;
     invariant 25 holds: gateway only, no redirects, public external IP) and
     the search runs only when that fails (one refresh can therefore take up
     to 6 s for the remembered Location plus 12 s of discovery); a failed
     fetch keeps the remembered Location (the router may be rebooting), and
     only a device that answered without a usable WAN service drops it. A LAN
     host that floods more than 128 distinct Locations before the router
     answers can still delay a first discovery; the refresh retry covers it,
     and a router found once is not affected. Accepted.
185. The DNS resolver checks where a query came from twice (task 23.8, D-23).
     First the arrival interface: a UDP query is read only when `IPV6_PKTINFO`
     names `lo` or the node's tun, because with `firewall: "none"` a LAN host
     that routes fd<id>::/32 through the machine can send a query from the
     machine's own LAN address, which arrives on the LAN interface and which
     the interface listing admits; Linux does not drop such a packet. A TCP
     connection carries no arrival interface, but a forged source that the
     interface listing admits cannot complete the handshake, because the
     SYN-ACK stays on this machine: the listing comes from netlink and holds
     only addresses with a local route, skipping tentative and DAD-failed
     addresses and those on an interface that is not up (an on-link attacker
     that fails DAD for one of the machine's addresses would otherwise receive
     the SYN-ACK). Second the source: every source inside an overlay prefix
     (its own network's fd<id>::/32, another yggtail network on the machine,
     200::/7) except the resolver's own address is refused before listing the
     interfaces. Every packet that comes over tun carries such a source, since
     ipv6rwc admits only the sender's address or /64, and the arrival check
     cannot refuse it: Linux reports a locally sent IPv6 packet on the
     interface that owns the destination address, tun, not on `lo` (both
     checked in network namespaces). A local program querying the resolver
     selects the resolver's own address as source, so no local client is
     refused; one bound by hand to another overlay address is. The resolver
     does not start when the network id gives no prefix or `lo` or tun cannot
     be found.
188. Forwarding into tun is accepted only from the interfaces in the config
     key `subnet.interfaces`, and from them only with a source in the node
     subnet (owner's request, 2026-12-20; task 23.11, D-26), in the active and
     the deny-all table. The default is empty: a node forwards nothing into
     the network until its owner names the LAN behind it, so a Docker host or
     a router that forwards for other reasons never injects anything. Names
     follow the `tun.name` rules (exact names, no globs, not `lo`, tun or
     `yggtail-*`, the names of yggtail's own tun devices) because they become
     `iifname` matches. Only the nftables table enforces the list; with
     `firewall: "none"` the key still decides the throw route of item 182, and
     `config check` and the node log warn that nothing filters forwarding.
     Every host on a listed LAN speaks as `subnet:<node>`; that trust is the
     owner's choice, and usage section 8.7 says so. Forwarding out of tun goes
     only to the listed interfaces, checked before `fwd_ygg` applies the ACL
     (owner's decision, 2026-12-20): with the list empty nothing is forwarded
     in either direction, whatever the forwarding sysctl and the ACL say.
189. The hybrid session loop sleeps until there is work (owner's request,
     2026-12-23; IDEA-08, task 28.1). It ticks every 25 ms only while a peer
     has an attempt, waiting datagrams, cached Acks, a retained old epoch or
     demand without a usable epoch, while a key job is queued or running, or
     while a due rekey cannot start.
     With only quiet sessions it wakes at their earliest deadline and at most
     1 s ahead; without any state it has no timer. Stopping only without
     sessions would not help: `ManifestHave` reaches every neighbor each 60 s
     and a session is active for 180 s, so a linked node always has one. The
     1 s bound exists because the session manager is not told about policy
     changes: the keys of a removed member's quiet session are erased within
     1 s instead of 25 ms. No packet passes in that time, since every send,
     receive and delivery checks the policy itself (owner's decision,
     2026-12-23).
190. Data of confirmed epochs is encrypted and decrypted outside
     `Manager.mu` (owner's request, 2026-12-23; task 28.2), so a node sends
     and receives in parallel: with the AEAD under the lock a 1280-byte write
     took 8.1 us instead of 3.9 while another peer's data arrived, now 4.9.
     The locking rule: under the lock a write reserves its sequence number and
     counts its bytes before the AEAD runs, so numbers stay unique and the
     hard limits hold; a received packet passes the replay window under the
     lock, is decrypted, and is accepted under the lock again, with the clock,
     the policy, the epoch and the replay window checked anew. Nothing leaves
     the manager before that, and a failed tag changes no state. An epoch
     erased or expired meanwhile delivers nothing; one replaced by a rekey
     meanwhile is the retained old epoch of section 6.8 and still delivers
     within its 2 s, refreshing nothing. `Close` waits for packets in work.
     Handshake flights, keepalives, datagrams that waited for the session and
     the packet that confirms a candidate stay under the lock.
