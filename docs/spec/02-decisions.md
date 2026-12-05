# 2. Decisions made (summary)

1. **The network is isolated.** Nodes establish links only with manifest members. Nodes in different LANs need at least one node that the others can dial: a public IP, a UPnP / NAT-PMP mapping, a manually forwarded port or a global IPv6 address without an inbound firewall. Hole punching (section 6.6) does not remove this requirement, because the punch offer, observed addresses and endpoint records travel over links that already exist. Once two nodes have a direct punched link they keep it without the reachable node; nodes behind two symmetric NATs always relay through it. Nodes in one LAN find each other by multicast without it.
2. **The manifest** is signed only by root. There may be several root keys; a signature by any trusted key is sufficient. There is no delegation.
3. **The manifest version** is `serial` (uint64, unix time of signing, strictly increasing). There is no separate issue date.
4. **Trust in root keys.** A node obtains root keys only from an invite (or, for repair, from `trust reset`). There is no trust on first use (TOFU). A new manifest is verified against the keys the node trusts *now*. After a manifest is accepted, its `root_keys` entirely replace the trusted keys. There are no rotation chains.
5. **There are no node addresses in the manifest.** Nodes announce their addresses themselves via signed endpoint records; the records spread by gossip and are cached on disk.
6. **Network size** is tens of nodes. The manifest is transmitted whole, there are no deltas.
7. **We do not use DHT.**
8. **The network id defines the prefix** (section 5.8): the network is `fd<id>::/32` (for `a1b2c3`: `fda1:b2c3::/32`), nodes are `fda1:b2c3:0…/128`, node subnets `fda1:b2c3:1…::/64`. The id is random, so networks do not collide in practice. There may be several instances (networks) on one machine.
9. **We do not use `GroupPassword`.** Isolation is provided by `KeyFilter`.
10. **There is no network name.**
11. **Multicast with blind beacons:** a beacon contains neither the node key nor the open port. Multicast links go through `KeyFilter`.
12. **Joining by invite file.** An invite is always a passphrase-encrypted file with the signed manifest inside; the node key is either inside it or supplied by the node (`--key`). The first node of a network joins the same way. The joining node delivers the new manifest to the network itself (section 6.7), so adding a node needs no publishing.
13. **Transports:** only `quic` and `tls`, by default on port `0x5a00 + <last byte of id>`. `tcp`, `ws` and `wss` are forbidden. A node behind a reverse proxy is reached via `tls` with SNI passthrough (package node). Proxies for outgoing connections are not supported.
14. **The local config** contains only machine settings. State is stored separately.
15. **The format** of the local config and of the manifest source is HJSON. The signed manifest is JSON in an envelope.
16. **Upstream DNS:** `network.nameservers` in the manifest is the DNS for the whole network. A non-empty `dns.nameservers` in the local config replaces it on that machine. There is no "system DNS" keyword.
17. **ACLs** are allow-only. The `acl` field is mandatory; `net init` creates a manifest with a single rule that allows all traffic between nodes (`{from: ["*"], to: ["*"], ports: ["*"]}`); subnets behind nodes stay closed. Filtering is done by the receiver via nftables.
18. **DNS:** names `<name>.<base_domain>` and `*.<name>.<base_domain>` automatically, plus the node's `domains` (exact names and wildcards, any domains). `dns.system` (package dns): `"resolved"` (default) sends only the network's domains and reverse zones to the resolver (split DNS); `"resolv.conf"` points all of the machine's DNS at the resolver, which forwards everything else upstream, like Tailscale's direct mode; `"off"` leaves the system alone.
19. **The root key does not leave the admin's machine.** The admin signs the manifest locally and publishes it from the same machine: `yggtail net publish` pushes `network.signed` straight to reachable members (section 6.7). The admin machine does not need to be a node, and the `net` commands work without a running node.
