# 1. Goal, scope, glossary

## 1.1. Goal

A replacement for Tailscale without a coordination server, based on
yggdrasil-go. The network is peer-to-peer and isolated. Nodes find each other
automatically. Network membership, names and access policies are defined by
the **manifest** — a document signed with a root key that all nodes trust.

## 1.2. Target platform

Linux only (x86_64, arm64). nftables is considered a standard environment;
without it a node works only with an explicit `firewall: "none"`.

- **Init systems** — as in upstream ([contrib](../../contrib)): systemd,
  OpenRC, BusyBox init. Scripts for all three are included in the repository
  (task 1.11).
- **systemd-resolved** is not required. How the machine's DNS reaches the node
  is the explicit setting `dns.system` (package config): `"resolved"`,
  `"resolv.conf"` (the node overwrites `/etc/resolv.conf`) or `"off"` (the
  user routes queries to the resolver).

## 1.3. Out of scope

- Other OSes, mobile clients, GUI, web console.
- SSO, MFA, device posture, key expiration, audit logs, SCIM, MDM, webhooks.
- IPv4 inside the network (subnet router for IPv4, 4via6).
- DHT and any external rendezvous points, including the public Yggdrasil
  network.
- Self-service join tokens (Tailscale-style auth keys that admit a node not
  yet in the signed manifest) and members that expire on their own. A yggtail
  invite only carries a manifest that already lists the node (section 5.6).
- Signing delegation and threshold signatures (k of n).
- Compatibility with regular Yggdrasil nodes.
- Stage 5 (userspace mode, exit node) is not planned.

## 1.4. Glossary

| Term | Meaning |
| --- | --- |
| node | a `yggtail run` process for one network on one machine |
| node key | the node's ML-DSA-65 key; its ID (SHA-256 of the public key) is the node's identity |
| root key | an ML-DSA-65 key used to sign the manifest; there may be several |
| manifest | a root-signed document: network id, root keys, nodes, ACL, DNS |
| network id | 24 random bits, written as 6 lowercase hex characters (`"a1b2c3"`); defines the address prefix `fd<id>::/32` |
| endpoint record | a record signed with the node key containing its external addresses |
| ext message | a new message on top of ironwood sessions (section 6.1) |
| bootstrap | a hint of a network node's address, optionally pinned to its key with `?key=` (from an invite, `run --bootstrap`, `connect`); used when the node has no links |
| manifest push | delivery of a signed manifest to a member over a separate ALPN connection that never becomes a link: by a joining node or by `net publish` from the admin machine (section 6.7) |
| admin machine | the machine with `root.key` and the admin working directory (docs/usage.md); it does not have to be a node |
| invite | a passphrase-encrypted file (`<name>.invite`) with the network id, root keys, bootstrap hints, the signed manifest and optionally the node key; used to join a node (section 5.6) |
| link | a transport connection between neighbors (quic, tls) |
| `KeyFilter` | the "key is a manifest member" check for all links |

## 1.5. Overview

The admin machine holds the root key and signs the manifest; nodes trust it
by the root key from their invite. Membership changes travel as signed
manifests; addresses travel as signed endpoint records. Non-members never
get a link (section 13).

```mermaid
flowchart LR
    subgraph admin["Admin machine (not a node)"]
        rk[("root.key")]
        src["network.hjson"] -->|"net sign"| sig["network.signed"]
        rk -.-> sig
        sig -->|"net invite"| inv["name.invite<br/>(encrypted)"]
    end
    inv -->|"join (passphrase)"| new["New node"]
    sig -->|"net publish<br/>(manifest push)"| a
    new -->|"manifest push,<br/>then link"| a
    subgraph net["Network: members only, links over quic / tls"]
        a["Node A"] <-->|"link"| b["Node B (public IP)"]
        b <-->|"link"| c["Node C (behind NAT)"]
        a -.-|"direct link after<br/>hole punching"| c
    end
    x["Non-member"] -.->|"rejected by KeyFilter"| b
```

Inside the network every link carries ironwood routing, ext messages
(manifest gossip, endpoint records, observed addresses, punch offers;
section 6) and the IPv6 traffic of `fd<id>::/32` (section 5.8).

**Node states** (package node; section 13, items 12, 19, 20):

```mermaid
stateDiagram-v2
    [*] --> active: join with an invite
    [*] --> pending: no manifest lists own key
    pending --> active: accepted manifest lists own key
    active --> pending: accepted manifest drops own key
    note right of pending
        tun down, deny-all table,
        no inbound links,
        only manifest gossip,
        with a stored manifest: members only
    end note
    note right of active
        links with members only,
        manifest ACL and DNS applied
    end note
```
