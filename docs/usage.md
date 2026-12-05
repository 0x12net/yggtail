# yggtail: commands and configuration

This guide covers yggtail as specified after stage 6 of the [specification](spec/README.md). Builds made before stage 6 differ: they use 2-character network ids, `dns.systemd_resolved` with an `all` mode, regular expressions (`re:`) in `domains`, WebSocket links, invite strings instead of invite files, `join --manifest`, `net publish` only through a local node, and `join` starts services itself.

- [1. Quick start](#1-quick-start)
- [2. How it fits together](#2-how-it-fits-together)
- [3. Network administration (`yggtail net`)](#3-network-administration-yggtail-net)
- [4. Node commands](#4-node-commands)
- [5. The manifest (`network.hjson`)](#5-the-manifest-networkhjson)
- [6. Node configuration (`config.hjson`)](#6-node-configuration-confighjson)
- [7. Running the service](#7-running-the-service)
- [8. Common tasks](#8-common-tasks)
- [9. Troubleshooting](#9-troubleshooting)

---

## 1. Quick start

This builds a network with two nodes. `pub1` is a server that other nodes can reach from the internet, and `laptop` sits behind NAT. The admin works on a third machine, which does not have to be a node.

Requirements on every node:
- Linux on x86_64 or arm64, with the `tun` module;
- the `nft` binary (nftables);
- yggtail installed from the deb package (Debian, Ubuntu; systemd) or the apk package (Alpine; OpenRC), or the binary plus `contrib/busybox-init/S42yggtail` for BusyBox init.

To check the overlay later, install `ping` and `dig` as well.

### 1.1. Create the network (admin machine)

```sh
mkdir mynet && cd mynet
yggtail net init --base-domain home.lan
```

This creates `root.key` (keep it safe and never copy it to nodes), `network.hjson` and an empty `admin.hjson` with comments. Note the network id it prints, for example `a1b2c3`. The default port of this network is `0x5a00` plus the last byte of the id: `23235` for `a1b2c3`.

### 1.2. Add the first node

```sh
# admin machine
yggtail net add-node --name pub1 --tags server --generate-key --address 203.0.113.5
# adds pub1 and signs; its key goes to keys/pub1.key, its address to admin.hjson
yggtail net invite --name pub1
# asks for a passphrase twice (at least 8 characters) and writes pub1.invite;
# the warning about missing bootstrap addresses is expected for the first node
scp pub1.invite root@pub1:/tmp/

# pub1
yggtail join /tmp/pub1.invite                         # asks for the passphrase
rm /tmp/pub1.invite
systemctl enable --now yggtail@a1b2c3                 # join prints this command
yggtail status
```

`pub1` is `active` right away. Open UDP and TCP port `23235` in its firewall.

### 1.3. Check the bootstrap address

`--address` in step 1.2 already put `pub1` into `admin.hjson`:

```hjson
{
  bootstrap: [
    "quic://203.0.113.5:23235?key=<public key of pub1>"
    "tls://203.0.113.5:23235?key=<public key of pub1>"
  ]
}
```

Every later invite connects to `pub1` there and accepts only its key. If you skipped `--address` or the address is different (port forwarding, DNS name), take the URIs that `pub1` reports itself and edit `admin.hjson`:

```sh
# pub1
yggtail status                    # section "endpoints"
journalctl -u yggtail@a1b2c3 | grep -A5 'endpoints changed'
```

```
endpoints changed (seq 1796292000123), bootstrap URIs:
  quic://203.0.113.5:23235?key=<hex>  source=observed  scope=public  nat=cone
  quic://192.168.1.10:23235?key=<hex>  source=local  scope=lan
```

Use the `scope=public` ones. Right after the first start the list may hold only `local` addresses: a public address behind NAT appears once neighbors or the router confirm it.

### 1.4. Add more nodes

```sh
# admin machine
yggtail net add-node --name laptop --tags admin --generate-key
yggtail net invite --name laptop                      # writes laptop.invite

# laptop (copy laptop.invite there any way you like)
yggtail join laptop.invite                            # asks for the passphrase
systemctl enable --now yggtail@a1b2c3
```

No publishing step is needed: `laptop` hands the manifest from its invite to `pub1` before linking, and the rest of the network gets it from there. This works because the invite lists `pub1` with its key (`--address` in step 1.2).

Several nodes can be added first and invited afterwards. With `--address` on each reachable one, every invite lists the others as bootstrap addresses:

```sh
yggtail net add-node --name pub1 --generate-key --address 203.0.113.5
yggtail net add-node --name pub2 --generate-key --address 198.51.100.7
yggtail net add-node --name laptop --generate-key
yggtail net invite --name pub1     # bootstrap: pub2
yggtail net invite --name pub2     # bootstrap: pub1
yggtail net invite --name laptop   # bootstrap: pub1, pub2
```

Send the invite file and the passphrase over different channels. Without copying the file: `ssh -t root@laptop yggtail join - < laptop.invite` (the file goes through stdin, the passphrase is asked on the terminal).

### 1.5. Check

```sh
yggtail status          # state: active, serial, own name and address
yggtail peers           # links to other nodes
yggtail nodes           # all members and whether they are online
ping pub1.home.lan
```

The `net init` manifest allows all traffic between nodes. To restrict it, see [ACL](#53-acl).

---

## 2. How it fits together

- **Root key.** It signs the manifest. It stays on the admin machine and is never needed on a node.
- **Manifest.** A signed document with the network id, the root public keys, the nodes (name, key, tags, domains), the ACL and the network's DNS servers. Every node keeps the newest manifest it has accepted. A node only links with keys listed in it.
- **Node.** One `yggtail run` process for one network on one machine. Its key is its identity. Its address and subnet are derived from that key and the network id.
- **Invite.** A file `<name>.invite`, always encrypted with a passphrase. It holds the network id, the root public keys, bootstrap addresses, the signed manifest and the node's name, and optionally the node's private key. A node that joins with it starts `active` at once.
- **Gossip.** Manifests and node addresses spread from node to node. Handing a manifest to any one member (`net publish`, or a joining node that brings it) is enough to reach the whole network.
- **Reachability.** Nodes in different LANs need at least one node that the others can dial: a public IP, a UPnP or NAT-PMP mapping, a forwarded port, or global IPv6 without an inbound firewall. After that, nodes behind NAT punch direct links where the NAT allows it and relay through the network otherwise. Nodes in one LAN find each other by multicast.

### Addresses and names

For network `a1b2c3`:

| Item | Value |
| --- | --- |
| network prefix | `fda1:b2c3::/32` |
| node address | `fda1:b2c3:0…` (`/128`, derived from the key) |
| node subnet | `fda1:b2c3:1…::/64` (for a LAN behind the node) |
| interface | `yggtail-a1b2c3` |
| default port | `0x5a00` + last byte of the id: `23235` here (UDP for quic, TCP for tls) |
| node names | `<name>.<base_domain>` and `*.<name>.<base_domain>` |

### Files

Admin working directory (`--dir`, current directory by default):

| File | Contents |
| --- | --- |
| `network.hjson` | manifest source; edited by hand and by `net` commands |
| `network.signed` | signed manifest; this is what nodes receive |
| `root.key` | root private key |
| `admin.hjson` | bootstrap addresses for invites and destinations for `net publish`; created empty by `net init` |
| `keys/<name>.key` | node keys from `net add-node --generate-key`, kept for `net invite`; deleted by `net remove-node`, or by you once the node has joined |
| `<name>.invite` | invite files written by `net invite`; delete them once used |

`root.key`, `keys/` and `*.invite` hold private keys: never commit them, never copy them to shared storage, and back up `root.key` offline (losing it means no further manifest changes; leaking it hands over the network). Only `network.hjson` and `admin.hjson` may go into version control, with a `.gitignore` such as:

```
root.key
*.key
keys/
*.invite
```

With several admins, give each one an own root key (`net root add`, section [8.5](#85-rotate-the-root-key)) instead of sharing `root.key`, and pull `network.hjson` before every change: the manifest with the higher serial wins, and nothing merges concurrent edits.

On a node:

| Path | Contents |
| --- | --- |
| `/etc/yggtail/<id>/config.hjson` | machine settings ([section 6](#6-node-configuration-confighjson)) |
| `/var/lib/yggtail/<id>/node.key` | node private key, the only file that needs a backup |
| `/var/lib/yggtail/<id>/trust.json` | network id and trusted root keys |
| `/var/lib/yggtail/<id>/manifest.signed` | last accepted manifest |
| `/var/lib/yggtail/<id>/peers.cache` | known node addresses and bootstrap hints |
| `/run/yggtail/<id>.sock` | admin socket; root and the `yggtail` group |

---

## 3. Network administration (`yggtail net`)

All `net` commands except `publish` run offline on the admin machine. Common option: `--dir D` sets the working directory (default `.`). The commands that edit `network.hjson` or `admin.hjson` keep your comments and formatting.

### `admin.hjson`

Admin settings in the working directory, not part of the manifest and never sent to nodes. `net init` creates it with comments and an empty list; `net add-node --address` adds entries; you may edit it by hand.

```hjson
{
  # Reachable members: bootstrap addresses for invites (net invite)
  # and destinations for net publish.
  bootstrap: [
    "quic://203.0.113.5:23235?key=<public key of pub1>"
    "tls://vpn.example.com:443?key=<public key of pub1>"
  ]
}
```

- `bootstrap` — addresses of reachable members:
  - `net invite` puts them into invites, minus the node's own;
  - `net publish` pushes the manifest to them;
  - `net remove-node` drops the entries of the removed node.
- URIs use `quic` or `tls` with a port; `tcp`, `ws`, `wss` and `socks` are rejected everywhere.
- Keep `?key=`: without it an invite still works, but a joining node cannot bring its manifest to that address, and `net publish` skips it.

### `net init`

```
yggtail net init --base-domain D [--id HHHHHH]
```

Creates `root.key` and a commented `admin.hjson` with an empty `bootstrap` list (each only if it does not exist), and `network.hjson` with:
- that key in `root_keys`;
- an empty `nodes` list;
- one ACL rule that allows all traffic between nodes.

The id is random unless `--id` gives 6 hex digits.

### `net add-node`

```
yggtail net add-node --name N [--tags a,b] (--key HEX | --generate-key) [--address A]... [--root-key F]...
```

Adds a node to `network.hjson` and signs the manifest (like `net sign`). It writes no invite; run [`net invite`](#net-invite) for that, now or later.
- `--generate-key`: generates the node key and stores it in `keys/<name>.key` (mode `0600`) for `net invite`.
- `--key HEX`: the node keeps its own key (`yggtail keygen` on the node); its invite has no key and the node joins with `join --key`.
- `--address A`: where this node can be dialed. `203.0.113.5` or `vpn.example.com` means quic and tls on the network's default port, `host:port` means quic and tls on that port, a full `quic://` or `tls://` URI means exactly that. Each address is added to `bootstrap` in `admin.hjson`, pinned to the node's key, so the invites of all other nodes connect to it. Loopback and link-local addresses and addresses inside a yggtail network prefix (`fd<id>::/32`, `200::/7`) are refused.
- `--root-key F`: sign with these keys instead of `root.key`, as in `net sign`.

The node brings the new manifest into the network itself when it joins: it hands it to a bootstrap node whose key the invite pins. Without such a bootstrap address (no `--address` anywhere, or hints without `?key=`), run [`net publish`](#net-publish) with `--to` or `--local`.

### `net remove-node`

```
yggtail net remove-node --name N [--root-key F]...
```

Removes the node and signs (with `--root-key` as in `net sign`), removes its entries from `bootstrap` in `admin.hjson` and deletes `keys/<name>.key`. After publishing, every node closes its links to the removed key; the removed node receives the new manifest first and switches to `pending`.

### `net invite`

```
yggtail net invite --name N [--bootstrap URI]... [--passphrase-file F] [--out F] [--force]
```

Checks `network.signed` first (see [checks](#checks-before-invite-and-publish)), then writes the invite file `<name>.invite` (`--out F` for another path, mode `0600`) for a node that is in `network.signed`. The manifest does not change.
- The node key is included if `keys/<name>.key` exists (the node was added with `--generate-key`); otherwise the node joins with `join --key`.
- Bootstrap addresses come from `--bootstrap`, otherwise from `admin.hjson`, without the node's own ones; an invite takes at most 8. An invite without any address works only through multicast in the LAN, which is expected for the first node.
- The passphrase is read from `--passphrase-file`, or asked twice on the terminal. It must be at least 8 characters.

Run it again to re-issue a lost invite, or to restore a node on a clean machine from its `node.key` backup.

### `net sign`

```
yggtail net sign [--root-key F]...
```

Validates `network.hjson`, then:
- sets `serial` to `max(previous + 1, now)` and writes it back to `network.hjson`;
- signs with each given key (default `root.key`) and writes `network.signed`.

Run it after every manual edit. It rejects, among others:
- duplicate names or keys;
- unknown ACL names and tags;
- conflicting `domains`;
- `domains` entries under `base_domain`, `ip6.arpa` or `in-addr.arpa`;
- nameservers inside the network prefix;
- an address or subnet collision between two nodes (regenerate one key).

It warns about:
- ACL rules that match no node;
- a single-label `base_domain` or wildcard such as `*.lan`;
- an empty `acl`;
- an empty `network.nameservers`.

### `net verify`

```
yggtail net verify [file]
```

Checks the signature and schema of `network.signed` (or the given file) and prints the serial and the signer fingerprints. Exits with 1 if the check fails.

### `net publish`

```
yggtail net publish [file] [--to URI]... [--force]
yggtail net publish --local [file] [--id ID] [--wait] [--force]
```

Both forms check `network.signed` first (see [checks](#checks-before-invite-and-publish)).

**From the admin machine** (default): pushes the envelope (`./network.signed` by default) straight to members of the network: every bootstrap URI with `?key=` in `admin.hjson`, or the `--to` URIs. The admin machine does not have to be a node. Each member is checked against its pinned key before it gets the manifest; URIs without `?key=` are skipped. The command prints one line per member (`accepted`, `already newer or equal`, `rejected: …`, or the connection error) and exits with 0 if at least one member accepted it or already had it, 3 otherwise. Gossip delivers it to the rest within seconds.

**`--local`**: on a machine that runs a node of this network, as root or a member of the `yggtail` group, hands the envelope to that node through its admin socket. Use it when no member can be reached from the admin machine. With `--wait`, it waits up to 60 s until at least one directly linked neighbor whose endpoint record has a public address (a global IP or a DNS name, `scope=public` in `status`) announces the new serial, so the manifest has left the LAN. If none does, it prints a warning and still exits with 0. `--to` cannot be combined with `--local`; `--id` and `--wait` need `--local`.

Adding a node needs no publishing (a joining node brings its manifest). Publish after removals and after edits of ACL, tags, domains or DNS servers:

```sh
# admin machine: edit network.hjson, then
yggtail net sign
yggtail net publish
```

### Checks before invite and publish

`net add-node` and `net remove-node` validate and sign by themselves, like `net sign`. `net root add/remove` do not sign: you choose the key with `net sign --root-key`. Before using `network.signed`, `net invite` and `net publish`:
1. verify it like `net verify` (signature, schema, the same network id as `network.hjson`); a failure always stops them;
2. refuse if `network.hjson` has edits that are not signed yet: "network.hjson has changes that are not signed; run `yggtail net sign`". Comments and formatting do not count. `--force` skips this check when you mean to use the last signed manifest; `net publish` with another file skips it too.

### `net root add` / `net root remove`

```
yggtail net root add <hex>
yggtail net root remove <hex | fingerprint>
```

Changes `root_keys` in `network.hjson` without signing. It is used for root rotation ([section 8.5](#85-rotate-the-root-key)).

---

## 4. Node commands

Common rules:
- `--id ID` can be left out when the machine has exactly one network.
- `--json` switches any command's output to JSON.
- Exit codes: `0` success, `1` negative result: `acl check` denied; `net verify` or `config check` failed; `net sign`, `net add-node`, `net remove-node` or `net root add|remove` produced a manifest that fails validation (nothing is written); `net invite` or `net publish` found `network.signed` broken, of another network or older than unsigned edits in `network.hjson`; the node rejected the envelope of `net publish --local`, `2` usage error, `3` runtime error.

### `join`

```
yggtail join <file | -> [--key F] [--passphrase-file F]
```

Joins a network by an invite file, or by an invite read from stdin (`-`). The passphrase is asked on the terminal or read from `--passphrase-file`.

- The manifest inside the invite is checked against the invite's root keys and network id.
- The node key comes from the invite. If the invite has no key, `--key F` is required; that key must be the one the admin added for this node name. `--key` with an invite that contains a key is an error.
- Creates `/var/lib/yggtail/<id>/` with the key, the trust and the manifest, and `/etc/yggtail/<id>/config.hjson` from the template if it does not exist. Fails if the network is already joined on this machine.

The node starts `active`. `join` does not start anything; it prints the start command for the detected init system ([section 7](#7-running-the-service)). If systemd-resolved is not found, it writes `dns.system: "off"` into the new config and explains the alternatives.

### `keygen`

```
yggtail keygen [--out F]
```

Generates a node key (PEM, `0600`) into `F` (default `node.key`; an existing file is never overwritten) and prints its public key and fingerprint.

### `status`

```
yggtail status [--id ID]
```

Shows:
- the state (`pending` or `active`), the manifest serial and the root key fingerprints;
- the node's own name, address and subnet;
- its endpoints as ready bootstrap URIs (`quic://…?key=…`) with source and scope, for `admin.hjson`;
- the NAT type, the ACL state, the DNS state and the number of links.

It also warns about a missed root rotation, an ACL error, a DNS port conflict or a disabled firewall.

### `peers`

```
yggtail peers [--id ID]
```

Lists links: key, name, URI, transport, latency, bytes.

### `nodes`

```
yggtail nodes [--id ID]
```

Lists the manifest members: name, address, tags, whether their address record is known and whether they are online.

### `connect`

```
yggtail connect <URI> [--id ID]
yggtail connect --forget <URI> [--id ID]
```

Adds or removes a bootstrap hint on a running node. Hints are used only when the node has no links at all. Up to 8 are kept, and they survive restarts. URIs use `quic://` or `tls://` with a port, optionally with `?key=<hex>`.

### `acl show` / `acl check`

```
yggtail acl show [--id ID]
yggtail acl check <from> <to> <port> [--id ID]
```

- `acl show` prints the nftables table generated from the manifest.
- `acl check` evaluates the ACL of the running node's manifest without nftables:
  - `<from>` and `<to>` are a node name, an IPv6 address or `subnet:<name>`;
  - `<port>` is `icmp`, `tcp/N` or `udp/N`.

  It prints `allow (acl[N])` or `deny`. Example: `yggtail acl check laptop nas tcp/22`.

### `config default` / `config check`

```
yggtail config default [--json]
yggtail config check [--id ID | --file F]
```

- `config default` prints the commented config template (with `--json`, the effective defaults).
- `config check` validates a config and prints the effective values with defaults filled in.

### `trust reset`

```
yggtail trust reset (--root <hex>... | --manifest network.signed) [--id ID]
```

Run it with the node stopped. It replaces the trusted root keys:
- with `--root`: full keys only (a fingerprint is not enough); the stored manifest is deleted;
- with `--manifest`: the keys and the manifest from the file.

Use it when `status` reports a missed root rotation.

### `dns restore`

```
yggtail dns restore [--id ID]
```

Restores `/etc/resolv.conf` from the saved original if the file still carries this network's marker. Init scripts call it after the daemon stops; run it by hand after a crash if DNS is broken.

### `run`

```
yggtail run --id ID [--bootstrap URI]...
```

The daemon, started by the init system. `--bootstrap` adds hints like `connect`.

---

## 5. The manifest (`network.hjson`)

```hjson
{
  network: {
    id: "a1b2c3"
    base_domain: "home.lan"
    nameservers: ["9.9.9.9", "1.1.1.1"]
    serial: 1796292000
  }
  root_keys: ["<hex>"]
  nodes: [
    {
      name: "nas"
      key: "<hex>"
      tags: ["server"]
      domains: ["git.example.com", "*.media.home"]
    }
    { name: "laptop", key: "<hex>", tags: ["admin"] }
    { name: "router", key: "<hex>", tags: ["gateway"] }
  ]
  acl: [
    { from: ["tag:admin"], to: ["*"], ports: ["*"] }
    { from: ["*"], to: ["*"], ports: ["icmp"] }
    { from: ["*"], to: ["tag:server"], ports: ["tcp/80", "tcp/443", "tcp/22"] }
    { from: ["tag:admin"], to: ["subnet:router"], ports: ["*"] }
  ]
}
```

### 5.1. Fields

| Field | Rules |
| --- | --- |
| `network.id` | 6 lowercase hex digits; set by `net init`, never changes |
| `network.base_domain` | DNS name for node names, lowercase, no trailing dot |
| `network.nameservers` | 0–4 upstream DNS servers for the whole network: `IP`, `IP:port`, `[IPv6]:port` |
| `network.serial` | set by `net sign`; do not edit |
| `root_keys` | 1–8 root public keys |
| `nodes` | 1–250 nodes; `net init` writes an empty list, the first `net add-node` fills it |
| `nodes[].name` | `a-z`, `0-9`, `-`; unique |
| `nodes[].key` | node public key, 64 hex digits; unique |
| `nodes[].tags` | 0–32 tags, same syntax as names |
| `nodes[].domains` | 0–64 extra names, see below |
| `acl` | 0–250 allow rules, 1–64 entries per field; required; `[]` denies everything |

The signed payload is limited to 40 KiB. That is roughly 150–250 nodes, depending on domains and rules.

### 5.2. Names

Every node gets `<name>.<base_domain>` and `*.<name>.<base_domain>` automatically. `domains` adds more names that resolve to the node's address. There are no regular expressions (`net sign` rejects entries starting with `re:`); an entry is one of:
- an exact name (`git.example.com`) matches only itself;
- a wildcard (`*.media.home`) matches names under the suffix, not the suffix itself.

Entries may not lie under `base_domain`, `ip6.arpa` or `in-addr.arpa`, and two nodes cannot claim the same entry.

### 5.3. ACL

Rules only allow; their order does not matter; the receiving node enforces them with nftables.

```
selector = "*" | name | "tag:" tag | "subnet:*" | "subnet:" name | "subnet:tag:" tag
port     = "*" | "icmp" | "tcp/*" | "udp/*" | "tcp/N" | "udp/N" | "tcp/N-M" | "udp/N-M"
```

- `to: ["*"]` means every node address, but not the subnets behind nodes. To open subnets, use `subnet:*`.
- `icmp` means ping (ICMPv6 echo request). Error messages such as packet-too-big always pass.
- Established connections always pass. When a rule is removed, open connections that it allowed are cut.
- The node's own DNS resolver port is never reachable from the network.

Examples:

```hjson
# admins anywhere
{ from: ["tag:admin"], to: ["*"], ports: ["*"] }
# web and SSH on servers for everyone
{ from: ["*"], to: ["tag:server"], ports: ["tcp/80", "tcp/443", "tcp/22"] }
# one node to one node
{ from: ["laptop"], to: ["nas"], ports: ["tcp/445"] }
# a port range
{ from: ["tag:dev"], to: ["tag:devbox"], ports: ["tcp/3000-3999"] }
# the LAN behind router for family and admins
{ from: ["tag:admin", "tag:family"], to: ["subnet:router"], ports: ["*"] }
# allow everything, including subnets
{ from: ["*"], to: ["*", "subnet:*"], ports: ["*"] }
```

Check a decision before publishing: `yggtail acl check laptop nas tcp/445`.

---

## 6. Node configuration (`config.hjson`)

The file is `/etc/yggtail/<id>/config.hjson`. A missing file or a missing key takes the default value, and an unknown key is a startup error. `yggtail config default` prints the full commented template. `yggtail join` creates the file from that template, and the deb and apk packages install it as `/usr/share/doc/yggtail/config.example.hjson`. `yggtail config check` validates a file and prints the effective values.

The file holds only machine settings. The network id and the root keys are in `trust.json`; names, tags, domains, the ACL and `network.nameservers` are in the manifest. There are no peer lists, passwords or proxy settings: a node links only with the keys of the manifest, and its bootstrap addresses come from the invite, `connect` and `run --bootstrap`.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `[]` = `["::"]` | where to accept links. Full URIs (`quic://[::]:443`, `tls://0.0.0.0:443`) or shorthands: `"<addr>"` = quic and tls on the default port, `"<addr>:<port>"` = quic and tls on that port |
| `advertise` | `[]` | extra addresses announced to other nodes, for forwarded ports, DDNS or a reverse proxy. Same syntax as `listen`; a shorthand without a port uses the listener port |
| `nat.upnp` | `true` | open the port on the router via UPnP or NAT-PMP |
| `nat.hole_punching` | `true` | punch direct links between nodes behind NAT |
| `multicast.enabled` | `true` | find nodes in the LAN with encrypted beacons |
| `multicast.exclude` | `["yggtail-*", "docker*", "veth*", "br-*", "virbr*", "lo"]` | interfaces to skip (globs) |
| `multicast.include` | `[]` | if set, only these interfaces |
| `links.persistent` | `3` | how many standing links to keep |
| `links.direct_idle_timeout` | `"5m"` | when to close an idle direct link |
| `tun.name` | `""` = `yggtail-<id>` | interface name, up to 15 characters of `A-Za-z0-9_.-` |
| `tun.mtu` | `65535` | MTU, at least 1280 |
| `dns.enabled` | `true` | run the node's DNS resolver |
| `dns.listen` | `"auto"` | `[<node address>]:53`; set `"auto:5353"` if port 53 is taken |
| `dns.system` | `"resolved"` | how the machine's DNS reaches the resolver, see [6.1](#61-dns-modes) |
| `dns.nameservers` | `[]` | upstream servers for this machine; if set, replaces `network.nameservers` |
| `firewall` | `"nftables"` | `"none"` disables filtering: every member reaches every port |
| `admin` | `""` = `unix:///run/yggtail/<id>.sock` | admin socket |
| `log_level` | `"info"` | `error`, `warn`, `info`, `debug` |

Examples:

```hjson
# a server behind nginx that shares 443 with a website
{
  listen: ["tls://127.0.0.1:8443", "quic://[::]:23235"]
  advertise: ["tls://vpn.example.com:443", "quic://vpn.example.com:23235"]
}
```

```hjson
# a machine that already runs dnsmasq on port 53
{
  dns: { listen: "auto:5353", system: "resolved" }
}
```

```hjson
# a LAN-only node, no UPnP
{
  listen: ["192.168.1.10"]
  nat: { upnp: false }
}
```

### 6.1. DNS modes

The resolver answers network names, `domains` and reverse lookups of network addresses. It forwards everything else upstream: `dns.nameservers`, otherwise `network.nameservers`. Without any upstream server, forwarded queries get SERVFAIL. It answers only its own machine.

| `dns.system` | What goes to the resolver | If the node is down |
| --- | --- | --- |
| `"resolved"` | only the network's names, `domains` and reverse zones (split DNS via systemd-resolved; inspect the routes with `resolvectl domain yggtail-<id>`; there is no mode that routes all names there) | network names fail, everything else works |
| `"resolv.conf"` | all DNS of the machine; the node rewrites `/etc/resolv.conf` and restores it on stop | all DNS fails until the file is restored (`yggtail dns restore`) |
| `"off"` | whatever you route there yourself | depends on your setup |

`"resolv.conf"` refuses to take over the file if:
- it is a symlink;
- the resolver is not on port 53;
- there is no upstream server;
- another network already owns the file.

The original is kept in `/var/lib/yggtail/<id>/resolv.conf.orig`. If a DHCP client or NetworkManager rewrites the file, the node takes it back within 30 seconds.

With `"off"`, `yggtail status` shows the resolver address to use. Two typical setups:
- **`/etc/resolv.conf` by hand**, keeping a fallback server so external names survive a stopped node:

  ```
  nameserver fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97
  nameserver 192.168.1.1
  options timeout:1 attempts:1
  ```
- **dnsmasq in front** on port 53, with the resolver moved to `dns.listen: "auto:5353"`:

  ```
  server=/home.lan/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  server=/0.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  server=/1.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  ```

  Add a `server=/<domain>/…` line for each entry of `domains` you need.
- **Unbound in front**, same resolver address. Unbound answers private reverse zones locally by default, so let `d.f.ip6.arpa` through:

  ```
  server:
      local-zone: "d.f.ip6.arpa." nodefault
      domain-insecure: "home.lan."
      domain-insecure: "d.f.ip6.arpa."
  forward-zone:
      name: "home.lan."
      forward-addr: fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97@5353
  forward-zone:
      name: "0.3.c.2.b.1.a.d.f.ip6.arpa."
      forward-addr: fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97@5353
  forward-zone:
      name: "1.3.c.2.b.1.a.d.f.ip6.arpa."
      forward-addr: fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97@5353
  ```

  Add a `forward-zone` for each entry of `domains` you need.

---

## 7. Running the service

yggtail never enables, starts or stops services. `join` prints the commands; you run them.

**systemd** (deb package):

```sh
systemctl enable --now yggtail@a1b2c3
systemctl restart yggtail@a1b2c3
journalctl -u yggtail@a1b2c3
systemctl disable --now yggtail@a1b2c3
```

The unit runs sandboxed (only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE`, no new privileges, a read-only system except `/var/lib/yggtail`, `/run/yggtail` and `/etc/resolv.conf`, no devices except `/dev/net/tun`; review it with `systemd-analyze security yggtail@a1b2c3`) and restores `/etc/resolv.conf` after any stop, including a crash. It also allows only `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` sockets and the `@system-service` system calls, hides home directories and gives the service a private `/tmp`; the `nft` and `resolvectl` processes it starts inherit the same limits.

**OpenRC** (Alpine package; it creates the `yggtail` group and installs `/etc/init.d/yggtail`):

```sh
apk add ./yggtail-<version>.apk   # trust the .rsa.pub that came with it in /etc/apk/keys, or add --allow-untrusted
ln -s /etc/init.d/yggtail /etc/init.d/yggtail.a1b2c3
rc-update add yggtail.a1b2c3 default
rc-service yggtail.a1b2c3 start
```

The service keeps only `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` in its bounding set, sets `no_new_privs` and runs `yggtail dns restore` on stop.

**BusyBox init** (copy `contrib/busybox-init/S42yggtail` to `/etc/init.d/` and create the `yggtail` group): `/etc/init.d/S42yggtail start`, `stop` and `restart` act on every network that has `/var/lib/yggtail/<id>/trust.json`; `stop` runs `yggtail dns restore`. It runs without a sandbox: the daemon keeps full root privileges.

**Docker**: run with `--cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --security-opt no-new-privileges`, `--device /dev/net/tun`, volumes for `/etc/yggtail` and `/var/lib/yggtail`, and host networking or a dedicated network namespace. The image's entrypoint is `yggtail`, so the arguments are the command itself:

```sh
docker run --network host --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges --device /dev/net/tun \
  -v /var/lib/yggtail:/var/lib/yggtail -v /etc/yggtail:/etc/yggtail <image> run --id a1b2c3
```

Several networks on one machine are independent services (`yggtail@<id1>`, `yggtail@<id2>`), each with its own directory, interface, port and nft table. Two networks whose ids end in the same byte get the same default port; set `listen` on one of them.

---

## 8. Common tasks

### 8.1. Add a node whose key never leaves it

```sh
# new node
yggtail keygen --out node.key               # send the public key to the admin

# admin machine
yggtail net add-node --name nas --tags server --key <public key>
yggtail net invite --name nas               # writes nas.invite

# new node
yggtail join nas.invite --key node.key
rm node.key                                 # join copied it into /var/lib/yggtail/<id>/
systemctl enable --now yggtail@a1b2c3
```

### 8.2. Remove a node

```sh
yggtail net remove-node --name laptop
yggtail net publish
```

### 8.3. Change tags, domains, ACL or DNS servers

Edit `network.hjson`, then `net sign` and publish as above.

### 8.4. Replace a node key

Use this when `node.key` is lost or compromised, or the machine was reinstalled without a backup.

1. On the node: `yggtail keygen --out new.key` and send the public key to the admin.
2. Admin: replace `key` of that node in `network.hjson` (name, tags and domains stay), `net sign`, publish.
3. On the node: stop the service, copy `new.key` over `/var/lib/yggtail/<id>/node.key` (mode `0600`), start the service. It starts `pending` and becomes `active` when the manifest with its new key arrives.

The node's address and subnet change with the key. Names and ACL keep working; hard-coded addresses and a LAN behind the node must be updated.

### 8.5. Rotate the root key

```sh
yggtail keygen --out root2.key                 # the new root key
yggtail net root add <public key of root2>
yggtail net sign                               # signed by the old root.key, trusts both
# publish and wait until every node has it (yggtail status on nodes shows the serial)
yggtail net root remove <old key or fingerprint>
yggtail net sign --root-key root2.key          # signed by the new key only
# publish; then replace root.key with root2.key
```

A node that was offline during the first step rejects the second manifest. Its `status` reports a missed rotation. Repair it with the node stopped:

```sh
yggtail trust reset --manifest network.signed
```

Or, without copying the manifest, trust the new root key directly. Verify the key out of band first (compare the fingerprint with the admin), then stop the instance, run `yggtail trust reset --id <id> --root <public key of root2>` and start it again; the node fetches the current manifest from the network. It needs a way in: a bootstrap address (from its invite or `yggtail connect`) or a member on the same LAN.

### 8.6. Leave a network / remove an instance

```sh
systemctl disable --now yggtail@a1b2c3         # OpenRC: rc-service yggtail.a1b2c3 stop; rc-update del yggtail.a1b2c3; rm /etc/init.d/yggtail.a1b2c3
rm -r /var/lib/yggtail/a1b2c3 /etc/yggtail/a1b2c3
```

Ask the admin to run `net remove-node`; until then the node only shows as offline.

### 8.7. Node behind a reverse proxy on port 443

Links use `quic` and `tls` only; WebSocket links are not supported. To share TCP port 443 with a website, the proxy passes TLS through by SNI without terminating it, so the link handshake stays bound to the node's own TLS session. nginx:

```nginx
stream {
  map $ssl_preread_server_name $backend {
    vpn.example.com  127.0.0.1:8443;
    default          127.0.0.1:4443;    # the website
  }
  server {
    listen 443;
    ssl_preread on;
    proxy_pass $backend;
  }
}
```

HAProxy:

```
frontend tls443
  mode tcp
  bind :443
  tcp-request inspect-delay 5s
  tcp-request content accept if { req.ssl_hello_type 1 }
  use_backend yggtail if { req.ssl_sni -i vpn.example.com }
  default_backend website
backend yggtail
  mode tcp
  server node 127.0.0.1:8443
```

Node config: `listen: ["tls://127.0.0.1:8443"]`, `advertise: ["tls://vpn.example.com:443"]`. The advertised host must be a DNS name, because dialers send it as the SNI. QUIC cannot be proxied: forward its UDP port directly or do not advertise it. Links accepted through the proxy report the proxy's address as their remote address.

### 8.8. LAN behind a node (subnet router)

yggtail routes the node's `/64` subnet to it and filters it with `subnet:` rules; the LAN side is up to you. On the router node:

```sh
sysctl -w net.ipv6.conf.all.forwarding=1
ip -6 addr add <subnet>::1/64 dev lan0          # <subnet> from yggtail status
```

LAN hosts need addresses from the `/64` (radvd, `dnsmasq --enable-ra` or static) and a route to `fd<id>::/32` via the router. Advertise it with an RA route option or configure it statically. Then allow access in the manifest, for example `{ from: ["tag:admin"], to: ["subnet:router"], ports: ["*"] }`.

### 8.9. Back up and restore a node

Back up `/var/lib/yggtail/<id>/node.key` only. To restore on a clean machine:
1. Admin: `yggtail net invite --name <name>`, then send the invite file.
2. Node: `yggtail join <name>.invite --key node.key` and start the service. If `keys/<name>.key` is still on the admin machine, the invite contains the key: join without `--key`.

The address, name and access rules stay the same.

**Full state copy.** To move an instance without the admin, stop it and archive `/etc/yggtail/<id>` and `/var/lib/yggtail/<id>` with ownership and permissions; protect the archive like a private key. Restore both directories with the service stopped, then start it. Keep the original instance offline while the copy uses its identity, and compare the restored serial and root fingerprints (`yggtail status`) with the admin's: a copy older than a root rotation needs the repair of section 8.5.

### 8.10. Update the package

Record the node address, key, serial and root fingerprints (`yggtail status --id <id> --json`). Install the new package (`dpkg -i ./<package>.deb` or `apk add ./<package>.apk`), then restart each instance (`systemctl restart yggtail@<id>` or `rc-service yggtail.<id> restart`): the package does not restart running services. Check identity, trust and a link to a peer that still runs the previous version before updating that peer. To roll back between compatible versions, install the previous package and restart.

---

## 9. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `status` stays `pending` | The node's key is not in the manifest it has. Check `nodes` at the admin and publish. If the node has no links, check the bootstrap hints (`connect`) and the reachability of the bootstrap node. |
| `status` reports a missed root rotation | The node skipped the transition manifest. Run `trust reset --manifest network.signed` with the node stopped. |
| `acl: error` | `nft` failed. The node keeps a deny-all table and retries every minute; see the log. |
| DNS: "address in use" | Another DNS server holds port 53. Set `dns.listen: "auto:5353"` (works with `"resolved"` and `"off"`). |
| `run` exits: prefix conflict | Another interface already routes `fd<id>::/32`. |
| `run` exits: port in use | Another network on this machine uses the same default port. Set `listen`. |
| No direct link between two nodes behind NAT | Both NATs are symmetric, or hole punching is off. Traffic still flows through other nodes. Check `yggtail status` (NAT type) and `yggtail peers`. When a relay fails, idle QUIC links notice it within about 4 s (they send keepalives every second); an application then recovers on its own next retransmission. |
| External names stop resolving after a crash in `"resolv.conf"` mode | Run `yggtail dns restore`. |
| A rule change did not cut an open UDP flow | Known limitation: while an application on the node keeps sending to the former peer, replies still pass. TCP is cut immediately. |

For details, set `log_level: "debug"` and read the service log.
