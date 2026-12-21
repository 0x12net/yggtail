# yggtail: commands and configuration

- [1. Quick start](#1-quick-start)
- [2. How it fits together](#2-how-it-fits-together)
- [3. Network administration
  (`yggtail net`)](#3-network-administration-yggtail-net)
- [4. Node commands](#4-node-commands)
- [5. The manifest (`network.hjson`)](#5-the-manifest-networkhjson)
- [6. Node configuration (`config.hjson`)](#6-node-configuration-confighjson)
- [7. Running the service](#7-running-the-service)
- [8. Common tasks](#8-common-tasks)
- [9. Troubleshooting](#9-troubleshooting)

---

Root and node credentials use ML-DSA-65. The 64-character values shown by the
CLI and used in manifest entries and pins are SHA-256 IDs of the raw public
keys. Links and pushes require hybrid TLS 1.3 key exchange, and end-to-end
sessions use hybrid X25519 + ML-KEM-768 exchange.

Nodes refuse links to builds with a different link protocol version; upgrade
both ends of a link.

## 1. Quick start

This builds a network with three nodes. `pub1` is a server that other nodes
can reach from the internet; `laptop` and `nas` sit behind NAT in different
places. They find each other through `pub1` and then link directly where their
NATs allow it. The admin works on another machine, which does not have to be a
node.

Each node needs Linux (x86_64 or arm64) with nftables and the yggtail package:
deb for Debian and Ubuntu, apk for Alpine. Elsewhere use the Docker image
([section 7](#docker)).

### 1.1. Create the network (admin machine)

```sh
mkdir mynet && cd mynet
yggtail net init --base-domain home.lan
```

This creates `root.key` (keep it safe and never copy it to nodes),
`network.hjson` and an empty `admin.hjson` with comments. Note the network id
it prints, for example `a1b2c3`. The default port of this network is `0x5a00`
plus the last byte of the id: `23235` for `a1b2c3`.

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
    "quic://203.0.113.5:23235?key=<node ID of pub1>"
    "tls://203.0.113.5:23235?key=<node ID of pub1>"
  ]
}
```

Every later invite connects to `pub1` there and accepts only its key. If you
skipped `--address` or the address is different (port forwarding, DNS name),
take the URIs that `pub1` reports itself and edit `admin.hjson`:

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

Use the `scope=public` ones. Right after the first start the list may hold
only `local` addresses: a public address behind NAT appears once neighbors or
the router confirm it.

### 1.4. Add more nodes

```sh
# admin machine
yggtail net add-node --name laptop --tags admin --generate-key
yggtail net invite --name laptop                      # writes laptop.invite
yggtail net add-node --name nas --tags server --generate-key
yggtail net invite --name nas                         # writes nas.invite
yggtail net publish                                   # hands the new manifest to pub1

# laptop (copy laptop.invite there any way you like)
yggtail join laptop.invite                            # asks for the passphrase
systemctl enable --now yggtail@a1b2c3

# nas (the same with nas.invite)
yggtail join nas.invite
systemctl enable --now yggtail@a1b2c3
```

`net publish` pushes the new manifest to `pub1`, the address from step 1.2,
and the network learns about the new nodes. A joining node also hands the
manifest from its invite to `pub1` before linking, so a node still joins when
the publish reached nobody.

Several nodes can be added first and invited afterwards. With `--address` on
each reachable one, every invite lists the others as bootstrap addresses:

```sh
yggtail net add-node --name pub1 --generate-key --address 203.0.113.5
yggtail net add-node --name pub2 --generate-key --address 198.51.100.7
yggtail net add-node --name laptop --generate-key
yggtail net invite --name pub1     # bootstrap: pub2
yggtail net invite --name pub2     # bootstrap: pub1
yggtail net invite --name laptop   # bootstrap: pub1, pub2
```

Send the invite file and the passphrase over different channels. To join from
the admin machine over SSH, copy the file first and keep the terminal for the
passphrase:

```sh
scp laptop.invite root@laptop:
ssh -t root@laptop yggtail join laptop.invite    # asks for the passphrase
ssh root@laptop rm laptop.invite
```

`join -` reads the invite from stdin, which leaves no terminal for the
passphrase: use it only with `--passphrase-file`.

### 1.5. Check

```sh
yggtail status          # state: active, serial, own name and address
yggtail peers           # links to other nodes
yggtail nodes           # all members and whether they are online
ping pub1.home.lan

# laptop
ping nas.home.lan       # behind NAT on both sides: first through pub1
yggtail peers           # a direct link to nas appears once hole punching succeeds
```

If both NATs are symmetric, `laptop` and `nas` stay connected through `pub1`
(see [Troubleshooting](#9-troubleshooting)).

The `net init` manifest allows all traffic between nodes. To restrict it, see
[ACL](#53-acl).

---

## 2. How it fits together

- **Root key.** Signs the manifest. Lives only on the admin machine.
- **Manifest.** The signed list of nodes, their names and the ACL. A node
  talks only to nodes listed in it.
- **Node.** yggtail running on a machine. Its key is its identity; its address
  comes from the key.
- **Invite.** A passphrase-encrypted file that lets a machine join as a node.
- **Gossip.** Nodes pass the newest manifest to each other, so it is enough to
  hand it to one of them.
- **Reachability.** At least one node must be reachable from the others (a
  public IP or a forwarded port). Nodes behind NAT then link directly where
  they can and go through other nodes otherwise.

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
| `admin.hjson` | bootstrap addresses for invites and destinations for `net publish`; created empty by `net init`, filled by `net add-node --address`, editable by hand. Keep `?key=` in each URI: `net publish` skips entries without it |
| `keys/<name>.key` | node keys from `net add-node --generate-key`, kept for `net invite`; deleted by `net remove-node`, or by you once the node has joined |
| `<name>.invite` | invite files written by `net invite`; delete them once used |

`root.key`, `keys/` and `*.invite` hold private keys: never commit them, never
copy them to shared storage, and back up `root.key` offline (losing it means
no further manifest changes; leaking it hands over the network).

On a node:

| Path | Contents |
| --- | --- |
| `/etc/yggtail/<id>/config.hjson` | machine settings ([section 6](#6-node-configuration-confighjson)) |
| `/var/lib/yggtail/<id>/node.key` | node private key, the only file that needs a backup |
| `/var/lib/yggtail/<id>/trust.json` | network id, trusted root IDs, the last accepted manifest and the rollback floor (its serial and hash), written together |
| `/var/lib/yggtail/<id>/peers.cache` | known node addresses and bootstrap hints |
| `/run/yggtail/<id>.sock` | admin socket; root and the `yggtail` group: read the state, `connect`, `net publish --local` of a manifest a trusted root signed |

---

## 3. Network administration (`yggtail net`)

All `net` commands run on the admin machine in the current directory
(`--dir D` for another one) and keep the comments and formatting of
`network.hjson` and `admin.hjson`. Only `publish` needs the network.

### `net init`

```
yggtail net init --base-domain D [--id HHHHHH]
```

Creates `root.key`, `admin.hjson` and `network.hjson` with no nodes and one
ACL rule that allows all traffic. The id is random unless `--id` gives 6 hex
digits.

### `net add-node`

```
yggtail net add-node --name N [--tags a,b] (--key HEX | --generate-key) [--address A]... [--root-key-file F]...
```

Adds a node and signs the manifest.
- `--generate-key`: generates the node key into `keys/<name>.key`; the invite
  carries it.
- `--key HEX`: the node keeps a key made on it (`yggtail keygen`) and joins
  with `join --key-file`.
- `--address A`: where the node can be dialed (`203.0.113.5`, `host:port` or a
  full URI); added to `admin.hjson` pinned to the node's key.

### `net remove-node`

```
yggtail net remove-node --name N [--root-key-file F]...
```

Removes the node, its `admin.hjson` entries and `keys/<name>.key`, and signs.
It prints the removed node with its fingerprint and the new serial, and
reminds you to publish. After `net publish` the other nodes drop their links
to it and the removed node becomes `pending`.

### `net invite`

```
yggtail net invite --name N [--bootstrap URI]... [--passphrase-file F] [--out F] [--force]
```

Writes `<name>.invite` (mode `0600`) for a node in `network.signed`. It
carries the node key when `keys/<name>.key` exists, and up to 8 bootstrap
addresses from `--bootstrap` or `admin.hjson`. The passphrase (at least 8
characters) is asked twice or read from `--passphrase-file`. Run it again to
re-issue a lost invite. `--force` uses the last signed manifest even if
`network.hjson` has unsigned edits.

### `net sign`

```
yggtail net sign [--root-key-file F]...
```

Run it after editing `network.hjson` by hand. It validates the file, raises
`serial` and writes `network.signed`, signed with `root.key` or the given
keys. Errors stop it (duplicate names, unknown names in the ACL, conflicting
domains, an address collision between two nodes: regenerate one key); doubtful
settings only warn. At least one signing key must be listed in the `root_keys`
of the manifest being signed; otherwise it exits with 1 and writes nothing. A
signing key outside `root_keys` gets a warning and still signs: nodes that
trust it now accept the manifest. `add-node` and `remove-node` sign the same
way.

### `net verify`

```
yggtail net verify [file]
```

Checks the signature and schema of `network.signed` (or the file) and prints
the serial and the signers. Exits with 1 on failure.

### `net publish`

```
yggtail net publish [file] [--to URI]... [--require N] [--force]
yggtail net publish --local [file] [--id ID] [--wait] [--force]
```

Sends `network.signed` to the nodes listed in `admin.hjson` (or to `--to`);
from them it spreads to the rest of the network. Run it after every change of
the manifest.

It prints one line per address and ends with `delivered to N of M members`. A
member listed with several addresses counts once: they are tried in order
until one answers, the rest show `skipped`. A member that already holds this
or a newer manifest counts as delivered. Entries without `?key=` are skipped
with a warning and not counted. A pinned key that is not a node of the
manifest stops the command before anything is sent (exit `2`). With `--json`
the output is `{results, delivered, members, required}`, one entry in
`results` per address. A push needs about 164 kbit/s for the largest manifest;
a slower link drops it.

- `--require N`: succeed when `N` members took the manifest; by default every
  member must.
- `--local`: send it through the node on this machine instead, when the admin
  machine cannot reach any node.
- `--wait`: with `--local`, wait up to 60 s until a public neighbor holds the
  manifest.
- `--force`: send the last signed manifest even if `network.hjson` has
  unsigned edits.

Exit codes besides the common ones: `3` no member took the manifest, `4` some
did but fewer than required, `5` the node took it but `--wait` saw no public
neighbor confirm it.

### `net root add` / `net root remove`

```
yggtail net root add <root ID>
yggtail net root remove <root ID | fingerprint>
```

Change `root_keys` without signing and print the root fingerprints
`network.hjson` now lists; used for root rotation ([section
8.4](#84-rotate-the-root-key)).

---

## 4. Node commands

Options of every command:
- `--id ID`: the network; not needed when the machine has only one. A member
  of the `yggtail` group cannot read `/var/lib/yggtail` and gets the only
  running node instead.
- `--json` (all but `run`): output as JSON, for scripts. An error is then a
  JSON object on stdout too, `{"error": "...", "code": N}` with the exit code;
  warnings stay text on stderr.
- `--help`: the command's usage and options. `yggtail --help` lists every
  command, `yggtail net --help` (also `trust`, `config`, `acl`, `dns`,
  `net root`) the commands of a group.

Exit codes: `0` success, `1` the answer is "no" (access denied, a check
failed, the manifest was rejected), `2` wrong arguments, `3` any other error.

### `join`

```
yggtail join <file | -> [--key-file F] [--passphrase-file F]
```

Joins a network by an invite file, or by an invite read from stdin (`-`). The
passphrase is asked on the terminal or read from `--passphrase-file` (one
line; keep the file `0600`, wider permissions produce a warning).

- The manifest inside the invite is checked against the invite's root keys and
  network id.
- The node key comes from the invite. If the invite has no key, `--key-file F`
  is required; that key must be the one the admin added for this node name.
  `--key-file` with an invite that contains a key is an error.
- Creates `/var/lib/yggtail/<id>/` with the key, the trust and the manifest,
  and `/etc/yggtail/<id>/config.hjson` from the template if it does not exist.
  Fails if the network is already joined on this machine.

The node starts `active`. `join` does not start anything; it prints the start
command for the detected init system ([section 7](#7-running-the-service)). If
systemd-resolved is not found, it writes `dns.system: "off"` into the new
config and explains the alternatives.

### `keygen`

```
yggtail keygen [--for-root] [--out F]
```

Generates an ML-DSA-65 node key (PEM, `0600`) into `F` (default `node.key`; an
existing file is never overwritten) and prints its node ID and fingerprint.
With `--for-root`, it generates an ML-DSA-65 root key (default `root.key`) and
prints the 64-character root ID and its fingerprint.

### `status`

```
yggtail status [--id ID]
```

The state of the node, as HJSON (with `--json`: the same data as JSON, with
full keys and raw numbers). On `laptop`:

```hjson
state: active
name: laptop
address: fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97
subnet: fda1:b2c3:1f3e:91c4::/64
fp: ceir-ceir-ceir-ceir-ceir
id: a1b2c3
serial: 4
version: 1.0.0
links_count: 2
nat: cone
endpoints: [
  {
    uri: quic://198.51.100.7:23235?key=1111111111111111111111111111111111111111111111111111111111111111
    source: observed
    scope: public
  }
  {
    uri: quic://192.168.1.20:23235?key=1111111111111111111111111111111111111111111111111111111111111111
    source: local
    scope: lan
  }
]
acl: nftables
dns: {
  system: resolved
  listen: "[fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97]:53"
  upstreams: [
    1.1.1.1:53
  ]
  registered: true
}
root_fps: [
  m2pa-4kcd-x7ue-3qzf-hb2r
]
```

- `state`: `active`, or `pending` while the node has no valid manifest or was
  removed from it.
- `name`, `address`, `subnet`, `fp`: the node itself; `fp` is the short
  fingerprint of its key.
- `serial`: the serial of the manifest in force; `root_fps`: the root keys the
  node trusts.
- `version`: the version of the running node; after an upgrade it differs from
  `yggtail version` until the node restarts.
- `endpoints`: ready bootstrap URIs for `admin.hjson`; use those with
  `scope: public`. `source` says how the address was found (`advertise` from
  the config, `upnp`, `observed` by other members, `local`).
- `acl`: `nftables`, `none` (`firewall: "none"`, nothing is filtered) or
  `error` with the reason in `acl_error`.
- `acl_last_drift`: when the node last found its nftables table removed or
  changed (see [5.3](#53-acl)); kept until the daemon restarts.
- `dns`: `off`, the resolver settings, or `state: error` with the reason;
  resolver problems show up in `warnings`.
- `tun_error`: present when the tun interface failed (for example, it was
  deleted); the node closes tun and DNS and creates them again within a
  minute.
- `missed_rotation`: present only when a member offered a newer manifest
  signed by an unknown key; `status` also prints a warning, see
  [`trust reset`](#trust-reset).

#### `status --json` for monitoring

Scripts can rely on these top-level fields of `yggtail status --json`; others
may be added, so ignore unknown ones. An exit code other than `0` means no
answer (the node is not running, no access): the error object is described
under [Options of every command](#4-node-commands).

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | network id |
| `state` | string | `active` or `pending` |
| `serial` | number | serial of the manifest in force |
| `missed_rotation` | object or null | an object when a missed root rotation is pending, else `null` |
| `root_fps` | list of strings | fingerprints of the trusted root keys |
| `self` | object | `key` (full node ID), `fp`, `name`, `address`, `subnet` |
| `version` | string | version of the running node; absent when the node does not report it |
| `links_count` | number | links that are up |
| `nat` | string | NAT type seen by the node |
| `endpoints` | list | objects with `uri`, `source`, `scope` |
| `acl` | string | `nftables`, `none` or `error` |
| `acl_error` | string | the reason, when `acl` is `error` |
| `acl_last_drift` | string | RFC 3339 UTC time when the node last found its nftables table removed or changed; empty until then and after a daemon restart |
| `tun_error` | string | the reason when the tun interface failed, else empty |
| `dns` | string or object | `"off"`, or an object with `state`, `system`, `listen`, `upstreams`, `warnings`; `state: "error"` carries `error` |

A simple health check is `state == "active"`, `acl != "error"`, no `tun_error`
and `links_count > 0`.

### `peers`

```
yggtail peers [--id ID]
```

The links of this node, one record each. `uri` is the link address (its scheme
is the transport), `inbound` says who dialed, `latency`, `uptime` and the byte
counts are per link:

```hjson
[
  {
    name: pub1
    fp: eirc-eirc-eirc-eirc-eirc
    uri: quic://203.0.113.5:23235?key=2222222222222222222222222222222222222222222222222222222222222222
    up: true
    inbound: false
    remote_addr: 203.0.113.5:23235
    latency: 32ms
    uptime: 30m24s
    rx_bytes: 180 KiB
    tx_bytes: 94 KiB
  }
  {
    name: nas
    fp: gmzt-gmzt-gmzt-gmzt-gmzt
    uri: quic://198.51.100.20:41532
    up: true
    inbound: true
    remote_addr: 198.51.100.20:41532
    latency: 19ms
    uptime: 5m13s
    rx_bytes: 2.3 MiB
    tx_bytes: 14 KiB
  }
]
```

### `nodes`

```
yggtail nodes [--id ID]
```

The members of the manifest. `has_record`: the node knows the member's current
address record (its endpoints); `online`: the member is reachable now.

```hjson
[
  {
    name: laptop
    fp: ceir-ceir-ceir-ceir-ceir
    address: fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97
    online: true
    has_record: true
    tags: [
      admin
    ]
    domains: []
  }
  {
    name: nas
    fp: gmzt-gmzt-gmzt-gmzt-gmzt
    address: fda1:b2c3:a91:5c2e:4b7f:e013:28d6:91aa
    online: true
    has_record: true
    tags: [
      server
    ]
    domains: [
      files.home.lab
    ]
  }
  {
    name: pub1
    fp: eirc-eirc-eirc-eirc-eirc
    address: fda1:b2c3:3c7:d218:9e45:a6b0:1f72:c3e8
    online: false
    has_record: false
    tags: []
    domains: []
  }
]
```

### `connect`

```
yggtail connect <URI> [--id ID]
yggtail connect --forget <URI> [--id ID]
```

Adds or removes a bootstrap hint on a running node. Hints are used only when
the node has no links at all. Up to 8 are kept, and they survive restarts.
URIs use `quic://` or `tls://` with a port, optionally with `?key=<hex>`.

### `acl show` / `acl check`

```
yggtail acl show [--id ID]
yggtail acl check <from> <to> <port> [--id ID]
```

- `acl show` prints the nftables table generated from the manifest.
- `acl check` evaluates the ACL of the running node's manifest without nftables:
  - `<from>` and `<to>` are a node name, an IPv6 address or `subnet:<name>`;
  - `<port>` is `icmp`, `tcp/N` or `udp/N`.

  It prints `allow (acl[N])` or `deny`. Example:
  `yggtail acl check laptop nas tcp/22`.

### `config default` / `config check`

```
yggtail config default [--json]
yggtail config check [--id ID | --file F]
```

- `config default` prints the commented config template (with `--json`, the
  effective defaults).
- `config check` validates a config and prints the effective values with
  defaults filled in. A missing `--file` is an error (exit 3). When the
  instance has no `config.hjson`, it says so and prints the defaults: the node
  runs on them and logs a warning at start.

### `trust reset`

```
yggtail trust reset (--root <root ID>... | --manifest-file network.signed) [--id ID]
```

Run it with the node stopped. It replaces the trusted root IDs:
- with `--root`: full root IDs only (a fingerprint is not enough); the stored
  manifest and the rollback floor are dropped;
- with `--manifest-file`: the root IDs, the manifest and the floor from the
  file.

The new state replaces `trust.json` in one write. It prints the root
fingerprints before and after (`unreadable` for a damaged `trust.json`).

Use it when `status` reports a missed root rotation.

### `dns restore`

```
yggtail dns restore [--id ID]
```

Restores `/etc/resolv.conf` from the saved original if the file still carries
this network's marker, or is empty or cut short by an interrupted write of the
node. Init scripts call it after the daemon stops; run it by hand after a
crash if DNS is broken.

### `run`

```
yggtail run --id ID [--bootstrap URI]...
```

The daemon, started by the init system. `--bootstrap` adds hints like `connect`.

### `version`

```
yggtail version [--json]
yggtail --version
```

Prints the version of this binary (`yggtail 1.0.0`; with `--json`,
`{"version": "1.0.0"}`). Builds between releases add the commits since the
last release and the commit (`1.0.0-12-gabc1234`); a plain `go build` reports
`unknown`.

---

## 5. The manifest (`network.hjson`)

```hjson
{
  v: 3
  network: {
    id: "a1b2c3"
    base_domain: "home.lan"
    nameservers: ["9.9.9.9", "1.1.1.1"]
    serial: 1796292000
  }
  root_keys: ["<root ID hex>"]
  nodes: [
    {
      name: "nas"
      key: "<node ID hex>"
      tags: ["server"]
      domains: ["git.example.com", "*.media.home"]
    }
    { name: "laptop", key: "<node ID hex>", tags: ["admin"] }
    { name: "router", key: "<node ID hex>", tags: ["gateway"] }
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
| `network.nameservers` | 0–4 upstream DNS servers for the whole network: `IP`, `IP:port`, `[IPv6]:port`; no zone (`%eth0`), not `0.0.0.0` or `::`, not inside the network prefix |
| `network.serial` | set by `net sign`; do not edit |
| `root_keys` | 1–8 ML-DSA-65 root IDs (SHA-256 of raw public keys) |
| `nodes` | 1–250 nodes; `net init` writes an empty list, the first `net add-node` fills it |
| `nodes[].name` | `a-z`, `0-9`, `-`; unique |
| `nodes[].key` | node ID, SHA-256 of raw ML-DSA-65 public key, 64 hex digits; unique |
| `nodes[].tags` | 0–32 tags, same syntax as names |
| `nodes[].domains` | 0–64 extra names, see below |
| `acl` | 0–250 allow rules, 1–64 entries per field; required; `[]` denies everything |

The signed payload is limited to 40 KiB. That is roughly 150–250 nodes,
depending on domains and rules.

### 5.2. Names

Every node gets `<name>.<base_domain>` and `*.<name>.<base_domain>`
automatically. `domains` adds more names that resolve to the node's address.
There are no regular expressions (`net sign` rejects entries starting with
`re:`); an entry is one of:
- an exact name (`git.example.com`) matches only itself;
- a wildcard (`*.media.home`) matches names under the suffix, not the suffix
  itself.

Entries may not lie under `base_domain`, `ip6.arpa` or `in-addr.arpa`, and two
nodes cannot claim the same entry.

### 5.3. ACL

Rules only allow; their order does not matter; the receiving node enforces
them with nftables.

The daemon watches its instance table and checks it every 5 seconds as a
fallback. If a firewall reload removes or changes the table, filtering can be
absent until detection. The node closes tun and restores the rules from its
current manifest. `status` keeps the last detection time in `acl_last_drift`
until daemon restart. Configure host firewall reloads to preserve the
`inet yggtail_<id>` table to keep filtering continuous.

```
selector = "*" | name | "tag:" tag | "subnet:*" | "subnet:" name | "subnet:tag:" tag
port     = "*" | "icmp" | "tcp/*" | "udp/*" | "tcp/N" | "udp/N" | "tcp/N-M" | "udp/N-M"
```

- `to: ["*"]` means every node address, but not the subnets behind nodes. To
  open subnets, use `subnet:*`.
- `icmp` means ping (ICMPv6 echo request). Error messages such as
  packet-too-big always pass.
- Established connections always pass. When a rule is removed, open
  connections that it allowed are cut.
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

`/etc/yggtail/<id>/config.hjson` holds the settings of this machine only;
everything about the network is in the manifest. `join` creates it, every key
is optional, and `yggtail config default` prints all of them with comments. An
unknown key is an error; `yggtail config check` finds it before a restart.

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
| `tun.name` | `""` = `yggtail-<id>` | interface name, up to 15 characters of `A-Za-z0-9_.-`, not `lo`; it must not name an existing non-TUN interface |
| `tun.mtu` | `65535` | MTU, at least 1280 |
| `subnet.interfaces` | `[]` | interfaces of the LAN behind this node (subnet router, [8.7](#87-lan-behind-a-node-subnet-router)): only from them, and only with a source in the node `/64`, is anything forwarded into the network, and only to them is anything forwarded out of it (the ACL still decides). Empty: nothing is forwarded either way, whatever the sysctl and the ACL say. Enforced only with `firewall: "nftables"`; `config check` warns otherwise. Names as in `tun.name`, not `lo` or `yggtail-*` |
| `dns.enabled` | `true` | run the node's DNS resolver |
| `dns.listen` | `"auto"` | `[<node address>]:53`; set `"auto:5353"` if port 53 is taken |
| `dns.system` | `"resolved"` | how the machine's DNS reaches the resolver, see [6.1](#61-dns-modes) |
| `dns.nameservers` | `[]` | upstream servers for this machine; if set, replaces `network.nameservers`; same syntax |
| `firewall` | `"nftables"` | `"none"` disables filtering: every member reaches every port |
| `admin` | `""` = `unix:///run/yggtail/<id>.sock` | admin socket: a `unix://` URI with an absolute path |
| `log_level` | `"info"` | `error`, `warn`, `info`, `debug` |

TLS and QUIC share 32 slots for pending incoming handshakes and manifest
pushes. If an active listener fails, the daemon logs the error and retries on
the original address and port.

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

The resolver answers network names, `domains` and reverse lookups of network
addresses. It forwards everything else upstream: `dns.nameservers`, otherwise
`network.nameservers`. Servers are asked in order, 2 s each; one that did not
answer is asked after the others for the next 30 s. Without any upstream
server, forwarded queries get SERVFAIL. It answers only its own machine.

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

The original is kept in `/var/lib/yggtail/<id>/resolv.conf.orig`. If a DHCP
client or NetworkManager rewrites the file, the node takes it back within 30
seconds.

With `"off"`, `yggtail status` shows the resolver address to use. Two typical
setups:
- **`/etc/resolv.conf` by hand**, keeping a fallback server so external names
  survive a stopped node:

  ```
  nameserver fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97
  nameserver 192.168.1.1
  options timeout:1 attempts:1
  ```
- **dnsmasq in front** on port 53, with the resolver moved to
  `dns.listen: "auto:5353"`:

  ```
  server=/home.lan/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  server=/0.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  server=/1.3.c.2.b.1.a.d.f.ip6.arpa/fda1:b2c3:0f3e:91c4:7a2d:5b18:c6e0:4d97#5353
  ```

  Add a `server=/<domain>/…` line for each entry of `domains` you need.
- **Unbound in front**, same resolver address. Unbound answers private reverse
  zones locally by default, so let `d.f.ip6.arpa` through:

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

yggtail does not start services by itself: `join` prints the commands to run.
Each network is a separate service named after its id.

### systemd (Debian, Ubuntu)

```sh
systemctl enable --now yggtail@a1b2c3    # start now and at boot
systemctl restart yggtail@a1b2c3
journalctl -u yggtail@a1b2c3             # log
systemctl disable --now yggtail@a1b2c3   # stop and do not start at boot
```

### OpenRC (Alpine)

The release has no long-term signing key: check the package against
`SHA256SUMS` of the release, then install it with `--allow-untrusted`.

```sh
grep "  yggtail-<version>.apk$" SHA256SUMS | sha256sum -c -    # fails if the .apk is not listed
apk add --allow-untrusted ./yggtail-<version>.apk
ln -s /etc/init.d/yggtail /etc/init.d/yggtail.a1b2c3
rc-update add yggtail.a1b2c3 default     # start at boot
rc-service yggtail.a1b2c3 start
```

The log goes to syslog with the tag `yggtail.a1b2c3`.

### BusyBox init

```sh
cp contrib/busybox-init/S42yggtail /etc/init.d/   # rcS runs it at boot
/etc/init.d/S42yggtail start                      # every joined network
/etc/init.d/S42yggtail stop
```

One script serves every network under `/var/lib/yggtail`. The log goes to
syslog with the tag `yggtail.<id>`.

### Docker

```sh
docker run --network host --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges --device /dev/net/tun \
  -v /var/lib/yggtail:/var/lib/yggtail -v /etc/yggtail:/etc/yggtail <image> run --id a1b2c3
```

The arguments after the image are a yggtail command. The container needs
`/dev/net/tun`, `NET_ADMIN` and the host network (or a network namespace of
its own); keys and config live in the two volumes.

### Isolation

The service keeps only the rights it needs: `CAP_NET_ADMIN` and
`CAP_NET_BIND_SERVICE`, no new privileges. Under systemd the system is also
read-only except yggtail's own directories and `/etc/resolv.conf`;
`systemd-analyze security yggtail@a1b2c3` shows the details; each network's
service can write only its own state directory. When the service stops, the
node's DNS changes are undone (under systemd and BusyBox also after a crash).

### Host changes

A running node of network `a1b2c3` adds to the host: the interface
`yggtail-a1b2c3` with the node address, the nftables table
`inet yggtail_a1b2c3` (none with `firewall: "none"`), the routing table
`0x79a1b2c3` (`2040640195`) and the rule `to fda1:b2c3::/32 lookup 2040640195`
at priority 1000, ahead of `main`. The table routes the network prefix to the
interface, holds it unreachable while the interface is down, and, with
`subnet.interfaces` set, sends the node subnet back to `main` (a throw route),
where the subnet router's LAN route lives; without it the subnet stays on the
interface too. So a route inside the prefix in `main`, such as a router
advertisement for a member's `/64`, does not move mesh traffic; the node logs
such a route as a warning while it runs, and refuses to start while it exists.
Each network has its own table. If another program deletes the rule or a route
of the table (systemd-networkd removes foreign rules by default, also on
`networkctl reload` or `netplan apply`), the node puts it back within 10 s and
logs a warning. Shutdown removes rule and table; after a crash the next start
replaces them, and if the node is not started again the network prefix stays
unreachable until it is, or until a reboot. Inspect them with
`ip -6 rule show to fda1:b2c3::/32` and `ip -6 route show table 2040640195`.

### Restarts and readiness

A node that exits on its own (a crash, a fatal error) is started again after 5
s by every service file: systemd, OpenRC (`supervise-daemon`) and BusyBox.
Under OpenRC a crash leaves `/etc/resolv.conf` pointing at the dead node until
the node runs again (it takes the file back) or the service is stopped.
systemd gives up after 5 failures within 2 minutes. The OpenRC script needs a
`supervise-daemon` that knows `output_logger` and `capabilities`, as in
current Alpine releases. Under systemd `systemctl start` returns once the node
serves its admin socket (`Type=notify`), so `yggtail status` works right after
it; the node may still be `pending`.

### Several networks

Each network has its own service, directory, interface and port. If two
network ids end in the same byte, their default ports collide: set `listen`
for one of them.

---

## 8. Common tasks

### 8.1. Add a node whose key never leaves it

```sh
# new node
yggtail keygen --out node.key               # send the node ID to the admin

# admin machine
yggtail net add-node --name nas --tags server --key <node ID>
yggtail net invite --name nas               # writes nas.invite
yggtail net publish

# new node
yggtail join nas.invite --key-file node.key
rm node.key                                 # join copied it into /var/lib/yggtail/<id>/
systemctl enable --now yggtail@a1b2c3
```

### 8.2. Remove a node

```sh
yggtail net remove-node --name laptop
yggtail net publish
```

### 8.3. Change tags, domains, ACL or DNS servers

```sh
# admin machine
$EDITOR network.hjson      # tags and domains of a node, acl, network.nameservers
yggtail net sign
yggtail net publish
```

### 8.4. Rotate the root key

```sh
yggtail keygen --for-root --out root2.key                 # the new root key
yggtail net root add <root ID of root2>
yggtail net sign                               # signed by the old root.key, trusts both
yggtail net publish                            # wait until every node has it: yggtail status on nodes shows the serial
yggtail net root remove <old key or fingerprint>
yggtail net sign --root-key-file root2.key          # signed by the new key only
yggtail net publish
mv root2.key root.key                          # the new key becomes the default
```

The second `net sign` needs `--root-key-file root2.key`: `root.key` is no
longer in `root_keys`, so without it the command exits with 1 and writes
nothing.

A node that was offline during the first step rejects the second manifest. Its
`status` reports a missed rotation. Repair it with the node stopped:

```sh
yggtail trust reset --manifest-file network.signed
```

Or, without copying the manifest, trust the new root key directly. Verify the
key out of band first (compare the fingerprint with the admin), then stop the
instance, run `yggtail trust reset --id <id> --root <root ID of root2>` and
start it again; the node fetches the current manifest from the network. It
needs a way in: a bootstrap address (from its invite or `yggtail connect`) or
a member on the same LAN.

### 8.5. Leave a network / remove an instance

```sh
systemctl disable --now yggtail@a1b2c3         # OpenRC: rc-service yggtail.a1b2c3 stop; rc-update del yggtail.a1b2c3; rm /etc/init.d/yggtail.a1b2c3
rm -r /var/lib/yggtail/a1b2c3 /etc/yggtail/a1b2c3
```

Ask the admin to run `net remove-node`; until then the node only shows as
offline.

Removing the package (`apt remove yggtail`, `apk del yggtail`) stops and
disables every systemd instance or OpenRC service but keeps `/etc/yggtail` and
`/var/lib/yggtail`; delete them as above if the machine leaves for good.
`apt purge yggtail` also deletes `/etc/yggtail`, `/var/lib/yggtail` (the node
keys included) and the `yggtail` group, as Debian does; run
`yggtail dns restore --id <id>` first for a node started without systemd in
`resolv.conf` DNS mode, because purge deletes its saved original. An upgrade
restarts nothing: the package names the running instances to restart. A node
started another way keeps running until you stop it.

### 8.6. Node behind a reverse proxy on port 443

Links use `quic` and `tls` only; WebSocket links are not supported. To share
TCP port 443 with a website, the proxy passes TLS through by SNI without
terminating it, so the link handshake stays bound to the node's own TLS
session. nginx:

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

Traefik (a file-provider dynamic config; the website keeps its HTTP routers on
the same `websecure` entry point on 443):

```yaml
tcp:
  routers:
    yggtail:
      entryPoints: [websecure]
      rule: "HostSNI(`vpn.example.com`)"
      service: yggtail
      tls:
        passthrough: true
  services:
    yggtail:
      loadBalancer:
        servers:
          - address: "127.0.0.1:8443"
```

If Traefik runs in a container, `127.0.0.1` is the container itself: use the
host's address instead.

Node config: `listen: ["tls://127.0.0.1:8443"]`,
`advertise: ["tls://vpn.example.com:443"]`. The advertised host must be a DNS
name, because dialers send it as the SNI. QUIC cannot be proxied: forward its
UDP port directly or do not advertise it. Links accepted through the proxy
report the proxy's address as their remote address.

### 8.7. LAN behind a node (subnet router)

yggtail routes the node's `/64` subnet to it and filters it with `subnet:`
rules; the LAN side is up to you. On the router node:

```sh
sysctl -w net.ipv6.conf.all.forwarding=1
ip -6 addr add <subnet>::1/64 dev lan0          # <subnet> from yggtail status
```

and in `/etc/yggtail/<id>/config.hjson`:

```hjson
subnet: { interfaces: ["lan0"] }
```

The node forwards into the network only from the listed interfaces, and out of
it only to them; a packet with a subnet source from any other interface (the
uplink, a Docker bridge) is dropped, so an uplink neighbor cannot speak as the
subnet. Without the key the node forwards nothing between the network and any
interface, even with forwarding on and an ACL that allows it. The firewall
enforces this: with `firewall: "none"` the key only routes the subnet, and the
kernel forwards between tun and every interface (`config check` warns). Every
host on a listed LAN does speak as `subnet:<node>`: list only a LAN you
control, and grant rules `from: ["subnet:<node>"]` only as far as you trust
every host on it.

LAN hosts need addresses from the `/64` (radvd, `dnsmasq --enable-ra` or
static) and a route to `fd<id>::/32` via the router. Advertise it with an RA
route option or configure it statically. Then allow access in the manifest,
for example `{ from: ["tag:admin"], to: ["subnet:router"], ports: ["*"] }`.
The node forwards into the network only packets from `subnet.interfaces` whose
source is inside the `/64`: a LAN, a Docker bridge or a container masqueraded
to the node address is dropped.

### 8.8. Back up and restore a node

Back up `/var/lib/yggtail/<id>/node.key` only. To restore on a clean machine:
1. Admin: `yggtail net invite --name <name>`, then send the invite file.
2. Node: `yggtail join <name>.invite --key-file node.key` and start the
   service. If `keys/<name>.key` is still on the admin machine, the invite
   contains the key: join without `--key-file`.

The address, name and access rules stay the same.

**Full state copy.** To move an instance without the admin, stop it and
archive `/etc/yggtail/<id>` and `/var/lib/yggtail/<id>` with ownership and
permissions; protect the archive like a private key. Restore both directories
with the service stopped, then start it. Keep the original instance offline
while the copy uses its identity, and compare the restored serial and root
fingerprints (`yggtail status`) with the admin's: a copy older than a root
rotation needs the repair of section 8.4.

### 8.9. Replace a node key

There is no command for it: the key is part of the node's address, so the
address changes too. The name and the rules stay. The old key stops working
once the new manifest reaches the network.

```sh
# the node
yggtail keygen --out node.new                    # prints the new node ID

# admin machine
$EDITOR network.hjson                            # put the new ID into this node's `key`
rm -f keys/<name>.key                            # a stored key would end up in the next invite
yggtail net sign
yggtail net publish

# the node
systemctl stop yggtail@a1b2c3
install -m 0600 node.new /var/lib/yggtail/a1b2c3/node.key
rm node.new
systemctl start yggtail@a1b2c3
```

The node is `pending` until a member sends it the new manifest; it needs a way
in, as in [8.4](#84-rotate-the-root-key) (a bootstrap address or a member on
the LAN). If it stays `pending`, join it again: leave as in
[8.5](#85-leave-a-network--remove-an-instance), then
`yggtail net invite --name <name>` and
`yggtail join <name>.invite --key-file node.key` as in
[8.1](#81-add-a-node-whose-key-never-leaves-it). If the old key may have
leaked, publish at once and do not wait for the node.

### 8.10. Back up the admin directory

The admin directory is the only place that can change the network. Back up,
offline and encrypted:

| File | Why |
| --- | --- |
| `root.key` (and every other root key) | signs manifests; without it the network cannot change |
| `network.hjson` | the manifest source: nodes, names, ACL |
| `network.signed` | the last signed manifest (`net sign` makes it again from `network.hjson`, with a higher serial) |
| `admin.hjson` | bootstrap and publish addresses |
| `keys/` | node keys not yet delivered |

Keep the root key apart from the other files and off any machine that is
online without need: it hands over the whole network. After restoring, run
`yggtail net verify` and `yggtail net sign`. Invites and `*.invite` files need
no backup: `net invite` writes them again.

### 8.11. A root key is lost

- **One of several root keys:** the others still sign. Rotate the lost one out
  as in [8.4](#84-rotate-the-root-key): `net root remove <lost key>`,
  `net sign --root-key-file <other key>`, `net publish`. If the lost key may
  be in someone else's hands, do it at once.
- **All root keys:** no manifest can be signed again and no recovery exists.
  Create a new network with `net init`, add every node again and send each
  machine a new invite; each machine leaves the old network
  ([8.5](#85-leave-a-network--remove-an-instance)) and joins the new one. Keep
  an offline copy of the root key so this never happens.

### 8.12. Upgrade

1. Install the new package on every machine
   (`apt install ./yggtail_<version>_<arch>.deb`, or
   `apk add --allow-untrusted` after the `SHA256SUMS` check, [section
   7](#openrc-alpine)). A package restarts nothing: the running node keeps the
   old version, which `yggtail status` shows as `version`, until you restart
   it. The deb names the running instances and the command:
   `systemctl restart yggtail@a1b2c3`; on Alpine
   `rc-service yggtail.a1b2c3 restart`.
2. Restart the instances one machine at a time, and the reachable nodes first
   so the others find a way in. Check `yggtail status` after each.
3. The admin machine runs no service; the new binary is used by the next
   command.

Nodes refuse links to a build with a different link protocol version, so while
versions are mixed, nodes on different versions may not link. Do the upgrade
in one go and keep a second way to each machine (SSH) until all are done.
Apart from that there is no promise across versions: before the first release,
formats and protocols may change without migration. Read `CHANGELOG.md` before
upgrading.

### 8.13. The `yggtail` group

The deb and apk packages create the system group `yggtail`; it is empty. The
admin socket `/run/yggtail/<id>.sock` is `0660 root:yggtail`, so root and the
group members can use it. A member needs no root for the commands that talk to
a running node: `status`, `peers`, `nodes`, `connect`, `acl show`, `acl check`
and `net publish --local`. Without `--id` they use the only running instance,
since the group cannot read `/var/lib/yggtail`. `connect` and
`net publish --local` change the node, so add only users you trust with it.
Members cannot read keys, run `join` or change the config.

```sh
usermod -aG yggtail alice          # Debian, Ubuntu (Alpine: adduser alice yggtail)
```

The user logs in again for the group to take effect.

---

## 9. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `status` stays `pending` | The node's key is not in the manifest it has. Check `nodes` at the admin and publish. If the node has no links, check the bootstrap hints (`connect`) and the reachability of the bootstrap node. |
| `status` reports a missed root rotation | The node skipped the transition manifest. Run `trust reset --manifest-file network.signed` with the node stopped. |
| `acl: error` | Policy installation or conntrack revocation failed. The node closes tun, stops its resolver and attempts to install the deny-all table. It retries every minute and brings tun back after a successful apply. |
| DNS: "address in use" | Another DNS server holds port 53. Set `dns.listen: "auto:5353"` (works with `"resolved"` and `"off"`). |
| `run` exits: prefix conflict | Another interface already routes `fd<id>::/32` or a part of it outside the node subnet, or the node subnet itself when `subnet.interfaces` is empty (set it on a subnet router), for example a router advertisement for a member's `/64`. Find it with `ip -6 route show root fd<id>::/32`. |
| `run` exits: port in use | Another network on this machine uses the same default port. Set `listen`. |
| No direct link to a member on another private network routed to this one (VPN, office network) | A node dials a private address from a member's record only inside the prefixes of its own interfaces. Traffic still goes through other members. For a direct link, give the member a DNS name or public address in `advertise`. |
| No direct link between two nodes behind NAT | Both NATs are symmetric, or hole punching is off. Traffic still flows through other nodes. Check `yggtail status` (NAT type) and `yggtail peers`. When a relay fails, idle QUIC links notice it within about 4 s (they send keepalives every second); an application then recovers on its own next retransmission. |
| External names stop resolving after a crash in `"resolv.conf"` mode | Run `yggtail dns restore`. |
| A rule change did not cut an open UDP flow | Known limitation: while an application on the node keeps sending to the former peer, replies still pass. TCP is cut immediately. |

For details, set `log_level: "debug"` and read the service log.
