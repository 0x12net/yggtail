// Package acl turns the acl rules of a signed network manifest into the
// node's nftables table and answers "is this flow allowed" for the same
// rules. The rule grammar and selector semantics are a contract between
// nodes and live in section 5.3.1; this package is their only
// implementation.
//
// # Policy and Check
//
// [Compile] validates the manifest and expands every selector to IPv6
// prefixes once (node /128 addresses and /64 subnets). Policy.decide is the
// single evaluation function: [Policy.Check] (behind `yggtail acl check`)
// and conntrack revocation both use it, so the CLI answer, the revocation
// decision and the generated table cannot drift apart. Check takes a node
// name, `subnet:<name>` or an IPv6 address and one port, never a range.
//
// # Receiver-side filtering
//
// Only the receiver filters: a node enforces the rules whose `to` covers its
// own address or its own subnet, and the sender trusts the receiver to do so.
// [Firewall.Script] renders one table `inet yggtail_<id>`:
//
//   - input: drops packets for the node address that arrive on any interface
//     other than tun and lo, then sends tun traffic to in_ygg. Linux uses the
//     weak host model and would otherwise deliver LAN or other-instance
//     traffic to the node address around the ACL. The node address as a
//     source is pinned the same way: from another interface it is a
//     spoof. The subnet is not pinned, because on a subnet router it lives
//     on the LAN side.
//   - forward: tun traffic goes to fwd_ygg (the subnet behind the node).
//     Traffic forwarded into tun from any other interface must have a source
//     inside the node subnet. Receivers attribute a packet to a node by its
//     source and ipv6rwc passes the node's own address and subnet, so with
//     forwarding enabled (a subnet router, a Docker host) a LAN host or a
//     container could otherwise speak as the node, or as nobody the manifest
//     knows. The node address is outside the subnet and so never forwarded;
//     LAN hosts reach the network only from subnet addresses (NAT of other
//     sources to the node address is not supported). Packets the node
//     sends itself pass the output hook and are not affected.
//   - in_ygg and fwd_ygg: drop invalid and non-SYN new TCP, accept
//     established/related and ICMPv6 errors, then one accept line per rule
//     and port entry, each with an explicit `ip6 daddr` of the node address or
//     subnet and a comment `acl[<index>]`, then drop. The explicit destination
//     keeps every other address of the machine (LAN, Docker, other
//     instances) unreachable from the network even for allowed sources
//     (section 13).
//   - With a DNS port set, in_ygg starts with a drop of TCP and UDP to the
//     resolver port on the node address: the resolver serves only its own
//     machine. With DNS disabled the rule is absent, so an admin can open
//     port 53 with an ordinary rule.
//
// Every rule has its own source set r<index+1>_src, even when two sets are
// equal, so a line maps back to its rule; auto-merge lets an address coexist
// with a subnet prefix that contains it. Rules with an empty source set are
// skipped.
//
// # Fail closed
//
// [Firewall.Apply] with a nil policy installs the deny-all table: the same
// chains with unconditional drops in both directions, including established flows. The node installs it before tun comes
// up, on `pending`, and whenever compiling or applying the manifest ACL
// fails. The node closes tun before attempting the fallback
// (section 13). The script starts with `add table` and `delete table` and is
// fed to `nft -f -` as one transaction, so the replacement is atomic and no
// packet sees a half-built table. The caller runs [Firewall.Remove] only
// after tun is down. Apply verifies the rules, sets, hooks and handles against the
// transaction acknowledgment and saves a digest
// of the stateless kernel listing without its metainfo object (the nft
// version, so an nftables upgrade is not drift). The node verifies it on table events and
// by polling, then closes tun and reinstalls the policy on a discrepancy.
//
// # Revoking open connections
//
// A new table does not affect flows conntrack already accepted as
// established. After each successful nft load Apply deletes the conntrack
// entries whose original direction came from the network (source in the
// network prefix, destination the node address or subnet) and that the new
// policy denies; under the deny-all table it deletes all of them, and it
// always deletes flows to the resolver port. A failed revocation counts as a
// failed apply.
//
// A deleted TCP flow cannot come back mid-stream because new TCP without SYN
// is dropped, also in output and forward towards tun: otherwise a keepalive
// from the local server would recreate the entry in the reverse direction
// and let the peer's packets in as replies (section 15, items 8 and 43). For
// UDP this cannot be prevented: a local application that keeps sending to
// the former peer creates a fresh outgoing entry, indistinguishable from
// legitimate outgoing traffic, and the flow lasts until it stops sending.
//
// # Tests and golden files
//
// testdata/active.nft and testdata/pending.nft are the exact scripts for
// node nas of the example manifest in the tests, with DNS port 5353; they are
// the reference for the nft syntax the generator emits. After an intended
// change regenerate them and review the diff:
//
//	UPDATE_GOLDEN=1 go test ./src/yt/acl/ -run TestNftGolden
//
// TestACLExamplesOnWire (build tag netns, run through the netns bench)
// installs the real tables in network namespaces and checks the example
// rules on the wire, including forwarding into a subnet.
package acl
