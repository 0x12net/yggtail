package acl

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/sys/unix"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Firewall struct {
	digest              [sha256.Size]byte
	ID, Interface, Self string
	DNSPort             uint16
	// Test hooks: Exec runs nft and Revoke deletes matching conntrack entries.
	// nil means nft(8) and netlink.
	Exec   func(input string, args ...string) (string, error)
	Revoke func(netlink.CustomConntrackFilter) error
}

func (f Firewall) nft(input string, args ...string) (string, error) {
	if f.Exec != nil {
		return f.Exec(input, args...)
	}
	return nft(input, args...)
}

func nft(input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", args...)
	if input != "" {
		// nft 1.0.x probes JSON input before reading native syntax. Its
		// second read needs a seekable stdin when JSON echo is enabled.
		file, err := os.CreateTemp("", "yggtail-nft-*")
		if err != nil {
			return "", err
		}
		defer file.Close()
		if err := os.Remove(file.Name()); err != nil {
			return "", err
		}
		if _, err := file.WriteString(input); err != nil {
			return "", err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		cmd.Stdin = file
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

const badTCP = "tcp flags & (syn|ack|fin|rst) != syn ct state new drop"

func (f Firewall) Script(p *Policy) (string, error) {
	self, err := derive(f.ID, f.Self)
	if err != nil {
		return "", err
	}
	if p != nil && p.id != f.ID {
		return "", errors.New("foreign ACL policy")
	}
	if f.Interface == "" || len(f.Interface) > 15 || strings.ContainsAny(f.Interface, "\\\"\n\r\x00*?") {
		return "", errors.New("invalid tun interface name")
	}
	table := "yggtail_" + f.ID
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\ntable inet %s {\n", table, table, table)
	var rules []rule
	if p != nil {
		rules = p.rules
	}
	for i, r := range rules {
		if len(r.from) == 0 || !slices.Contains(r.to, self.addr) && !slices.Contains(r.to, self.subnet) {
			continue
		}
		elements := make([]string, len(r.from))
		for j, s := range r.from {
			elements[j] = s.String()
			if s.Bits() == 128 {
				elements[j] = s.Addr().String()
			}
		}
		fmt.Fprintf(&b, " set r%d_src { type ipv6_addr; flags interval; auto-merge; elements = { %s } }\n", i+1, strings.Join(elements, ", "))
	}
	// Linux accepts a packet for a local address on any interface: the node
	// address is reachable only through tun, so the ACL cannot be bypassed from
	// the LAN or another instance. The subnet may live on the LAN side.
	// The node address as a source is equally pinned: only the node itself
	// (lo) or tun can carry it, never a LAN neighbor spoofing it.
	fmt.Fprintf(&b, " chain input { type filter hook input priority filter; policy accept; iifname != { \"lo\", %q } ip6 daddr %s drop; iifname != { \"lo\", %q } ip6 saddr %s drop; iifname %q jump in_ygg; }\n", f.Interface, self.addr.Addr(), f.Interface, self.addr.Addr(), f.Interface)
	egress := badTCP
	if p == nil {
		egress = "drop"
	}
	// Receivers attribute a packet to the node by its source, so forwarding
	// into tun takes only sources from the node subnet (a subnet router's
	// LAN). This drops the node address too: it is never inside the subnet.
	// Locally generated packets pass the output hook, not this one.
	fmt.Fprintf(&b, " chain forward { type filter hook forward priority filter; policy accept; iifname %q jump fwd_ygg; iifname != %q oifname %q ip6 saddr != %s drop; oifname %q %s; }\n", f.Interface, f.Interface, f.Interface, self.subnet, f.Interface, egress)
	// A reply sent by the server after deletion must not create a reverse flow.
	fmt.Fprintf(&b, " chain output { type filter hook output priority filter; policy accept; oifname %q %s; }\n", f.Interface, egress)
	for _, c := range []struct {
		name string
		dst  netip.Prefix
	}{{"in_ygg", self.addr}, {"fwd_ygg", self.subnet}} {
		fmt.Fprintf(&b, " chain %s {\n", c.name)
		if p == nil {
			b.WriteString("  drop\n }\n")
			continue
		}
		if c.dst == self.addr && f.DNSPort != 0 {
			fmt.Fprintf(&b, "  ip6 daddr %s meta l4proto { tcp, udp } th dport %d drop\n", self.addr.Addr(), f.DNSPort)
		}
		fmt.Fprintf(&b, "  ct state invalid drop\n  %s\n  ct state established,related accept\n  icmpv6 type { packet-too-big, destination-unreachable, time-exceeded, parameter-problem } accept\n", badTCP)
		for i, r := range rules {
			if len(r.from) == 0 || !slices.Contains(r.to, c.dst) {
				continue
			}
			for _, v := range r.ports {
				var match string
				switch v.proto {
				case "*":
				case "icmp":
					match = "icmpv6 type echo-request "
				default:
					if v.low == 0 {
						match = "meta l4proto " + v.proto + " "
					} else {
						ports := strconv.Itoa(int(v.low))
						if v.low != v.high {
							ports += "-" + strconv.Itoa(int(v.high))
						}
						match = v.proto + " dport " + ports + " "
					}
				}
				fmt.Fprintf(&b, "  ip6 daddr %s ip6 saddr @r%d_src %saccept comment \"acl[%d]\"\n", c.dst, i+1, match, i)
			}
		}
		b.WriteString("  drop\n }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

type revoke struct {
	mesh   netip.Prefix
	self   member
	policy *Policy
	dns    uint16
}

func (r revoke) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	t := flow.Forward
	src, _ := netip.AddrFromSlice(t.SrcIP)
	dst, _ := netip.AddrFromSlice(t.DstIP)
	if !r.mesh.Contains(src) || !r.self.addr.Contains(dst) && !r.self.subnet.Contains(dst) {
		return false
	}
	if r.policy == nil {
		return true
	}
	proto := "other"
	switch t.Protocol {
	case unix.IPPROTO_TCP:
		proto = "tcp"
	case unix.IPPROTO_UDP:
		proto = "udp"
	case unix.IPPROTO_ICMPV6:
		proto = "icmp"
	}
	if r.dns != 0 && r.dns == t.DstPort && dst == r.self.addr.Addr() && (proto == "tcp" || proto == "udp") {
		return true
	}
	return r.policy.decide(src, dst, proto, t.DstPort) < 0
}
func (f *Firewall) Apply(p *Policy) error {
	script, err := f.Script(p)
	if err != nil {
		return err
	}
	echo, err := f.nft(script, "-s", "-a", "-n", "-j", "-e", "-f", "-")
	if err != nil {
		return err
	}
	dump, err := f.dump()
	if err != nil {
		return err
	}
	if err := verifyInstall("yggtail_"+f.ID, echo, dump); err != nil {
		return err
	}
	f.digest = digest(dump)
	self, _ := derive(f.ID, f.Self)
	mesh, _ := manifest.NetworkPrefix(f.ID)
	filter := revoke{mesh, self, p, f.DNSPort}
	if f.Revoke != nil {
		err = f.Revoke(filter)
	} else {
		_, err = netlink.ConntrackDeleteFilters(netlink.ConntrackTable, netlink.FAMILY_V6, filter)
	}
	if err != nil {
		return fmt.Errorf("revoke conntrack: %w", err)
	}
	return nil
}
func (f Firewall) Remove() error {
	if !manifest.ValidID(f.ID) {
		return errors.New("invalid network id")
	}
	_, err := f.nft("", "delete", "table", "inet", "yggtail_"+f.ID)
	return err
}
func (f Firewall) Show() (string, error) {
	if !manifest.ValidID(f.ID) {
		return "", errors.New("invalid network id")
	}
	return f.nft("", "list", "table", "inet", "yggtail_"+f.ID)
}
