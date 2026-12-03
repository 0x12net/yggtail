// Package acl compiles the receiver-side policy of a signed network manifest.
package acl

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

type member struct{ addr, subnet netip.Prefix }
type portRange struct {
	proto     string
	low, high uint16
}

func parsePort(value string) (portRange, error) {
	if !manifest.ValidPort(value) {
		return portRange{}, fmt.Errorf("invalid ACL port %q", value)
	}
	proto, ports, split := strings.Cut(value, "/")
	p := portRange{proto: proto}
	if !split {
		return p, nil
	}
	p.high = 65535
	if ports != "*" {
		lo, hi, ranged := strings.Cut(ports, "-")
		a, _ := strconv.ParseUint(lo, 10, 16)
		p.low, p.high = uint16(a), uint16(a)
		if ranged {
			b, _ := strconv.ParseUint(hi, 10, 16)
			p.high = uint16(b)
		}
	}
	return p, nil
}

type rule struct {
	from, to []netip.Prefix
	ports    []portRange
}
type Policy struct {
	members map[string]member
	rules   []rule
	id      string
}

func derive(id, key string) (member, error) {
	i, err := hex.DecodeString(id)
	if err != nil || !manifest.ValidID(id) {
		return member{}, errors.New("invalid network id")
	}
	k, err := hex.DecodeString(key)
	if err != nil || len(k) != 32 {
		return member{}, errors.New("invalid node public key")
	}
	prefix := []byte{0xfd, 0x5a, i[0]}
	a := address.AddrForKeyWithPrefix(prefix, k)
	s := address.SubnetForKeyWithPrefix(prefix, k)
	var b [16]byte
	copy(b[:], s[:])
	return member{netip.PrefixFrom(netip.AddrFrom16(*a), 128), netip.PrefixFrom(netip.AddrFrom16(b), 64)}, nil
}

func Compile(m *manifest.Manifest) (*Policy, error) {
	if m == nil {
		return nil, errors.New("missing manifest")
	}
	if _, err := m.Validate(); err != nil {
		return nil, err
	}
	p := &Policy{members: map[string]member{}, id: m.Network.ID}
	selectors := map[string][]netip.Prefix{}
	for _, n := range m.Nodes {
		obj, err := derive(p.id, n.Key)
		if err != nil {
			return nil, err
		}
		p.members[n.Name] = obj
		names := []string{"*", n.Name}
		for _, tag := range n.Tags {
			names = append(names, "tag:"+tag)
		}
		for _, s := range names {
			selectors[s] = append(selectors[s], obj.addr)
			selectors["subnet:"+s] = append(selectors["subnet:"+s], obj.subnet)
		}
	}
	expand := func(names []string) []netip.Prefix {
		seen := map[netip.Prefix]bool{}
		var out []netip.Prefix
		for _, name := range names {
			for _, v := range selectors[name] {
				if !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
		return out
	}
	for _, r := range m.ACL {
		compiled := rule{from: expand(r.From), to: expand(r.To)}
		for _, s := range r.Ports {
			pr, err := parsePort(s)
			if err != nil {
				return nil, err
			}
			compiled.ports = append(compiled.ports, pr)
		}
		p.rules = append(p.rules, compiled)
	}
	return p, nil
}
func (p *Policy) resolve(s string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" {
		return a, nil
	}
	name, sub := strings.CutPrefix(s, "subnet:")
	if m, ok := p.members[name]; ok {
		if sub {
			return m.subnet.Addr(), nil
		}
		return m.addr.Addr(), nil
	}
	return netip.Addr{}, fmt.Errorf("invalid node or IPv6 address %q", s)
}
func contains(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}
func (p *Policy) decide(src, dst netip.Addr, proto string, port uint16) int {
	for i, r := range p.rules {
		if !contains(r.from, src) || !contains(r.to, dst) {
			continue
		}
		for _, v := range r.ports {
			if v.proto == "*" || v.proto == proto && v.low <= port && port <= v.high {
				return i
			}
		}
	}
	return -1
}
func (p *Policy) Check(from, to, port string) (int, bool, error) {
	src, err := p.resolve(from)
	if err != nil {
		return -1, false, err
	}
	dst, err := p.resolve(to)
	if err != nil {
		return -1, false, err
	}
	pr, err := parsePort(port)
	if err != nil {
		return -1, false, err
	}
	if pr.low != pr.high {
		return -1, false, errors.New("specify one destination port")
	}
	i := p.decide(src, dst, pr.proto, pr.low)
	return i, i >= 0, nil
}
