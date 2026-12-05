// Package dns serves names from the currently accepted network manifest.
package dns

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

type match struct {
	name string
	re   *regexp.Regexp
	addr netip.Addr
}
type zone struct {
	base              string
	prefix            netip.Prefix
	exact             map[string]netip.Addr
	wild, regex       []match
	reverse           map[netip.Addr]string
	domains, unrouted []string
}

func newZone(m *manifest.Manifest) (*zone, error) {
	network, ok := manifest.NetworkPrefix(m.Network.ID)
	if !ok {
		return nil, errors.New("invalid network id")
	}
	z := &zone{base: m.Network.BaseDomain, prefix: network, exact: map[string]netip.Addr{}, reverse: map[netip.Addr]string{}, domains: []string{m.Network.BaseDomain}}
	for _, n := range m.Nodes {
		key, err := hex.DecodeString(n.Key)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("invalid key for %s", n.Name)
		}
		a, _ := manifest.NodeAddr(m.Network.ID, key)
		sub, _ := manifest.NodeSubnet(m.Network.ID, key)
		canonical := n.Name + "." + z.base
		z.exact[canonical] = a
		z.reverse[a] = canonical
		z.reverse[sub.Addr()] = canonical
		z.wild = append(z.wild, match{name: canonical, addr: a})
		for _, entry := range n.Domains {
			route := entry
			switch {
			case strings.HasPrefix(entry, "re:"):
				re, err := regexp.Compile("(?i)^(?:" + entry[3:] + ")$")
				if err != nil {
					return nil, err
				}
				z.regex = append(z.regex, match{re: re, addr: a})
				route, _ = manifest.RegexSuffix(entry)
				if route == "" {
					z.unrouted = append(z.unrouted, entry)
				}
			case strings.HasPrefix(entry, "*."):
				route = entry[2:]
				z.wild = append(z.wild, match{name: route, addr: a})
			default:
				z.exact[entry] = a
			}
			if route != "" {
				z.domains = append(z.domains, route)
			}
		}
	}
	slices.Sort(z.domains)
	z.domains = slices.Compact(z.domains)
	slices.SortStableFunc(z.wild, func(a, b match) int { return len(b.name) - len(a.name) })
	return z, nil
}

func (z *zone) lookup(name string) (netip.Addr, bool) {
	if a, ok := z.exact[name]; ok {
		return a, true
	}
	for _, w := range z.wild {
		if strings.HasSuffix(name, "."+w.name) {
			return w.addr, true
		}
	}
	for _, r := range z.regex {
		if r.re.MatchString(name) {
			return r.addr, true
		}
	}
	return netip.Addr{}, false
}

func reverseAddress(name string) (netip.Addr, bool) {
	s, ok := strings.CutSuffix(name, ".ip6.arpa")
	if !ok || len(s) != 63 {
		return netip.Addr{}, false
	}
	var encoded [32]byte
	for i := range encoded {
		encoded[31-i] = s[i*2]
		if i < 31 && s[2*i+1] != '.' {
			return netip.Addr{}, false
		}
	}
	var raw [16]byte
	if _, err := hex.Decode(raw[:], encoded[:]); err != nil {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16(raw), true
}

// answer returns nil when recursive forwarding is required.
func (z *zone) answer(q *wire.Msg) *wire.Msg {
	r := new(wire.Msg)
	r.SetReply(q)
	if len(q.Question) != 1 {
		r.Rcode = wire.RcodeFormatError
		return r
	}
	question := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(question.Name, "."))
	r.Authoritative = true
	h := wire.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: wire.ClassINET, Ttl: 60}
	if a, ok := z.lookup(name); ok {
		if question.Qtype == wire.TypeAAAA && question.Qclass == wire.ClassINET {
			r.Answer = []wire.RR{&wire.AAAA{Hdr: h, AAAA: a.AsSlice()}}
		}
		return r
	}
	if question.Qtype == wire.TypePTR {
		if addr, ok := reverseAddress(name); ok && z.prefix.Contains(addr) {
			if canonical, ok := z.reverse[addr]; ok {
				r.Answer = []wire.RR{&wire.PTR{Hdr: h, Ptr: wire.Fqdn(canonical)}}
			} else {
				r.Rcode = wire.RcodeNameError
			}
			return r
		}
	}
	if name == z.base || strings.HasSuffix(name, "."+z.base) {
		r.Rcode = wire.RcodeNameError
		return r
	}
	return nil
}

// ReverseZones returns the reverse DNS zones of the network: node addresses
// (type 0) and subnets (type 1), e.g. 0.3.c.2.b.1.a.d.f.ip6.arpa for a1b2c3.
func ReverseZones(id string) []string {
	if !manifest.ValidID(id) {
		return nil
	}
	var b strings.Builder
	for i := len(id) - 1; i >= 0; i-- {
		b.WriteByte(id[i])
		b.WriteByte('.')
	}
	suffix := b.String() + "d.f.ip6.arpa"
	return []string{"0." + suffix, "1." + suffix}
}
