// Package dns serves names from the currently accepted network manifest.
package dns

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

type match struct {
	name string
	addr netip.Addr
}
type zone struct {
	base    string
	serial  uint32
	exact   map[string]netip.Addr
	wild    []match
	reverse map[string]string // PTR name without the trailing dot → node name
	// own holds the zones the resolver is authoritative for: base_domain and
	// the two reverse zones; network is the reverse name of fd<id>::/32.
	own     []string
	network string
	domains []string
}

func newZone(m *manifest.Manifest) (*zone, error) {
	if !manifest.ValidID(m.Network.ID) {
		return nil, errors.New("invalid network id")
	}
	reverse := ReverseZones(m.Network.ID)
	z := &zone{base: m.Network.BaseDomain, serial: uint32(m.Network.Serial), exact: map[string]netip.Addr{}, reverse: map[string]string{},
		own: append([]string{m.Network.BaseDomain}, reverse...), network: reverse[0][2:]}
	z.domains = slices.Clone(z.own)
	for _, n := range m.Nodes {
		key, err := hex.DecodeString(n.Key)
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("invalid key for %s", n.Name)
		}
		a, _ := manifest.NodeAddr(m.Network.ID, key)
		sub, _ := manifest.NodeSubnet(m.Network.ID, key)
		canonical := n.Name + "." + z.base
		z.exact[canonical] = a
		for _, ip := range []netip.Addr{a, sub.Addr()} {
			ptr, _ := wire.ReverseAddr(ip.String())
			z.reverse[strings.TrimSuffix(ptr, ".")] = canonical
		}
		z.wild = append(z.wild, match{name: canonical, addr: a})
		for _, entry := range n.Domains {
			if suffix, ok := strings.CutPrefix(entry, "*."); ok {
				z.wild = append(z.wild, match{name: suffix, addr: a})
				z.domains = append(z.domains, suffix)
			} else {
				z.exact[entry] = a
				z.domains = append(z.domains, entry)
			}
		}
	}
	slices.Sort(z.domains)
	z.domains = slices.Compact(z.domains)
	slices.SortStableFunc(z.wild, func(a, b match) int { return len(b.name) - len(a.name) })
	return z, nil
}

func under(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// lookup matches an exact name only itself and a wildcard *.<suffix> only
// names below the suffix; the longest suffix wins.
func (z *zone) lookup(name string) (netip.Addr, bool) {
	if a, ok := z.exact[name]; ok {
		return a, true
	}
	for _, w := range z.wild {
		if strings.HasSuffix(name, "."+w.name) {
			return w.addr, true
		}
	}
	return netip.Addr{}, false
}

// authority returns the own zone that contains name, or "".
func (z *zone) authority(name string) string {
	for _, o := range z.own {
		if under(name, o) {
			return o
		}
	}
	return ""
}

func (z *zone) soa(zone string) wire.RR {
	origin := wire.Fqdn(zone)
	return &wire.SOA{Hdr: wire.RR_Header{Name: origin, Rrtype: wire.TypeSOA, Class: wire.ClassINET, Ttl: 60}, Ns: origin, Mbox: "hostmaster." + origin,
		Serial: z.serial, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60}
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
	inet := question.Qclass == wire.ClassINET
	own := z.authority(name)
	// NODATA and NXDOMAIN carry the SOA only inside the own zones (RFC 2308).
	negative := func(rcode int) *wire.Msg {
		r.Rcode = rcode
		if own != "" {
			r.Ns = []wire.RR{z.soa(own)}
		}
		return r
	}
	if a, ok := z.lookup(name); ok {
		if question.Qtype == wire.TypeAAAA && inet {
			r.Answer = []wire.RR{&wire.AAAA{Hdr: h, AAAA: a.AsSlice()}}
			return r
		}
		return negative(wire.RcodeSuccess)
	}
	if canonical, ok := z.reverse[name]; ok {
		if question.Qtype == wire.TypePTR && inet {
			r.Answer = []wire.RR{&wire.PTR{Hdr: h, Ptr: wire.Fqdn(canonical)}}
			return r
		}
		return negative(wire.RcodeSuccess)
	}
	switch {
	case own == "" && !under(name, z.network):
		return nil
	case name == own && question.Qtype == wire.TypeSOA && inet:
		r.Answer = []wire.RR{z.soa(own)}
		return r
	case name == own || name == z.network || z.interior(name):
		return negative(wire.RcodeSuccess)
	}
	return negative(wire.RcodeNameError)
}

// interior reports whether name is an empty non-terminal above a PTR name.
func (z *zone) interior(name string) bool {
	for ptr := range z.reverse {
		if strings.HasSuffix(ptr, "."+name) {
			return true
		}
	}
	return false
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
