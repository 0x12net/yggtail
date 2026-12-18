package natt

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

type Observation struct {
	Source    netip.Addr
	Address   netip.AddrPort
	Transport string
	At        time.Time
	Socket    netip.AddrPort // Local QUIC socket identified by the observed link.
	Member    string         // Key of the reporting member; rows without one are ignored.
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// backers are the members behind one observed address and, per member, the
// IPs it reported from.
type backers struct {
	edges map[string]map[netip.Addr]bool
}

func (b *backers) add(member string, ips map[netip.Addr]bool) {
	if b.edges == nil {
		b.edges = map[string]map[netip.Addr]bool{}
	}
	if b.edges[member] == nil {
		b.edges[member] = map[netip.Addr]bool{}
	}
	for ip := range ips {
		b.edges[member][ip] = true
	}
}

// weight counts independent observers: the largest set of members that can
// each be paired with a distinct IP it reported from (a maximum bipartite
// matching). A member with links from several IPs counts once, and so do
// several members behind one IP. Two is the threshold of invariant 27.
func (b *backers) weight() int {
	owner := map[netip.Addr]string{}
	var augment func(member string, visited map[netip.Addr]bool) bool
	augment = func(member string, visited map[netip.Addr]bool) bool {
		for ip := range b.edges[member] {
			if visited[ip] {
				continue
			}
			visited[ip] = true
			if prev, taken := owner[ip]; !taken || augment(prev, visited) {
				owner[ip] = member
				return true
			}
		}
		return false
	}
	n := 0
	for member := range b.edges {
		if augment(member, map[netip.Addr]bool{}) {
			n++
		}
	}
	return n
}

// vote is what one member reports for one socket and address family.
type vote struct {
	addresses map[netip.AddrPort]bool
	ips       map[netip.Addr]bool
}

// group is one local socket seen over one address family.
type group struct {
	socket netip.AddrPort
	is4    bool
}

// classify finds the NAT behaviour of one socket and family from the members'
// votes. A member that reported conflicting addresses abstains. The address
// backed by most independent observers wins if at least two back it and no
// other address has as many; a tie is unknown. Symmetric needs at least two
// independent observers, no address backed by two and different ports. One
// lying member can thus turn a cone into unknown, or into symmetric only when
// it is one of just two observers; among three, the two honest ones still
// back the cone address.
func classify(socket netip.AddrPort, votes map[string]*vote, local []netip.Addr) (string, netip.AddrPort) {
	var all backers
	tally := map[netip.AddrPort]*backers{}
	for member, v := range votes {
		if len(v.addresses) != 1 {
			continue
		}
		for ap := range v.addresses {
			if tally[ap] == nil {
				tally[ap] = &backers{}
			}
			tally[ap].add(member, v.ips)
			all.add(member, v.ips)
		}
	}
	if all.weight() < 2 {
		return "unknown", netip.AddrPort{}
	}
	var top netip.AddrPort
	best, second := 0, 0
	ports := map[uint16]bool{}
	for ap, b := range tally {
		ports[ap.Port()] = true
		switch w := b.weight(); {
		case w > best:
			top, best, second = ap, w, best
		case w > second:
			second = w
		}
	}
	switch {
	case best >= 2 && best > second:
		localIP := socket.Addr() == top.Addr() || (socket.Addr().IsUnspecified() && slices.Contains(local, top.Addr()))
		if localIP && top.Port() == socket.Port() {
			return "none", top
		}
		return "cone", top
	case best == 1 && len(ports) > 1:
		return "symmetric", netip.AddrPort{}
	default:
		return "unknown", netip.AddrPort{}
	}
}

// Summarize advertises stable mappings separately for every active listener.
// A usable listener suffices for a direct path. Only report symmetric when all
// listeners have independently shown destination-dependent port mappings.
// Views are counted per member key, never per source IP (invariant 27): an
// address enters the record only when two members with different IPs report
// it. A quic punch candidate needs one member's view: it is sent only to
// members over the session and filtered by the receiver, so a planted one
// costs only probes.
func Summarize(observations []Observation, local []netip.Addr, udp []netip.AddrPort, tcp []uint16, now time.Time) (string, []string, []netip.AddrPort) {
	sockets := map[netip.AddrPort]bool{}
	for _, socket := range udp {
		sockets[unmap(socket)] = true
	}
	quicVotes := map[group]map[string]*vote{}
	tlsViews := map[netip.AddrPort]*backers{}
	for _, o := range observations {
		if now.Sub(o.At) > 11*time.Minute || !o.Address.IsValid() || !o.Source.IsValid() || o.Member == "" {
			continue
		}
		ap, source := unmap(o.Address), o.Source.Unmap()
		switch o.Transport {
		case "quic":
			socket := unmap(o.Socket)
			if !sockets[socket] {
				continue
			}
			g := group{socket, ap.Addr().Is4()}
			if quicVotes[g] == nil {
				quicVotes[g] = map[string]*vote{}
			}
			v := quicVotes[g][o.Member]
			if v == nil {
				v = &vote{map[netip.AddrPort]bool{}, map[netip.Addr]bool{}}
				quicVotes[g][o.Member] = v
			}
			v.addresses[ap] = true
			v.ips[source] = true
		case "tls":
			if slices.Contains(tcp, ap.Port()) {
				if tlsViews[ap] == nil {
					tlsViews[ap] = &backers{}
				}
				tlsViews[ap].add(o.Member, map[netip.Addr]bool{source: true})
			}
		}
	}
	advertisedSet := map[string]bool{}
	// A single member must not place an arbitrary TLS address in the record.
	for ap, b := range tlsViews {
		if b.weight() >= 2 {
			advertisedSet["tls://"+ap.String()] = true
		}
	}
	candidateSet := map[netip.AddrPort]bool{}
	kinds := map[string]bool{}
	seen := map[netip.AddrPort]bool{}
	for g, votes := range quicVotes {
		seen[g.socket] = true
		kind, ap := classify(g.socket, votes, local)
		kinds[kind] = true
		if kind == "cone" || kind == "none" {
			advertisedSet["quic://"+ap.String()] = true
		}
		for _, v := range votes {
			for a := range v.addresses {
				candidateSet[a] = true
			}
		}
	}
	for socket := range sockets {
		if !seen[socket] {
			kinds["unknown"] = true
		}
	}
	nat := "unknown"
	switch {
	case kinds["none"]:
		nat = "none"
	case kinds["cone"]:
		nat = "cone"
	case kinds["symmetric"] && !kinds["unknown"]:
		nat = "symmetric"
	}
	var advertised []string
	for s := range advertisedSet {
		advertised = append(advertised, s)
	}
	var candidates []netip.AddrPort
	for ap := range candidateSet {
		candidates = append(candidates, ap)
	}
	slices.Sort(advertised)
	slices.SortFunc(candidates, netip.AddrPort.Compare)
	return nat, advertised, candidates
}

// Confirmed keeps the mapped endpoints whose external IP a member has recently
// observed on any link; the port may differ. A router cannot make the node
// publish an address that its neighbors do not see it coming from.
func Confirmed(mapped []string, observations []Observation, now time.Time) []string {
	seen := map[netip.Addr]bool{}
	for _, o := range observations {
		if now.Sub(o.At) <= 11*time.Minute && o.Address.IsValid() {
			seen[o.Address.Addr().Unmap()] = true
		}
	}
	var out []string
	for _, s := range mapped {
		_, host, _ := strings.Cut(s, "://")
		if ap, err := netip.ParseAddrPort(host); err == nil && seen[ap.Addr().Unmap()] {
			out = append(out, s)
		}
	}
	return out
}
