// Package natt tracks observations from authenticated transport neighbors.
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
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// classify compares views of one socket from different observer IPs.
func classify(socket netip.AddrPort, views map[netip.Addr]netip.AddrPort, local []netip.Addr) string {
	if len(views) < 2 {
		return "unknown"
	}
	var first netip.AddrPort
	allLocal, sameAddress, samePort := true, true, true
	for _, ap := range views {
		if !ap.IsValid() { // A single observer reported conflicting mappings.
			return "unknown"
		}
		if !first.IsValid() {
			first = ap
		}
		sameAddress = sameAddress && ap == first
		samePort = samePort && ap.Port() == first.Port()
		localIP := socket.Addr() == ap.Addr() || (socket.Addr().IsUnspecified() && slices.Contains(local, ap.Addr()))
		allLocal = allLocal && localIP && ap.Port() == socket.Port()
	}
	switch {
	case allLocal:
		return "none"
	case sameAddress:
		return "cone"
	case !samePort:
		return "symmetric"
	default:
		return "unknown"
	}
}

// Summarize advertises stable mappings separately for every active listener.
// A usable listener suffices for a direct path. Only report symmetric when all
// listeners have independently shown destination-dependent port mappings.
func Summarize(observations []Observation, local []netip.Addr, udp []netip.AddrPort, tcp []uint16, now time.Time) (string, []string, []netip.AddrPort) {
	views := make(map[netip.AddrPort]map[netip.Addr]netip.AddrPort, len(udp))
	for _, socket := range udp {
		views[unmap(socket)] = make(map[netip.Addr]netip.AddrPort)
	}
	candidateSet := map[netip.AddrPort]bool{}
	advertisedSet := map[string]bool{}
	tlsViews := map[netip.AddrPort]map[netip.Addr]bool{}
	for _, o := range observations {
		if now.Sub(o.At) > 11*time.Minute || !o.Address.IsValid() || !o.Source.IsValid() {
			continue
		}
		ap := unmap(o.Address)
		switch o.Transport {
		case "quic":
			v, ok := views[unmap(o.Socket)]
			if !ok {
				continue
			}
			source := o.Source.Unmap()
			candidateSet[ap] = true
			if prev, seen := v[source]; seen && prev != ap {
				v[source] = netip.AddrPort{}
			} else {
				v[source] = ap
			}
		case "tls":
			if slices.Contains(tcp, ap.Port()) {
				if tlsViews[ap] == nil {
					tlsViews[ap] = map[netip.Addr]bool{}
				}
				tlsViews[ap][o.Source.Unmap()] = true
			}
		}
	}
	// A single observer must not place an arbitrary TLS address in the record.
	for ap, sources := range tlsViews {
		if len(sources) >= 2 {
			advertisedSet["tls://"+ap.String()] = true
		}
	}
	kinds := map[string]bool{}
	for socket, v := range views {
		kind := classify(socket, v, local)
		kinds[kind] = true
		if kind == "cone" || kind == "none" {
			for _, ap := range v {
				advertisedSet["quic://"+ap.String()] = true
			}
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
