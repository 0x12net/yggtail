// Package natt tracks observations from authenticated transport neighbors.
package natt

import (
	"net/netip"
	"slices"
	"sort"
	"time"
)

type Observation struct {
	Source    netip.Addr
	Address   netip.AddrPort
	Transport string
	At        time.Time
}

// Summarize requires independent observer addresses before classifying a UDP mapping.
func Summarize(observations []Observation, local []netip.Addr, udp, tcp []uint16, now time.Time) (string, []string, []netip.AddrPort) {
	sources := map[netip.Addr]bool{}
	ports := map[uint16]bool{}
	var candidates []netip.AddrPort
	var advertised []string
	allLocal := true
	for _, o := range observations {
		if now.Sub(o.At) > 11*time.Minute {
			continue
		}
		ap := o.Address
		switch o.Transport {
		case "quic":
			sources[o.Source] = true
			ports[ap.Port()] = true
			if !slices.Contains(candidates, ap) {
				candidates = append(candidates, ap)
			}
			allLocal = allLocal && slices.Contains(local, ap.Addr()) && slices.Contains(udp, ap.Port())
		case "tls":
			if slices.Contains(tcp, ap.Port()) {
				s := "tls://" + ap.String()
				if !slices.Contains(advertised, s) {
					advertised = append(advertised, s)
				}
			}
		}
	}
	nat := "unknown"
	if len(sources) >= 2 {
		switch {
		case allLocal:
			nat = "none"
		case len(candidates) == 1:
			nat = "cone"
		case len(ports) > 1:
			nat = "symmetric"
		}
	}
	if nat == "cone" || nat == "none" {
		for _, ap := range candidates {
			advertised = append(advertised, "quic://"+ap.String())
		}
	}
	sort.Strings(advertised)
	slices.SortFunc(candidates, netip.AddrPort.Compare)
	return nat, advertised, candidates
}
