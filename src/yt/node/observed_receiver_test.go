package node

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

func TestStoreObservedChunksAndRefresh(t *testing.T) {
	const peer = "observer"
	now := time.Now()
	n := runtimeNode{}
	n.expected = map[string]observedRequest{peer: {nonceRequest: nonceRequest{37, now.Add(time.Minute)}}}
	n.observations = make(map[string][]natt.Observation)
	var links []observedLink
	response := observedMessage{N: 37}
	for i := range 280 {
		id := fmt.Sprintf("%032x", i)
		link := observedLink{
			kind: "quic", id: id, remote: netip.MustParseAddrPort("203.0.113.2:23235"),
			socket: netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(30000+i)),
		}
		links = append(links, link)
		response.Addresses = append(response.Addresses, fmt.Sprintf("198.51.100.1:%d", 40000+i))
		response.Types = append(response.Types, link.kind)
		response.Links = append(response.Links, id)
	}
	var chunks []observedMessage
	observedChunks(response, func(m observedMessage) { chunks = append(chunks, m) })
	for i := len(chunks) - 1; i >= 0; i-- {
		n.storeObserved(peer, links, chunks[i], now)
		n.storeObserved(peer, links, chunks[i], now)
	}
	if got := len(n.observations[peer]); got != len(links) {
		t.Fatalf("retained %d observations from %d links", got, len(links))
	}
	seen := make(map[netip.AddrPort]bool)
	for _, o := range n.observations[peer] {
		i := int(o.Address.Port()) - 40000
		if i < 0 || i >= len(links) || o.Socket != links[i].socket || o.Source != links[i].remote.Addr() || seen[o.Socket] {
			t.Fatalf("misattributed or duplicated row: %+v", o)
		}
		seen[o.Socket] = true
	}

	n.expected[peer] = observedRequest{nonceRequest: nonceRequest{38, now.Add(time.Minute)}}
	fresh := observedMessage{N: 38, Addresses: []string{"198.51.100.2:43100"}, Types: []string{"quic"}, Links: []string{links[0].id}}
	n.storeObserved(peer, links, fresh, now)
	n.storeObserved(peer, links, chunks[0], now)
	got := n.observations[peer]
	if len(got) != 1 || got[0].Address.String() != fresh.Addresses[0] {
		t.Fatalf("fresh response polluted by prior nonce: %v", got)
	}
}

func TestStoreObservedRequiresLinkID(t *testing.T) {
	const peer = "observer"
	now := time.Now()
	remote := netip.MustParseAddrPort("203.0.113.3:23235")
	links := []observedLink{
		{kind: "quic", id: "a", remote: remote, socket: netip.MustParseAddrPort("[::]:23235")},
		{kind: "quic", id: "b", remote: remote, socket: netip.MustParseAddrPort("[::]:23101")},
	}
	for _, tc := range []struct {
		name       string
		kinds, ids []string
		count      int
		want       netip.AddrPort
	}{
		{"unknown ID", []string{"quic"}, []string{"missing"}, 2, netip.AddrPort{}},
		{"mismatched transport", []string{"tls"}, []string{"a"}, 2, netip.AddrPort{}},
		{"row without ID", []string{"quic"}, []string{""}, 1, netip.AddrPort{}},
		{"rows without types or IDs", nil, nil, 1, netip.AddrPort{}},
		{"first QUIC socket", []string{"quic"}, []string{"a"}, 2, links[0].socket},
		{"second QUIC socket", []string{"quic"}, []string{"b"}, 2, links[1].socket},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runtimeNode{}
			n.expected = map[string]observedRequest{peer: {nonceRequest: nonceRequest{5, now.Add(time.Minute)}}}
			n.observations = make(map[string][]natt.Observation)
			n.storeObserved(peer, links[:tc.count], observedMessage{N: 5, Types: tc.kinds, Links: tc.ids, Addresses: []string{"198.51.100.3:40000"}}, now)
			got := n.observations[peer]
			if !tc.want.IsValid() {
				if len(got) != 0 {
					t.Fatalf("unexpected observations: %v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Socket != tc.want {
				t.Fatalf("want socket %s, got %v", tc.want, got)
			}
		})
	}
}
