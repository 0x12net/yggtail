package node

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

func TestObservedChunks(t *testing.T) {
	for _, linkBytes := range []int{32, 1024} {
		t.Run(fmt.Sprint(linkBytes), func(t *testing.T) {
			m := observedMessage{N: 17}
			for i := range 305 {
				m.Addresses = append(m.Addresses, fmt.Sprintf("[2001:db8::%x]:23999", i+1))
				m.Types = append(m.Types, "quic")
				m.Links = append(m.Links, strings.Repeat("b", linkBytes)+fmt.Sprint(i))
			}
			var addresses, types, links []string
			observedChunks(m, func(chunk observedMessage) {
				b, err := json.Marshal(chunk)
				if err != nil || len(b) > ext.MaxBodySize || len(chunk.Addresses) > 128 || chunk.N != m.N {
					t.Fatalf("invalid chunk: nonce %d rows %d bytes %d error %v", chunk.N, len(chunk.Addresses), len(b), err)
				}
				addresses = append(addresses, chunk.Addresses...)
				types = append(types, chunk.Types...)
				links = append(links, chunk.Links...)
			})
			if !slices.Equal(addresses, m.Addresses) || !slices.Equal(types, m.Types) || !slices.Equal(links, m.Links) {
				t.Fatal("lost or misaligned observation rows")
			}
		})
	}
}

func TestMergeObservedIndependentChunks(t *testing.T) {
	now := time.Now()
	a := natt.Observation{Source: netip.MustParseAddr("203.0.113.1"), Address: netip.MustParseAddrPort("192.0.2.1:1234"), Transport: "quic", At: now}
	b := a
	b.Address = netip.MustParseAddrPort("192.0.2.1:1235")
	later := a
	later.At = now.Add(time.Second)
	for _, order := range [][]natt.Observation{{b, later, a}, {a, b, later}} {
		var got []natt.Observation
		for _, row := range order {
			got = mergeObserved(got, []natt.Observation{row})
		}
		if len(got) != 2 || !slices.Contains(got, b) || !slices.Contains(got, later) {
			t.Fatalf("merging reordered and duplicated rows: %v", got)
		}
	}
}
