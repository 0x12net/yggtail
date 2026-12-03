package node

import (
	"encoding/json"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

type observedMessage struct {
	N         uint64   `json:"n"`
	Addresses []string `json:"a,omitempty"`
	Types     []string `json:"t,omitempty"`
	Links     []string `json:"l,omitempty"`
}

// Send self-contained messages small enough for both the wire format and
// older receivers, which accept at most 128 rows in a single response.
func observedChunks(m observedMessage, send func(observedMessage)) {
	const legacyRows = 128
	for start := 0; start < len(m.Addresses); {
		rows := min(legacyRows, len(m.Addresses)-start)
		for {
			end := start + rows
			chunk := observedMessage{N: m.N, Addresses: m.Addresses[start:end]}
			if len(m.Types) != 0 {
				chunk.Types = m.Types[start:end]
			}
			if len(m.Links) != 0 {
				chunk.Links = m.Links[start:end]
			}
			body, err := json.Marshal(chunk)
			if err == nil && len(body) <= ext.MaxBodySize {
				send(chunk)
				start = end
				break
			}
			if rows == 1 {
				// Locally generated endpoint rows always fit in one message.
				start++
				break
			}
			rows /= 2
		}
	}
}

// Merge independent chunks of the same response. The receive timestamp
// changes on retransmission, but the observation itself stays the same.
func mergeObserved(existing, incoming []natt.Observation) []natt.Observation {
	index := make(map[natt.Observation]int, len(existing)+len(incoming))
	for i, o := range existing {
		o.At = time.Time{}
		index[o] = i
	}
	for _, o := range incoming {
		key := o
		key.At = time.Time{}
		if i, ok := index[key]; ok {
			if o.At.After(existing[i].At) {
				existing[i].At = o.At
			}
			continue
		}
		index[key] = len(existing)
		existing = append(existing, o)
	}
	return existing
}
