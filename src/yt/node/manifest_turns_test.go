package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func offerOf(serial uint64, raw string) offer {
	hash := sha256.Sum256([]byte(raw))
	return offer{serial, hex.EncodeToString(hash[:])}
}

// turnsNode is a node with live links to two members.
func turnsNode(t *testing.T) (n *runtimeNode, bad, honest *keys.MLDSA65Identity) {
	n = newPushFixture(t).n
	self := generate(t)
	bad, honest = generate(t), generate(t)
	n.self = self.IDHex()
	n.setView(&manifest.Manifest{Network: manifest.Network{ID: "a1b2c3", Serial: 1},
		Nodes: []manifest.Node{{Key: self.IDHex()}, {Key: bad.IDHex()}, {Key: honest.IDHex()}}}, []byte("{}"))
	n.core = testCore(t, self)
	n.sendRecordMessage = func(ed25519.PublicKey, byte, []byte) error { return nil }
	read := func(c *core.Core) {
		for buf := make([]byte, 65535); ; {
			if _, _, err := c.ReadFrom(buf); err != nil {
				return
			}
		}
	}
	go read(n.core)
	for _, id := range []*keys.MLDSA65Identity{bad, honest} {
		c := testCore(t, id)
		got := make(chan struct{}, 1)
		c.SetExtHandler(func(ed25519.PublicKey, byte, []byte) {
			select {
			case got <- struct{}{}:
			default:
			}
		})
		go read(c)
		l, err := c.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := n.core.CallPeer(&url.URL{Scheme: "tls", Host: l.Addr().String()}, ""); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(15 * time.Second); len(got) == 0; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("no session with a neighbor")
			}
			_ = n.core.SendExt(id.NodeBytes(), ext.ManifestHave, []byte("x"))
		}
	}
	n.peers = map[string]bool{bad.IDHex(): true, honest.IDHex(): true}
	return n, bad, honest
}

// Only one request per serial and hash is open. A neighbor that repeats an
// honest offer and then stalls it, answers with junk or switches serials must
// not keep it away from the neighbor that has the manifest.
func TestManifestRequestTurns(t *testing.T) {
	n, bad, honest := turnsNode(t)
	b, h := bad.IDHex(), honest.IDHex()
	offered := offerOf(2, "real")
	var now time.Time
	have := func(key string, o offer) {
		n.offers[key] = o
		n.requestFrom(key, o, now)
	}
	send := func(raw string, hash [sha256.Size]byte) {
		manifestDataChunks([]byte(raw), hash, allManifestChunks, func(chunk []byte) {
			n.receive(bad.NodeBytes(), ext.ManifestData, chunk)
		})
	}
	for name, attack := range map[string]func(){
		// The offer is repeated at the very moment the request expires.
		"stall": func() { now = now.Add(manifestRequestTTL) },
		"late chunk": func() {
			now = now.Add(manifestRequestTTL)
			_ = n.takeManifestChunk(b, now, []byte("late"))
		},
		// Chunks under the offered hash that do not hash to it.
		"junk": func() {
			hash, _ := offerHash(offered)
			send("junk", hash)
			now = now.Add(manifestRequestTTL)
		},
		"higher serial": func() {
			o := offerOf(3, "junk3")
			have(b, o)
			hash, _ := offerHash(o)
			send("junk3", hash)
		},
		"reconnect": func() {
			n.peers[b] = false
			n.retryRequests(now)
			n.peers[b] = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			clear(n.requests)
			clear(n.failed)
			clear(n.offers)
			now = time.Now()
			have(b, offered)
			have(h, offered)
			if n.requests[b] == nil || n.requests[h] != nil {
				t.Fatal("more than one request per serial and hash")
			}
			attack()
			have(b, offered)
			n.retryRequests(now)
			if n.requests[b] != nil || n.requests[h] == nil {
				t.Fatal("honest neighbor did not get its turn")
			}
			// It failed too: the other one is next, then the honest one again.
			for _, next := range []string{b, h} {
				now = now.Add(manifestRequestTTL)
				n.retryRequests(now)
				if len(n.requests) != 1 || n.requests[next] == nil {
					t.Fatal("no alternation")
				}
			}
		})
	}
	// A neighbor busy with a higher serial is not waited for.
	clear(n.requests)
	clear(n.failed)
	clear(n.offers)
	now = time.Now()
	have(h, offered)
	now = now.Add(manifestRequestTTL)
	have(b, offerOf(9, "x"))
	have(b, offered)
	n.retryRequests(now)
	if n.requests[h] == nil {
		t.Fatal("waiting for a neighbor that cannot be asked")
	}
}

// The next serial is predictable, so any member can announce it with a
// random hash. That false offer must not delay a different offer of the same
// serial (S-11), and the false neighbor still holds one reassembly only.
func TestManifestFalseOfferDoesNotBlock(t *testing.T) {
	n, bad, honest := turnsNode(t)
	b, h := bad.IDHex(), honest.IDHex()
	now := time.Now()
	have := func(key string, o offer) {
		n.offers[key] = o
		n.requestFrom(key, o, now)
	}
	have(b, offerOf(2, "false"))
	now = now.Add(time.Second)
	have(h, offerOf(2, "real"))
	if n.requests[b] == nil || n.requests[h] == nil || n.requests[h].Hash != offerOf(2, "real").Hash {
		t.Fatal("honest offer not requested while a false one is pending")
	}
	have(b, offerOf(2, "false again"))
	n.retryRequests(now)
	if len(n.requests) != 2 || n.requests[b].Hash != offerOf(2, "false").Hash {
		t.Fatal("a neighbor holds more than one request", len(n.requests))
	}
}

// A member's record may hold characters that json.Marshal escapes. The batch
// still fits the ext limit and parses.
func TestRecordBatchNotEscaped(t *testing.T) {
	record := make([]byte, 0, 12000)
	record = append(record, `{"x":"`...)
	for len(record) < 11900 {
		record = append(record, '<')
	}
	record = append(record, `"}`...)
	var entries []json.RawMessage
	for range 7 {
		entries = append(entries, record)
	}
	got := 0
	n := &runtimeNode{sendRecordMessage: func(_ ed25519.PublicKey, _ byte, body []byte) error {
		var msg struct{ R []json.RawMessage }
		if err := json.Unmarshal(body, &msg); err != nil || len(body) > ext.MaxBodySize {
			t.Fatal(len(body), err)
		}
		got += len(msg.R)
		return nil
	}}
	n.sendRecords(nil, entries)
	if got != len(entries) {
		t.Fatal("records sent:", got)
	}
}
