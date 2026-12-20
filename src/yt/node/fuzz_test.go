package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// Bodies of ext messages from authenticated neighbors: the decoding and the
// first checks that observe, punch and the manifest transfer apply to them.

var fuzzLinks = []observedLink{
	{"quic", "l1", netip.MustParseAddrPort("198.51.100.1:23235"), netip.MustParseAddrPort("192.168.1.2:23235")},
	{"tls", "l2", netip.MustParseAddrPort("198.51.100.1:443"), netip.MustParseAddrPort("192.168.1.2:443")},
	{"quic", "", netip.MustParseAddrPort("198.51.100.2:1"), netip.MustParseAddrPort("192.168.1.2:1")},
}

func FuzzObservedMessage(f *testing.F) {
	for _, m := range []observedMessage{
		{N: 7, Addresses: []string{"203.0.113.9:4000", "203.0.113.9:4001"}, Types: []string{"quic", "tls"}, Links: []string{"l1", "l2"}},
		{N: 7, Addresses: []string{"203.0.113.9:4000"}, Types: []string{"tls"}, Links: []string{"l1"}},
		{N: 7, Addresses: []string{"[::ffff:203.0.113.9]:4000", "127.0.0.1:1", "[fe80::1%eth0]:1"}, Types: []string{"quic", "quic", "quic"}, Links: []string{"l1", "l1", ""}},
		{N: 1, Addresses: []string{"203.0.113.9:4000"}},
	} {
		b, err := json.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"n":1,"a":null,"t":[],"l":[""]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > ext.MaxBodySize {
			return
		}
		var msg observedMessage
		if json.Unmarshal(body, &msg) != nil {
			return
		}
		now := time.Unix(1700000000, 0)
		got := acceptObservations(fuzzLinks, msg, now)
		if len(got) > len(msg.Addresses) {
			t.Fatalf("%d observations from %d rows", len(got), len(msg.Addresses))
		}
		for _, o := range got {
			i := slices.IndexFunc(fuzzLinks, func(l observedLink) bool {
				return l.id != "" && l.kind == o.Transport && l.remote.Addr() == o.Source && l.socket == o.Socket
			})
			if i < 0 || !o.At.Equal(now) || o.Address.Addr().Is4In6() || !endpoints.Valid("quic://"+o.Address.String()) {
				t.Fatalf("accepted observation %+v", o)
			}
		}
		// Merging a response with itself adds nothing.
		merged := mergeObserved(nil, got)
		if again := mergeObserved(slices.Clone(merged), got); len(again) != len(merged) {
			t.Fatalf("merge grew from %d to %d", len(merged), len(again))
		}
	})
}

func FuzzPunchMessage(f *testing.F) {
	for _, m := range []punchMessage{
		{N: 9, Candidates: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:23235"), netip.MustParseAddrPort("192.168.1.7:23235")}},
		{N: 9, Candidates: []netip.AddrPort{netip.MustParseAddrPort("[::ffff:203.0.113.9]:1"), netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("[fe80::1]:1")}},
		{N: 0},
	} {
		b, err := json.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"n":1,"c":["", "0.0.0.0:0", "[fd00::1%eth0]:1"]}`))
	local := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00:1::/64")}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > ext.MaxBodySize {
			return
		}
		var msg punchMessage
		if json.Unmarshal(body, &msg) != nil || len(msg.Candidates) > 16 {
			return
		}
		got := punchTargets(msg.Candidates, local)
		if len(got) > len(msg.Candidates) {
			t.Fatalf("%d targets from %d candidates", len(got), len(msg.Candidates))
		}
		for i, ap := range got {
			uri := "quic://" + ap.String()
			inside := slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(ap.Addr()) })
			if ap.Addr().Is4In6() || !endpoints.Valid(uri) || !endpoints.Public(uri) && !inside || slices.Contains(got[:i], ap) {
				t.Fatalf("punch target %v from %v", ap, msg.Candidates)
			}
		}
	})
}

func FuzzManifestGet(f *testing.F) {
	hash := sha256.Sum256([]byte("envelope"))
	r := &request{hash: hash, missing: allManifestChunks}
	f.Add(r.getBody())
	f.Add(append(hash[:], 0))
	f.Add(append(hash[:], 0xff))
	f.Add(hash[:])
	f.Fuzz(func(t *testing.T, body []byte) {
		h, missing, ok := parseManifestGet(body)
		if !ok {
			return
		}
		if missing == 0 || missing&^allManifestChunks != 0 {
			t.Fatalf("accepted mask %08b", missing)
		}
		again := (&request{hash: h, missing: missing}).getBody()
		if !bytes.Equal(again, body) {
			t.Fatalf("get body %x encodes as %x", body, again)
		}
		raw := bytes.Repeat([]byte{1}, manifestChunkSize+10)
		sent := 0
		manifestDataChunks(raw, h, missing, func(chunk []byte) {
			if len(chunk) > ext.MaxBodySize {
				t.Fatalf("%d-byte chunk", len(chunk))
			}
			sent++
		})
		if sent > chunkCount(len(raw)) {
			t.Fatalf("%d chunks for %d bytes", sent, len(raw))
		}
	})
}

// FuzzManifestChunks feeds two arbitrary chunks into a request between the
// valid chunks of a two-chunk envelope. Whatever arrives, the reassembly
// stays within the envelope limit and returns only the requested bytes.
func FuzzManifestChunks(f *testing.F) {
	raw := bytes.Repeat([]byte("manifest"), (manifestChunkSize+100)/8)
	hash := sha256.Sum256(raw)
	var chunks [][]byte
	manifestDataChunks(raw, hash, allManifestChunks, func(c []byte) { chunks = append(chunks, c) })
	if len(chunks) != 2 {
		f.Fatalf("%d chunks", len(chunks))
	}
	short := chunks[1][:len(chunks[1])-1]
	huge := bytes.Clone(chunks[0][:manifestChunkHeader])
	binary.BigEndian.PutUint32(huge[sha256.Size:], uint32(manifest.MaxEnvelope)+1)
	f.Add(chunks[0], chunks[1])
	f.Add(chunks[1], chunks[0])
	f.Add(short, []byte{})
	f.Add(huge, chunks[0][:manifestChunkHeader])
	f.Fuzz(func(t *testing.T, a, b []byte) {
		now := time.Unix(1700000000, 0)
		r := newManifestRequest(offer{Serial: 2, Hash: hex.EncodeToString(hash[:])}, now)
		var done [][]byte
		for _, c := range [][]byte{a, chunks[0], b, chunks[1], chunks[0], chunks[1]} {
			if out := r.addChunk(now, c); out != nil {
				done = append(done, out)
			}
			if len(r.raw) > manifest.MaxEnvelope || r.raw != nil && r.missing&^chunkMask(len(r.raw)) != 0 {
				t.Fatalf("reassembly of %d bytes, mask %08b", len(r.raw), r.missing)
			}
		}
		// Only a chunk under the requested hash can hold up the valid ones;
		// the neighbor the request went to may do that to its own request.
		foreign := func(c []byte) bool { return len(c) < sha256.Size || !bytes.Equal(c[:sha256.Size], hash[:]) }
		if len(done) == 0 && foreign(a) && foreign(b) {
			t.Fatal("valid chunks did not complete the request")
		}
		for _, out := range done {
			if !bytes.Equal(out, raw) {
				t.Fatalf("returned %d bytes that are not the envelope", len(out))
			}
		}
		if r.addChunk(now.Add(manifestRequestTTL), chunks[0]) != nil {
			t.Fatal("chunk accepted after the deadline")
		}
	})
}
