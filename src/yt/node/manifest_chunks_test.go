package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func chunksForTest(t *testing.T, raw []byte) (*request, [][]byte) {
	t.Helper()
	hash := sha256.Sum256(raw)
	r := newManifestRequest(offer{Serial: 1, Hash: hex.EncodeToString(hash[:])}, time.Now())
	if r == nil {
		t.Fatal("invalid request")
	}
	var chunks [][]byte
	manifestDataChunks(raw, hash, r.missing, func(chunk []byte) {
		if len(chunk) > ext.MaxBodySize {
			t.Fatal("chunk exceeds ext limit")
		}
		chunks = append(chunks, chunk)
	})
	return r, chunks
}

func TestManifestChunksLargestReordered(t *testing.T) {
	raw := make([]byte, manifest.MaxEnvelope)
	for i := range raw {
		raw[i] = byte(i / 53)
	}
	r, chunks := chunksForTest(t, raw)
	if len(chunks) != manifestMaxChunks || len(chunks) < 2 {
		t.Fatalf("chunk count %d", len(chunks))
	}
	now := r.expires.Add(-time.Second)
	if r.raw != nil {
		t.Fatal("allocated before first chunk")
	}
	// Last chunk first, then a duplicate, then remaining chunks in reverse.
	last := len(chunks) - 1
	if got := r.addChunk(now, chunks[last]); got != nil {
		t.Fatal("incomplete response accepted")
	}
	if len(r.raw) != len(raw) {
		t.Fatal("invalid reassembly allocation")
	}
	progress := r.retryAt
	if got := r.addChunk(now.Add(time.Millisecond), chunks[last]); got != nil || r.retryAt != progress {
		t.Fatal("duplicate changed progress")
	}
	wantMask := chunkMask(len(raw)) &^ uint8(1<<last)
	hash, mask, ok := parseManifestGet(r.getBody())
	if !ok || hash != r.hash || mask != wantMask {
		t.Fatal("retry did not request only missing chunks")
	}
	var missing [][]byte
	manifestDataChunks(raw, hash, mask, func(chunk []byte) { missing = append(missing, chunk) })
	if len(missing) != last {
		t.Fatal("sender did not honor selective request")
	}
	for i := last - 1; i >= 0; i-- {
		got := r.addChunk(now, missing[i])
		if i > 0 && got != nil {
			t.Fatal("accepted partial envelope")
		}
		if i == 0 && !bytes.Equal(got, raw) {
			t.Fatal("reassembly mismatch")
		}
	}
}

func TestManifestChunkRejections(t *testing.T) {
	raw := bytes.Repeat([]byte{9}, manifestChunkSize+1)
	r, chunks := chunksForTest(t, raw)
	now := r.expires.Add(-time.Second)
	for _, change := range []func([]byte) []byte{
		func(p []byte) []byte { return p[:manifestChunkHeader-1] },
		func(p []byte) []byte { p[0] ^= 1; return p },
		func(p []byte) []byte {
			binary.BigEndian.PutUint32(p[sha256.Size:], uint32(manifest.MaxEnvelope)+1)
			return p
		},
		func(p []byte) []byte { binary.BigEndian.PutUint32(p[sha256.Size:], 0); return p },
		func(p []byte) []byte { p[sha256.Size+4] = 255; return p },
		func(p []byte) []byte { return append(p, 0) },
		func(p []byte) []byte { return p[:len(p)-1] },
	} {
		if got := r.addChunk(now, change(bytes.Clone(chunks[0]))); got != nil || r.raw != nil {
			t.Fatal("malformed chunk allocated or accepted")
		}
	}
	if got := r.addChunk(r.expires, chunks[0]); got != nil || r.raw != nil {
		t.Fatal("expired request allocated")
	}
	if got := r.addChunk(now, chunks[0]); got != nil {
		t.Fatal("partial accepted")
	}
	old := bytes.Clone(r.raw)
	bad := bytes.Clone(chunks[0])
	binary.BigEndian.PutUint32(bad[sha256.Size:], uint32(len(raw)+1))
	if got := r.addChunk(now, bad); got != nil || !bytes.Equal(r.raw, old) {
		t.Fatal("inconsistent length modified buffer")
	}
	if got := r.addChunk(r.expires, chunks[1]); got != nil {
		t.Fatal("expired final chunk accepted")
	}
}

func TestManifestChunksHashMismatch(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, manifestChunkSize+1)
	r, chunks := chunksForTest(t, raw)
	now := r.expires.Add(-time.Second)
	bad := bytes.Clone(chunks[0])
	bad[manifestChunkHeader] ^= 1
	if r.addChunk(now, bad) != nil || r.addChunk(now, chunks[1]) != nil {
		t.Fatal("hash mismatch accepted")
	}
	if r.raw != nil || r.missing != allManifestChunks || r.retryAt != now {
		t.Fatal("hash mismatch did not discard reassembly")
	}
	if r.addChunk(now, chunks[0]) != nil || !bytes.Equal(r.addChunk(now, chunks[1]), raw) {
		t.Fatal("fresh valid retry failed")
	}
}

func TestManifestGetValidation(t *testing.T) {
	r, _ := chunksForTest(t, []byte("data"))
	body := r.getBody()
	if hash, mask, ok := parseManifestGet(body); !ok || hash != r.hash || mask != allManifestChunks {
		t.Fatal("valid Get rejected")
	}
	for _, bad := range [][]byte{nil, body[:len(body)-1], append(bytes.Clone(body), 0)} {
		if _, _, ok := parseManifestGet(bad); ok {
			t.Fatal("bad Get length")
		}
	}
	for _, mask := range []uint8{0, allManifestChunks + 1, 255} {
		bad := bytes.Clone(body)
		bad[sha256.Size] = mask
		if _, _, ok := parseManifestGet(bad); ok {
			t.Fatalf("bad mask %#x accepted", mask)
		}
	}
	var sends int
	manifestDataChunks(make([]byte, manifest.MaxEnvelope+1), r.hash, allManifestChunks, func([]byte) { sends++ })
	if sends != 0 {
		t.Fatal("oversized envelope was sent")
	}
}

func TestManifestChunksOnlySolicitedNeighbor(t *testing.T) {
	raw := bytes.Repeat([]byte{3}, manifestChunkSize+1)
	r, chunks := chunksForTest(t, raw)
	n := &runtimeNode{requests: map[string]*request{"owner": r}}
	now := r.expires.Add(-time.Second)
	if n.takeManifestChunk("stranger", now, chunks[0]) != nil || r.raw != nil || len(n.requests) != 1 {
		t.Fatal("unsolicited neighbor changed reassembly")
	}
	if n.takeManifestChunk("owner", now, chunks[0]) != nil {
		t.Fatal("partial response accepted")
	}
	if n.takeManifestChunk("stranger", now, chunks[1]) != nil || r.missing == 0 {
		t.Fatal("wrong neighbor completed reassembly")
	}
	if got := n.takeManifestChunk("owner", now, chunks[1]); !bytes.Equal(got, raw) || len(n.requests) != 0 {
		t.Fatal("solicited response not consumed")
	}
	if n.takeManifestChunk("owner", now, chunks[0]) != nil || len(n.requests) != 0 {
		t.Fatal("replayed completed request recreated state")
	}
	expired, _ := chunksForTest(t, raw)
	n.requests["owner"] = expired
	if n.takeManifestChunk("owner", expired.expires, chunks[0]) != nil || len(n.requests) != 0 {
		t.Fatal("expired response kept request state")
	}
}
