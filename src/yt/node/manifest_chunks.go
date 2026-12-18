package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

const (
	manifestChunkSize   = 40 * 1024
	manifestChunkHeader = sha256.Size + 4 + 1
	manifestGetSize     = sha256.Size + 1
	manifestMaxChunks   = (manifest.MaxEnvelope + manifestChunkSize - 1) / manifestChunkSize
	allManifestChunks   = uint8(1<<manifestMaxChunks - 1)
	manifestRequestTTL  = 10 * time.Second
	manifestRetryDelay  = 2 * time.Second
	failedRetention     = 10 * time.Minute
)

func chunkCount(total int) int {
	return (total + manifestChunkSize - 1) / manifestChunkSize
}

func chunkMask(total int) uint8 {
	return uint8(1<<chunkCount(total) - 1)
}

func offerHash(o offer) (hash [sha256.Size]byte, ok bool) {
	if len(o.Hash) != hex.EncodedLen(len(hash)) {
		return hash, false
	}
	n, err := hex.Decode(hash[:], []byte(o.Hash))
	return hash, err == nil && n == len(hash)
}

// request owns one bounded reassembly, indexed by the authenticated neighbor
// that advertised this exact hash. Retrying missing chunks preserves its
// original expiration. No buffer is allocated before a valid solicited chunk.
type request struct {
	offer
	hash    [sha256.Size]byte
	expires time.Time
	retryAt time.Time
	raw     []byte
	missing uint8
}

func newManifestRequest(o offer, now time.Time) *request {
	hash, ok := offerHash(o)
	if !ok {
		return nil
	}
	return &request{offer: o, hash: hash, expires: now.Add(manifestRequestTTL),
		retryAt: now.Add(manifestRetryDelay), missing: allManifestChunks}
}

func (r *request) getBody() []byte {
	body := make([]byte, manifestGetSize)
	copy(body, r.hash[:])
	body[sha256.Size] = r.missing
	return body
}

func parseManifestGet(body []byte) (hash [sha256.Size]byte, missing uint8, ok bool) {
	if len(body) != manifestGetSize {
		return hash, 0, false
	}
	missing = body[sha256.Size]
	if missing == 0 || missing&^allManifestChunks != 0 {
		return hash, 0, false
	}
	copy(hash[:], body[:sha256.Size])
	return hash, missing, true
}

// manifestDataChunks emits requested pieces of the exact current envelope.
// Each chunk is a complete ext body with bounded, self-describing framing.
func manifestDataChunks(raw []byte, hash [sha256.Size]byte, missing uint8, send func([]byte)) {
	if len(raw) == 0 || len(raw) > manifest.MaxEnvelope {
		return
	}
	for index := range chunkCount(len(raw)) {
		if missing&(1<<index) == 0 {
			continue
		}
		start := index * manifestChunkSize
		end := min(start+manifestChunkSize, len(raw))
		body := make([]byte, manifestChunkHeader, manifestChunkHeader+end-start)
		copy(body, hash[:])
		binary.BigEndian.PutUint32(body[sha256.Size:], uint32(len(raw)))
		body[sha256.Size+4] = uint8(index)
		send(append(body, raw[start:end]...))
	}
}

// addChunk accepts out-of-order pieces only until the fixed request deadline.
// Invalid lengths, another hash and duplicates do not change the request.
// A complete hash mismatch is discarded; the next retry requests all pieces.
func (r *request) addChunk(now time.Time, body []byte) []byte {
	if !now.Before(r.expires) || len(body) < manifestChunkHeader ||
		len(body) > ext.MaxBodySize || [sha256.Size]byte(body[:sha256.Size]) != r.hash {
		return nil
	}
	total := binary.BigEndian.Uint32(body[sha256.Size:])
	index := int(body[sha256.Size+4])
	if total == 0 || total > uint32(manifest.MaxEnvelope) {
		return nil
	}
	length := int(total)
	if index >= chunkCount(length) || len(body)-manifestChunkHeader != min(manifestChunkSize, length-index*manifestChunkSize) {
		return nil
	}
	if r.raw == nil {
		r.raw = make([]byte, length)
		r.missing = chunkMask(length)
	} else if len(r.raw) != length {
		return nil
	}
	bit := uint8(1 << index)
	if r.missing&bit == 0 {
		return nil
	}
	copy(r.raw[index*manifestChunkSize:], body[manifestChunkHeader:])
	r.missing &^= bit
	r.retryAt = now.Add(manifestRetryDelay)
	if r.missing != 0 {
		return nil
	}
	raw := r.raw
	r.raw = nil
	r.missing = allManifestChunks
	if sha256.Sum256(raw) != r.hash {
		r.retryAt = now
		return nil
	}
	return raw
}

// takeManifestChunk consults the solicitation before examining any chunk
// fields. A completed reassembly consumes the request exactly once.
func (n *runtimeNode) takeManifestChunk(key string, now time.Time, data []byte) []byte {
	r := n.requests[key]
	if r == nil {
		return nil
	}
	if !now.Before(r.expires) {
		n.requestFailed(key, now)
		return nil
	}
	raw := r.addChunk(now, data)
	if raw != nil {
		delete(n.requests, key)
	}
	return raw
}

func (n *runtimeNode) sendManifestChunks(to ed25519.PublicKey, body []byte) {
	hash, missing, ok := parseManifestGet(body)
	if !ok {
		return
	}
	v := n.view.Load()
	if v.serial == 0 {
		return
	}
	if expected, valid := offerHash(offer{Hash: v.hash}); !valid || expected != hash {
		// The manifest may have changed since the offer. Announce the
		// current hash rather than transferring an unrequested envelope.
		n.sendHave(to)
		return
	}
	manifestDataChunks(v.raw, hash, missing, func(chunk []byte) {
		_ = n.core.SendExt(to, ext.ManifestData, chunk)
	})
}

// requestFailed ends the request to key without an accepted manifest and
// remembers when, so that the other neighbors get their turn.
func (n *runtimeNode) requestFailed(key string, now time.Time) {
	delete(n.requests, key)
	if n.failed == nil {
		n.failed = map[string]time.Time{}
	}
	n.failed[key] = now
}

// mayRequest takes turns between the neighbors that offer one serial and
// hash: the one whose last failure is oldest goes first. Otherwise a neighbor
// that repeats an honest offer could hold its only request forever and keep
// back, for example, its own removal. The failure counts for every serial and
// outlives the link, so neither other offers nor a reconnect reset it. A
// neighbor busy with another serial is not waited for.
func (n *runtimeNode) mayRequest(key string, o offer) bool {
	for other, oo := range n.offers {
		if other != key && oo == o && n.requests[other] == nil &&
			n.failed[other].Before(n.failed[key]) && !n.store.Rejected(oo.Hash) {
			return false
		}
	}
	return true
}

func (n *runtimeNode) requestFrom(key string, o offer, now time.Time) {
	if o.Serial <= n.view.Load().serial || n.store.Rejected(o.Hash) {
		return
	}
	if old := n.requests[key]; old != nil {
		if now.Before(old.expires) && old.Serial >= o.Serial {
			return
		}
		n.requestFailed(key, now) // expired or given up for a higher serial
	}
	// One request per serial and hash: a false offer for the next serial
	// (predictable, any member can make one) cannot delay a different offer,
	// and each neighbor still holds at most one reassembly.
	hash, _ := offerHash(o)
	for _, pending := range n.requests {
		if pending.Serial == o.Serial && pending.hash == hash && now.Before(pending.expires) {
			return
		}
	}
	if !n.mayRequest(key, o) {
		return
	}
	k, err := keys.ParseNodeBytes(key)
	r := newManifestRequest(o, now)
	if err != nil || r == nil || !n.allowExt(k, ext.ManifestData) {
		return
	}
	if err := n.core.SendExt(k, ext.ManifestGet, r.getBody()); err != nil {
		n.requestFailed(key, now)
		return
	}
	n.requests[key] = r
}

func (n *runtimeNode) retryRequests(now time.Time) {
	v := n.view.Load()
	for key, r := range n.requests {
		k, err := keys.ParseNodeBytes(key)
		if !n.peers[key] {
			n.requestFailed(key, now)
			continue
		}
		if err != nil || r.Serial <= v.serial || !n.allowExt(k, ext.ManifestData) {
			delete(n.requests, key)
			continue
		}
		if !now.Before(r.expires) {
			n.requestFailed(key, now)
			continue
		}
		if !now.Before(r.retryAt) {
			_ = n.core.SendExt(k, ext.ManifestGet, r.getBody())
			r.retryAt = now.Add(manifestRetryDelay)
		}
	}
	for key, o := range n.offers {
		n.requestFrom(key, o, now)
	}
}
