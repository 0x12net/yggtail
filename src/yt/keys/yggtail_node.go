package keys

import (
	"crypto/ed25519"
	"encoding/base32"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// NodeBytes adapts a SHA-256 node ID to upstream APIs that still use
// ed25519.PublicKey-shaped byte slices for routing addresses.
func (key *MLDSA65Identity) NodeBytes() ed25519.PublicKey {
	id := key.ID()
	return ed25519.PublicKey(id[:])
}

// ParseNodeBytes validates the textual ID before making the same adapter.
// The returned bytes are a routing ID and must not be used as a signing key.
func ParseNodeBytes(s string) (ed25519.PublicKey, error) {
	id, err := ParseNodeID(s)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(id[:]), nil
}

// NodeFingerprint formats the digest already contained in a node ID.
func NodeFingerprint(id types.NodeID) string {
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id[:]))
	return strings.Join([]string{s[:4], s[4:8], s[8:12], s[12:16], s[16:20]}, "-")
}
