package network

import "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"

const (
	parentContext = "yggtail-tree-parent-v1"
	childContext  = "yggtail-tree-child-v1"
	pathContext   = "yggtail-path-notify-v1"
)

// WithIdentity fixes the signature and address scheme for this router.
func WithIdentity(identity types.NodeIdentity) Option {
	return func(c *config) { c.identity = identity }
}

func (c *crypto) sign(context string, message []byte) signature {
	sig := c.identity.Sign(context, message)
	if c.identity.Suite().InlineKeySize() == 0 {
		return signature(sig)
	}
	return signature(string(c.identity.PublicBytes()) + string(sig))
}

func chopProof(out *signature, data *[]byte, suite types.IdentitySuite) bool {
	n := suite.InlineKeySize() + suite.SignatureSize()
	if len(*data) < n {
		return false
	}
	*out = signature((*data)[:n])
	*data = (*data)[n:]
	return true
}

func verifyProof(suite types.IdentitySuite, id publicKey, context string, message []byte, proof signature) bool {
	n := suite.InlineKeySize()
	if len(proof) != n+suite.SignatureSize() {
		return false
	}
	pub := id[:]
	if n != 0 {
		pub = []byte(proof[:n])
	}
	return suite.Verify(types.NodeID(id), pub, context, message, []byte(proof[n:]))
}

// IdentitySuite returns the public suite used by this router.
func (pc *PacketConn) IdentitySuite() types.IdentitySuite { return pc.core.crypto.identity.Suite() }

// portBreaksTie reports whether announcements that differ only in their port
// are ordered. Upstream nodes do not order them, so its suite must not either.
func (c *crypto) portBreaksTie() bool {
	return c.identity != nil && c.identity.Suite().InlineKeySize() != 0
}
