package network

import (
	"fmt"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	parentContext = "yggtail-tree-parent-v1"
	childContext  = "yggtail-tree-child-v1"
	pathContext   = "yggtail-path-notify-v1"
)

// WithIdentity fixes the signature and address scheme for this router.
func WithIdentity(identity types.NodeIdentity) Option {
	return func(c *config) { c.identity = identity }
}

// checkSigner signs once under each context of the router, so a key that
// cannot sign fails construction instead of sending empty proofs.
func checkSigner(identity types.NodeIdentity) error {
	for _, context := range []string{parentContext, childContext, pathContext} {
		if _, err := identity.Sign(context, nil); err != nil {
			return fmt.Errorf("identity cannot sign %s: %w", context, err)
		}
	}
	return nil
}

// sign signs under one of the fixed contexts that checkSigner tried at
// construction; the router has no error path for its announcements, so a
// later failure is a broken identity and panics.
func (c *crypto) sign(context string, message []byte) signature {
	sig, err := c.identity.Sign(context, message)
	if err != nil {
		panic(fmt.Sprintf("ironwood: sign %s: %v", context, err))
	}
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
