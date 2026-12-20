package types

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
)

// NodeID is the fixed-width routing address derived by an identity suite.
type NodeID [32]byte

// IdentitySuite defines the public operations and the fixed wire sizes.
// InlineKeySize is zero when the ID is the public key.
type IdentitySuite interface {
	ID(public []byte) (NodeID, bool)
	CertificateID(crypto.PublicKey) (NodeID, bool)
	ValidID(NodeID) bool
	InlineKeySize() int
	SignatureSize() int
	Verify(id NodeID, public []byte, context string, message, signature []byte) bool
}

// NodeIdentity signs the proofs of one node. Sign returns an error, never
// an empty signature, when the key cannot sign (such as a context the suite
// does not accept).
type NodeIdentity interface {
	Suite() IdentitySuite
	PublicBytes() []byte
	Sign(context string, message []byte) ([]byte, error)
}

// Ed25519Suite preserves upstream's exact signature preimages. Its callers
// supply the original domain separation, where the upstream protocol has one.
type Ed25519Suite struct{}

func (Ed25519Suite) InlineKeySize() int     { return 0 }
func (Ed25519Suite) SignatureSize() int     { return ed25519.SignatureSize }
func (Ed25519Suite) ValidID(id NodeID) bool { return validEd25519Point(id) }
func (suite Ed25519Suite) ID(public []byte) (NodeID, bool) {
	if len(public) != ed25519.PublicKeySize {
		return NodeID{}, false
	}
	id := NodeID(public)
	return id, suite.ValidID(id)
}
func (suite Ed25519Suite) Verify(id NodeID, public []byte, _ string, message, signature []byte) bool {
	return bytes.Equal(id[:], public) && suite.ValidID(id) && ed25519.Verify(public, message, signature)
}

type Ed25519Identity struct{ secret ed25519.PrivateKey }

func NewEd25519Identity(secret ed25519.PrivateKey) (*Ed25519Identity, error) {
	if len(secret) != ed25519.PrivateKeySize {
		return nil, ErrBadKey
	}
	identity := &Ed25519Identity{bytes.Clone(secret)}
	if _, ok := identity.Suite().ID(identity.PublicBytes()); !ok {
		return nil, ErrBadKey
	}
	return identity, nil
}
func (*Ed25519Identity) Suite() IdentitySuite    { return Ed25519Suite{} }
func (key *Ed25519Identity) PublicBytes() []byte { return key.secret.Public().(ed25519.PublicKey) }
func (key *Ed25519Identity) Sign(_ string, message []byte) ([]byte, error) {
	return ed25519.Sign(key.secret, message), nil
}

func (s Ed25519Suite) CertificateID(public crypto.PublicKey) (NodeID, bool) {
	key, ok := public.(ed25519.PublicKey)
	if !ok {
		return NodeID{}, false
	}
	return s.ID(key)
}
