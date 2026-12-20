package network

// yggtail: use the identity suite selected at construction.

import (
	"crypto/ed25519"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const publicKeySize = ed25519.PublicKeySize

type publicKey [publicKeySize]byte
type signature string

type crypto struct {
	identity   types.NodeIdentity
	privateKey ed25519.PrivateKey
	publicKey  publicKey
}

func (key publicKey) equal(comparedKey publicKey) bool {
	return key == comparedKey
}

func (key publicKey) less(comparedKey publicKey) bool {
	for idx := range key {
		switch {
		case key[idx] < comparedKey[idx]:
			return true
		case key[idx] > comparedKey[idx]:
			return false
		}
	}
	return false
}

func (key publicKey) addr() types.Addr {
	return types.Addr(key[:])
}

func (c *crypto) initIdentity(secret ed25519.PrivateKey, identity types.NodeIdentity) error {
	if identity == nil {
		var err error
		identity, err = types.NewEd25519Identity(secret)
		if err != nil {
			return err
		}
	}
	if err := checkSigner(identity); err != nil { // yggtail: refuse an identity that cannot sign.
		return err
	}
	c.identity = identity
	c.privateKey = append(ed25519.PrivateKey(nil), secret...)
	id, ok := identity.Suite().ID(identity.PublicBytes())
	c.publicKey = publicKey(id)
	if !ok {
		return types.ErrBadKey
	}
	return nil
}

func (key publicKey) toEd() ed25519.PublicKey {
	k := key
	return k[:]
}
