package types

import (
	"bytes"

	"filippo.io/edwards25519"
)

var identityPoint = edwards25519.NewIdentityPoint()

func IsPublicKeyValid[T ~[32]byte](key T) bool {
	// yggtail: upstream callers retain the Ed25519 validation API.
	return Ed25519Suite{}.ValidID(NodeID(key))
}

func validEd25519Point(key NodeID) bool {
	var point edwards25519.Point
	if _, err := point.SetBytes(key[:]); err != nil || !bytes.Equal(point.Bytes(), key[:]) {
		return false
	}
	if point.MultByCofactor(&point).Equal(identityPoint) == 1 {
		return false
	}
	return true
}
