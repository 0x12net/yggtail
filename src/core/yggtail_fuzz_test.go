package core

// yggtail: fuzz target for the link handshake metadata (section 11, item 10).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// FuzzHandshakeMetadata decodes the metadata block a remote side sends
// first on a new link, under the Ed25519 suite (inline false) and the
// ML-DSA-65 suite with inline keys (inline true).
func FuzzHandshakeMetadata(f *testing.F) {
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	ed, err := types.NewEd25519Identity(sk)
	if err != nil {
		f.Fatal(err)
	}
	ml, err := keys.NewMLDSA65Identity(bytes.Repeat([]byte{4}, keys.MLDSA65SeedSize))
	if err != nil {
		f.Fatal(err)
	}
	mlID := ml.ID()
	nonce := bytes.Repeat([]byte{5}, linkNonceSize)
	seed := func(identity types.NodeIdentity, m version_metadata, inline bool) []byte {
		wire, err := m.encodeIdentity(identity, nil)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire, inline)
		return wire
	}
	base := version_getBaseMetadata()
	plain := base
	plain.publicKey = sk.Public().(ed25519.PublicKey)
	seed(ed, plain, false)
	plain.nonce, plain.minorVer = nonce, authProtocolVersionMinor
	wire := seed(ed, plain, false)
	f.Add(wire[:len(wire)-1], false)
	inline := base
	inline.minorVer, inline.publicKey, inline.nonce = mlDSAProtocolVersionMinor, ed25519.PublicKey(mlID[:]), nonce
	wire = seed(ml, inline, true)
	f.Add(wire, false)
	long := bytes.Clone(wire[:6])
	binary.BigEndian.PutUint16(long[4:], 0xffff)
	f.Add(long, true)
	f.Add([]byte("meta\x00\x00"), false)

	f.Fuzz(func(t *testing.T, wire []byte, inline bool) {
		var suite types.IdentitySuite = types.Ed25519Suite{}
		if inline {
			suite = ml.Suite()
		}
		r := bytes.NewReader(wire)
		var m version_metadata
		if err := m.decodeIdentity(r, nil, suite); err != nil {
			return
		}
		used := len(wire) - r.Len()
		if used < 6 || used != 6+int(binary.BigEndian.Uint16(wire[4:6])) {
			t.Fatalf("read %d bytes of a %d-byte block", used, 6+int(binary.BigEndian.Uint16(wire[4:6])))
		}
		if len(m.publicKey) != ed25519.PublicKeySize || len(m.nonce) != 0 && len(m.nonce) != linkNonceSize {
			t.Fatalf("key %d bytes, nonce %d bytes", len(m.publicKey), len(m.nonce))
		}
		if inline && (len(m.inlineKey) != suite.InlineKeySize() || len(m.nonce) != linkNonceSize) {
			t.Fatalf("inline key %d bytes, nonce %d bytes", len(m.inlineKey), len(m.nonce))
		}
		if !inline && m.inlineKey != nil {
			t.Fatal("inline key without the inline suite")
		}
		var again version_metadata
		if err := again.decodeIdentity(bytes.NewReader(wire[:used]), nil, suite); err != nil {
			t.Fatalf("accepted block refused on the second decode: %v", err)
		}
	})
}
