package network

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// The extra byte makes an accidental cast from a routing ID to a public key fail.
type hashSuite struct{}

func (hashSuite) InlineKeySize() int           { return 1 + ed25519.PublicKeySize }
func (hashSuite) SignatureSize() int           { return ed25519.SignatureSize }
func (hashSuite) ValidID(id types.NodeID) bool { return id != (types.NodeID{}) }
func (s hashSuite) ID(pub []byte) (types.NodeID, bool) {
	return sha256.Sum256(pub), len(pub) == s.InlineKeySize() && pub[0] == 1
}
func (s hashSuite) Verify(id types.NodeID, pub []byte, context string, msg, sig []byte) bool {
	got, ok := s.ID(pub)
	return ok && got == id && ed25519.VerifyWithOptions(pub[1:], msg, sig, &ed25519.Options{Context: context}) == nil
}

type hashIdentity struct{ secret ed25519.PrivateKey }

func (hashIdentity) Suite() types.IdentitySuite { return hashSuite{} }
func (s hashIdentity) PublicBytes() []byte {
	return append([]byte{1}, s.secret.Public().(ed25519.PublicKey)...)
}
func (s hashIdentity) Sign(context string, msg []byte) ([]byte, error) {
	return s.secret.Sign(nil, msg, &ed25519.Options{Context: context})
}

func TestHashIDsRouteAcrossRelay(t *testing.T) {
	nodes := make([]*PacketConn, 3)
	for i := range nodes {
		_, sk, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		pc, err := NewPacketConn(nil, WithIdentity(hashIdentity{sk}))
		if err != nil {
			t.Fatal(err)
		}
		if pc.PrivateKey() != nil {
			t.Fatal("raw router returned a legacy private key")
		}
		nodes[i] = pc
		t.Cleanup(func() { _ = pc.Close() })
	}
	for i := 1; i < len(nodes); i++ {
		left, right := nodes[i-1], nodes[i]
		a, b := net.Pipe()
		go func() { _ = left.HandleConn(ed25519.PublicKey(right.LocalAddr().(types.Addr)), a, 0) }()
		go func() { _ = right.HandleConn(ed25519.PublicKey(left.LocalAddr().(types.Addr)), b, 0) }()
	}
	for _, pair := range [][2]int{{0, 2}, {2, 0}} {
		src, dst := nodes[pair[0]], nodes[pair[1]]
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, err := src.WriteTo([]byte("relay"), dst.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_ = dst.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
			var buf [32]byte
			n, from, err := dst.ReadFrom(buf[:])
			if err == nil && bytes.Equal(buf[:n], []byte("relay")) && from.String() == src.LocalAddr().String() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no delivery %v: %v", pair, err)
			}
		}
	}
}

func (s hashSuite) CertificateID(key stdcrypto.PublicKey) (types.NodeID, bool) {
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return types.NodeID{}, false
	}
	return s.ID(append([]byte{1}, pub...))
}

// brokenIdentity cannot sign, like an ML-DSA key asked for an oversized context.
type brokenIdentity struct{ hashIdentity }

func (brokenIdentity) Sign(string, []byte) ([]byte, error) { return nil, errors.New("cannot sign") }

func TestIdentityThatCannotSignRefused(t *testing.T) {
	_, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if pc, err := NewPacketConn(nil, WithIdentity(brokenIdentity{hashIdentity{sk}})); err == nil {
		_ = pc.Close()
		t.Fatal("router accepted an identity that cannot sign")
	}
}
