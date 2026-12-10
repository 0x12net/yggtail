package network

import (
	"crypto/ed25519"
	"testing"
)

func TestSign(t *testing.T) {
	var c crypto
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := c.initIdentity(priv, nil); err != nil {
		t.Fatal(err)
	}
	msg := []byte("this is a test")
	_ = c.sign(pathContext, msg)
}

func TestVerify(t *testing.T) {
	var c crypto
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := c.initIdentity(priv, nil); err != nil {
		t.Fatal(err)
	}
	msg := []byte("this is a test")
	sig := c.sign(pathContext, msg)
	if !verifyProof(c.identity.Suite(), c.publicKey, pathContext, msg, sig) {
		panic("verification failed")
	}
}

func BenchmarkSign(b *testing.B) {
	var c crypto
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := c.initIdentity(priv, nil); err != nil {
		b.Fatal(err)
	}
	msg := []byte("this is a test")
	for idx := 0; idx < b.N; idx++ {
		_ = c.sign(pathContext, msg)
	}
}

func BenchmarkVerify(b *testing.B) {
	var c crypto
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := c.initIdentity(priv, nil); err != nil {
		b.Fatal(err)
	}
	msg := []byte("this is a test")
	sig := c.sign(pathContext, msg)
	for idx := 0; idx < b.N; idx++ {
		if !verifyProof(c.identity.Suite(), c.publicKey, pathContext, msg, sig) {
			panic("verification failed")
		}
	}
}
