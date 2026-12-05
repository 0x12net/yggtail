package invite

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEncryptedInvite(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 254
	i := Invite{V: 1, ID: "a1b2c3", RootKeys: []string{strings.Repeat("4a", 32)}, Key: hex.EncodeToString(seed)}
	pass := []byte("invite passphrase")
	raw, err := i.EncodeEncrypted(pass)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncrypted(raw) {
		t.Fatal("wrong URI scheme")
	}
	repeat, err := i.EncodeEncrypted(pass)
	if err != nil || repeat == raw {
		t.Fatal("salt/nonce reused")
	}
	decoded, err := DecodeEncrypted(raw, pass)
	if err != nil || decoded.Key != i.Key {
		t.Fatal("round trip", err)
	}
	if _, err = DecodeEncrypted(raw, []byte("wrong passphrase")); err == nil {
		t.Fatal("accepted incorrect passphrase")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, encryptedPrefix))
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{0, saltLen, saltLen + 24, len(sealed) - 1} {
		sealed[idx] ^= 1
		if _, err = DecodeEncrypted(encryptedPrefix+base64.RawURLEncoding.EncodeToString(sealed), pass); err == nil {
			t.Fatalf("accepted tampering at %d", idx)
		}
		sealed[idx] ^= 1
	}
	if _, err = DecodeEncrypted(encryptedPrefix+"AA", pass); err == nil {
		t.Fatal("accepted truncated invite")
	}
	if _, err = Decode(raw); err == nil {
		t.Fatal("decrypted without a passphrase")
	}
	plain, err := i.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err = Decode(plain)
	if err != nil || decoded.Key != i.Key {
		t.Fatal("unprotected round trip", err)
	}
}
