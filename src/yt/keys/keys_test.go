package keys

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFingerprintAndPEM(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	pub := priv.Public().(ed25519.PublicKey)
	if fp := Fingerprint(pub); fp != "copd-sqhg-jnkj-c4ra-rdm2" {
		t.Fatalf("fingerprint = %q", fp)
	}
	path := filepath.Join(t.TempDir(), "node.key")
	if err := Save(path, priv); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || !bytes.Equal(got, priv) {
		t.Fatalf("load = %x, %v", got, err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	s := PublicHex(priv)
	if s != hex.EncodeToString(pub) {
		t.Fatal(s)
	}
	if _, err := ParsePublic(strings.ToUpper(s)); err == nil {
		t.Fatal("accepted uppercase")
	}
	for _, s := range []string{"", Fingerprint(pub), strings.Repeat("x", 64)} {
		if _, err := ParsePublic(s); err == nil {
			t.Fatal(s)
		}
	}
}
