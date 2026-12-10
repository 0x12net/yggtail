package keys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootIDAndKeyFile(t *testing.T) {
	key, err := GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	id := key.RootID()
	if raw, err := ParseRootID(id.String()); err != nil || raw != id || raw.Bytes() != key.ID() {
		t.Fatal("root ID roundtrip", err)
	}
	raw, err := json.Marshal([]RootID{id})
	if err != nil || string(raw) != `["`+id.String()+`"]` {
		t.Fatal("root ID JSON", err, string(raw))
	}
	var got []RootID
	if err := json.Unmarshal(raw, &got); err != nil || len(got) != 1 || got[0] != id {
		t.Fatal("root ID JSON decode", err)
	}
	for _, bad := range []string{"", strings.Repeat("z", 64), strings.ToUpper(id.String()), id.String()[1:]} {
		if _, err := ParseRootID(bad); err == nil {
			t.Fatalf("accepted invalid root ID %q", bad)
		}
		var root RootID
		if err := json.Unmarshal([]byte(`"`+bad+`"`), &root); err == nil {
			t.Fatalf("accepted invalid root ID JSON %q", bad)
		}
	}
	known, err := ParseRootID("2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7")
	if err != nil {
		t.Fatal(err)
	}
	if fp := RootFingerprint(known); fp != "fyoo-pp2p-vhup-5fjc-f3tt" {
		t.Fatalf("root fingerprint = %q", fp)
	}
	path := filepath.Join(t.TempDir(), "root.key")
	if err := SaveMLDSA65(path, key); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("root key mode", err)
	}
	loaded, err := LoadMLDSA65(path)
	if err != nil || loaded.RootID() != id {
		t.Fatal("root key roundtrip", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("legacy Ed25519 parser accepted root key")
	}
}
