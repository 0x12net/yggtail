package invite

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
	"golang.org/x/crypto/chacha20poly1305"
)

// The invite file is split for fuzzing at the key derivation: the outer file
// (parseFile) and the decrypted payload (parsePayload) are fuzzed on their
// own, so no input pays for an scrypt run.

func FuzzInviteFile(f *testing.F) {
	ok, err := json.Marshal(file{V: Version, KDF: kdf{"scrypt", log2N, 8, 1}, Salt: make([]byte, saltLen),
		Nonce: make([]byte, chacha20poly1305.NonceSizeX), CT: make([]byte, 64)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ok)
	f.Add(append(ok, '\n'))
	f.Add(bytes.Replace(ok, []byte(`"log2n":16`), []byte(`"log2n":30`), 1))
	f.Add(bytes.Replace(ok, []byte(`"v":3`), []byte(`"v":3,"x":1`), 1))
	f.Add(append(bytes.Clone(ok), ok...))
	f.Add([]byte(`{"v":3,"kdf":{"alg":"scrypt","log2n":16,"r":8,"p":1},"salt":null,"nonce":null,"ct":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := parseFile(data)
		if err != nil {
			return
		}
		k := got.KDF
		if len(data) > MaxFile || got.V != Version || k.Alg != "scrypt" || k.Log2N < 15 || k.Log2N > 16 || k.R != 8 || k.P != 1 {
			t.Fatalf("accepted file outside limits: %+v", got)
		}
		if len(got.Salt) != saltLen || len(got.Nonce) != chacha20poly1305.NonceSizeX || len(got.CT) < chacha20poly1305.Overhead || len(got.CT) > len(data) {
			t.Fatalf("accepted salt %d, nonce %d, ciphertext %d", len(got.Salt), len(got.Nonce), len(got.CT))
		}
	})
}

func FuzzInvitePayload(f *testing.F) {
	root, node := generateRoot(f), generate(f)
	i := Invite{V: Version, ID: "a1b2c3", Name: "laptop", RootKeys: []keys.RootID{root.RootID()},
		Bootstrap: []string{"quic://203.0.113.7:23235", "tls://vpn.example.org:443?key=" + node.IDHex()},
		Manifest:  signed(f, "a1b2c3", root, node), Key: hex.EncodeToString(node.Seed())}
	full, err := json.Marshal(i)
	if err != nil {
		f.Fatal(err)
	}
	i.Key = ""
	keyless, err := json.Marshal(i)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(full)
	f.Add(keyless)
	f.Add(bytes.Replace(keyless, []byte(`"name":"laptop"`), []byte(`"name":"laptop","name":"phone"`), 1))
	f.Add(bytes.Replace(keyless, []byte(`"v":3`), []byte(`"V":3,"v":3`), 1))
	f.Add([]byte(`{"v":3,"id":"a1b2c3","name":"x","root_keys":[],"bootstrap":null,"manifest":null}`))
	f.Fuzz(func(t *testing.T, plain []byte) {
		got, m, err := parsePayload(plain)
		if err != nil {
			if m != nil {
				t.Fatal("manifest returned with an error")
			}
			return
		}
		if got.V != Version || m == nil || m.Network.ID != got.ID || len(got.Bootstrap) > wirelimits.MaxBootstrap {
			t.Fatalf("accepted invite %+v", got)
		}
		if _, ok := NodeKey(m, got.Name); !ok {
			t.Fatalf("accepted invite for %q, not in its manifest", got.Name)
		}
		for _, u := range got.Bootstrap {
			if ValidateURI(u) != nil {
				t.Fatalf("accepted bootstrap URI %q", u)
			}
		}
		// An accepted payload survives its own encoding: Seal writes it so.
		again, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parsePayload(again); err != nil {
			t.Fatalf("re-encoded invite refused: %v", err)
		}
	})
}

func FuzzValidateURI(f *testing.F) {
	for _, s := range []string{"quic://203.0.113.7:23235", "tls://vpn.example.org:443", "tls://[2001:db8::1]:443?key=" + string(bytes.Repeat([]byte("ab"), 32)),
		"tls://h:1?key=", "quic://h:1#x", "quic://h:1/", "quic://h:1?", "ws://h:1", "quic://%zz:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if ValidateURI(raw) != nil {
			return
		}
		if len(raw) > wirelimits.MaxBootstrapURI {
			t.Fatalf("accepted %d-byte URI", len(raw))
		}
		if key := PinnedKey(raw); key != "" {
			if _, err := keys.ParseNodeID(key); err != nil {
				t.Fatalf("pinned key %q of %q", key, raw)
			}
		}
	})
}
