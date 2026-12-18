package invite

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestInviteFileSerializedLimit(t *testing.T) {
	// The outer file must fit even with the largest future envelope and
	// worst-case JSON escaping of all eight bootstrap strings. Ampersands
	// escape as six JSON bytes. These synthetic URIs are size fixtures.
	i := Invite{V: Version, ID: "a1b2c3", Name: strings.Repeat("a", 63), Manifest: make([]byte, manifest.MaxEnvelope), Key: strings.Repeat("a", 64)}
	for range wirelimits.MaxSignatures {
		i.RootKeys = append(i.RootKeys, keys.RootID(strings.Repeat("a", 64)))
	}
	for range wirelimits.MaxBootstrap {
		i.Bootstrap = append(i.Bootstrap, strings.Repeat("&", wirelimits.MaxBootstrapURI))
	}
	plain, err := json.Marshal(i)
	if err != nil {
		t.Fatal(err)
	}
	f := file{V: Version, KDF: kdf{"scrypt", 16, 8, 1}, Salt: make([]byte, saltLen), Nonce: make([]byte, chacha20poly1305.NonceSizeX), CT: make([]byte, len(plain)+chacha20poly1305.Overhead)}
	outer, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(outer) + 1; got != MaxFile || MaxFile != 216723 {
		t.Fatalf("outer invite plus newline is %d bytes, limit %d", got, MaxFile)
	}
}

func TestInviteLargestEnvelopeRoundTrip(t *testing.T) {
	rootKeys := make([]*keys.MLDSA65Identity, wirelimits.MaxSignatures)
	roots := make([]keys.RootID, len(rootKeys))
	for j := range rootKeys {
		rootKeys[j] = generateRoot(t)
		roots[j] = rootKeys[j].RootID()
	}
	node := generate(t)
	name := strings.Repeat("a", 63)
	all := []string{"*"}
	m := &manifest.Manifest{
		V:        manifest.Version,
		Network:  manifest.Network{ID: "a1b2c3", BaseDomain: "test.lab", Serial: 1},
		RootKeys: roots, Nodes: []manifest.Node{{Name: name, Key: node.IDHex()}},
		ACL: []manifest.Rule{{From: all, To: all, Ports: all}},
	}
	// Exercise the complete transport cap with a valid eight-signature
	// envelope whose signed payload carries trailing JSON whitespace.
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, bytes.Repeat([]byte(" "), manifest.MaxPayload-len(body))...)
	raw, err := manifest.SignRootEnvelope(body, rootKeys...)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != manifest.MaxEnvelope {
		t.Fatalf("envelope is %d bytes, want %d", len(raw), manifest.MaxEnvelope)
	}
	hintPrefix := "tls://"
	hintSuffix := ":443?key=" + node.IDHex()
	hint := hintPrefix + strings.Repeat("a", wirelimits.MaxBootstrapURI-len(hintPrefix)-len(hintSuffix)) + hintSuffix
	i := Invite{V: Version, ID: m.Network.ID, Name: name, RootKeys: roots, Manifest: raw, Key: hex.EncodeToString(node.Seed())}
	for range wirelimits.MaxBootstrap {
		i.Bootstrap = append(i.Bootstrap, hint)
	}
	pass := []byte("correct horse")
	encoded, err := i.Seal(pass)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > MaxFile {
		t.Fatalf("oversized invite %d", len(encoded))
	}
	got, result, err := Open(encoded, pass)
	if err != nil || result.Nodes[0].Name != name || !bytes.Equal(got.Manifest, raw) {
		t.Fatal("maximum envelope round trip", err)
	}
}
