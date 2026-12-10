package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func TestRootEnvelopeRejectsAlteredFields(t *testing.T) {
	m := sample()
	raw, err := Sign(m, root(0))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name  string
		alter func(*Envelope)
	}{
		{"key", func(e *Envelope) { e.Sigs[0].Key = root(3).RootID().String() }},
		{"pub", func(e *Envelope) { e.Sigs[0].Pub[0] ^= 1 }},
		{"sig", func(e *Envelope) { e.Sigs[0].Sig[0] ^= 1 }},
		{"payload", func(e *Envelope) { e.Payload[0] ^= 1 }},
		{"context", func(e *Envelope) { e.Sigs[0].Sig = root(0).Sign("yggtail-endpoint-v2", e.Payload) }},
	} {
		t.Run(entry.name, func(t *testing.T) {
			e, err := ParseManifestEnvelope(raw)
			if err != nil {
				t.Fatal(err)
			}
			entry.alter(e)
			data, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := Verify(data, m.RootKeys); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("altered field: %v", err)
			}
		})
	}
}

func TestUntrustedRootSignersSkipped(t *testing.T) {
	m := sample()
	raw, err := Sign(m, root(3))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseManifestEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The claimed ID still matches the supplied public key, but the
	// signature is invalid. Untrusted IDs are not signature-checked.
	clear(e.Sigs[0].Sig)
	if _, err := e.RootSigners(m.RootKeys); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("untrusted signature was checked: %v", err)
	}
	if _, err := e.RootSigners([]keys.RootID{root(3).RootID()}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("trusted bad signature accepted: %v", err)
	}
	valid, err := Sign(m, root(0))
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := ParseManifestEnvelope(valid)
	if err != nil {
		t.Fatal(err)
	}
	e.Sigs = append(e.Sigs, trusted.Sigs...)
	if got, err := e.RootSigners(m.RootKeys); err != nil || len(got) != 1 || got[0] != m.RootKeys[0] {
		t.Fatalf("unknown entry interfered with trusted signature: %v %v", got, err)
	}
}

func TestRootManifestVersionCutover(t *testing.T) {
	m := sample()
	old := *m
	old.V = 0
	old.RootKeys = []keys.RootID{keys.RootID(keys.PublicHex(priv(0)))}
	payload, err := json.Marshal(&old)
	if err != nil {
		t.Fatal(err)
	}
	payload = bytes.Replace(payload, []byte(`"v":0,`), nil, 1)
	if _, _, err := ParseSource(payload); err == nil {
		t.Fatal("old editable source accepted as root IDs")
	}
	oldSigned, err := json.Marshal(Envelope{V: 1, Payload: payload, Sigs: []Signature{{Key: keys.PublicHex(priv(0)), Sig: ed25519.Sign(priv(0), append([]byte("yggtail-manifest-v1\x00"), payload...))}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(oldSigned, old.RootKeys); err == nil {
		t.Fatal("old Ed25519 manifest envelope accepted")
	}
	if _, _, err := Decode(oldSigned); err == nil {
		t.Fatal("legacy envelope decoded as root manifest")
	}
	newSigOldPayload, err := SignRootEnvelope(payload, root(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(newSigOldPayload, m.RootKeys); err == nil {
		t.Fatal("legacy payload accepted inside v2 envelope")
	}
	// A valid root signature over a prior node-key manifest version must
	// not reinterpret old Ed25519 node public keys as hash IDs.
	old.V = 2
	old.RootKeys = m.RootKeys
	payload, err = json.Marshal(&old)
	if err != nil {
		t.Fatal(err)
	}
	oldNodes, err := SignRootEnvelope(payload, root(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(oldNodes, m.RootKeys); err == nil {
		t.Fatal("legacy node manifest accepted")
	}

	// Node records now share the v2 ML-DSA envelope, separated by context.
	ep, err := SignEnvelope("yggtail-endpoint-v2", []byte("record"), node(1))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEnvelope(ep)
	if err != nil || e.V != EnvelopeVersion || len(e.Sigs[0].Pub) != keys.MLDSA65PublicKeySize {
		t.Fatal("node envelope rejected", err)
	}
	if _, err := e.Signers("yggtail-endpoint-v2", []string{node(1).IDHex()}); err != nil {
		t.Fatal("endpoint signature invalid", err)
	}
	if _, err := e.Signers(ManifestContext, []string{node(1).IDHex()}); err == nil {
		t.Fatal("endpoint accepted in manifest context")
	}
}

func TestMaximumRootManifest(t *testing.T) {
	m := &Manifest{V: Version, Network: Network{ID: "a1b2c3", BaseDomain: "test.lab", Serial: 42}, ACL: []Rule{}}
	var roots []*keys.MLDSA65Identity
	for n := range 8 {
		r := root(byte(n))
		roots = append(roots, r)
		m.RootKeys = append(m.RootKeys, r.RootID())
	}
	for n := range 250 {
		m.Nodes = append(m.Nodes, Node{Name: fmt.Sprintf("node-%03d", n), Key: node(byte(n)).IDHex()})
	}
	if _, err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > MaxPayload {
		t.Fatalf("250 nodes and 8 roots exceed payload size: %d", len(body))
	}
	body = append(body, bytes.Repeat([]byte(" "), MaxPayload-len(body))...)
	raw, err := SignRootEnvelope(body, roots...)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != MaxEnvelope {
		t.Fatalf("envelope length = %d, want %d", len(raw), MaxEnvelope)
	}
	e, err := ParseManifestEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.RootSigners(m.RootKeys); err != nil || len(got) != 8 {
		t.Fatalf("signers %v %v", got, err)
	}
	if got, _, err := VerifyLocal(raw); err != nil || len(got.Nodes) != 250 || len(got.RootKeys) != 8 {
		t.Fatalf("maximum manifest: %v", err)
	}
}

func FuzzParseManifestEnvelope(f *testing.F) {
	m := sample()
	raw, err := Sign(m, root(0))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte(`{"v":2,"payload":"", "sigs":[]}`))
	f.Add([]byte(strings.Repeat(" ", MaxEnvelope+1)))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := ParseManifestEnvelope(data)
		if err != nil {
			return
		}
		if e.V != EnvelopeVersion || len(e.Payload) > MaxPayload || len(e.Sigs) < 1 || len(e.Sigs) > 8 || len(data) > MaxEnvelope {
			t.Fatal("accepted envelope outside limits")
		}
		_, _ = e.Header()
	})
}
