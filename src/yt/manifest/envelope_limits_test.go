package manifest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

func TestMLDSAEnvelopeSerializedLimit(t *testing.T) {
	// Envelope v2 is introduced by task 16.8. This structural fixture proves
	// the exact transport cap ahead of the signature cutover.
	type v2Signature struct {
		Key string `json:"key"`
		Pub []byte `json:"pub"`
		Sig []byte `json:"sig"`
	}
	e := struct {
		V       int           `json:"v"`
		Payload []byte        `json:"payload"`
		Sigs    []v2Signature `json:"sigs"`
	}{V: 2, Payload: make([]byte, MaxPayload)}
	for range wirelimits.MaxSignatures {
		e.Sigs = append(e.Sigs, v2Signature{
			Key: strings.Repeat("a", 64),
			Pub: make([]byte, keys.MLDSA65PublicKeySize),
			Sig: make([]byte, keys.MLDSA65SignatureSize),
		})
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != MaxEnvelope || MaxEnvelope != 111517 {
		t.Fatalf("compact v2 envelope is %d bytes, limit %d", len(raw), MaxEnvelope)
	}
}

func TestEnvelopeLimitAndPayloadLimit(t *testing.T) {
	m := sample()
	raw, err := Sign(m, root(0))
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, bytes.Repeat([]byte(" "), MaxEnvelope-len(raw))...)
	if _, _, err := Verify(raw, m.RootKeys); err != nil {
		t.Fatal("maximum v2 envelope rejected", err)
	}
	if _, err := ParseEnvelope(append(raw, ' ')); err == nil {
		t.Fatal("oversized envelope accepted")
	}
	oversized, err := json.Marshal(Envelope{V: EnvelopeVersion, Payload: make([]byte, MaxPayload+1), Sigs: []Signature{{Key: root(0).IDHex(), Pub: root(0).PublicBytes(), Sig: []byte{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvelope(oversized); err == nil || !strings.Contains(err.Error(), "40 KiB") {
		t.Fatal("oversized payload accepted before signature verification", err)
	}
}
