package manifest

import (
	"bytes"
	"encoding/json"
	"slices"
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
	padded := append(raw, bytes.Repeat([]byte(" "), MaxEnvelope+1-len(raw))...)
	if _, err := ParseEnvelope(padded); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatal("oversized envelope accepted", err)
	}
	oversized, err := json.Marshal(Envelope{V: EnvelopeVersion, Payload: make([]byte, MaxPayload+1), Sigs: []Signature{{Key: root(0).IDHex(), Pub: root(0).PublicBytes(), Sig: []byte{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvelope(oversized); err == nil || !strings.Contains(err.Error(), "40 KiB") {
		t.Fatal("oversized payload accepted before signature verification", err)
	}
}

// Audit finding S-14: a relay cannot change the stored bytes of an envelope.
// Anything but the compact encoding of well-formed entries is refused; an
// extra well-formed entry of an unknown signer is allowed (rotation).
func TestStrictEnvelope(t *testing.T) {
	m := sample()
	raw, err := Sign(m, root(0))
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	remarshal := func(alter func(*Envelope)) []byte {
		t.Helper()
		c := *e
		c.Sigs = slices.Clone(e.Sigs)
		alter(&c)
		b, err := json.Marshal(&c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// json.Marshal sorts map keys: payload, sigs, v.
	sorted, err := json.Marshal(map[string]any{"v": e.V, "payload": e.Payload, "sigs": e.Sigs})
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Index(string(raw), `"payload":"`) + len(`"payload":"`)
	for name, bad := range map[string][]byte{
		"trailing space":     append(bytes.Clone(raw), ' '),
		"trailing value":     append(bytes.Clone(raw), []byte(`{}`)...),
		"leading space":      append([]byte(" "), raw...),
		"unknown field":      bytes.Replace(raw, []byte(`{"v":2,`), []byte(`{"v":2,"x":"junk",`), 1),
		"case alias":         bytes.Replace(raw, []byte(`"payload"`), []byte(`"Payload"`), 1),
		"duplicate key":      bytes.Replace(raw, []byte(`{"v":2,`), []byte(`{"v":2,"v":2,`), 1),
		"base64 line break":  append(append(bytes.Clone(raw[:payload]), []byte(`\r\n`)...), raw[payload:]...),
		"reordered":          sorted,
		"short signature":    remarshal(func(c *Envelope) { c.Sigs[0].Sig = c.Sigs[0].Sig[:100] }),
		"missing pub":        remarshal(func(c *Envelope) { c.Sigs[0].Pub = nil }),
		"upper-case ID":      remarshal(func(c *Envelope) { c.Sigs[0].Key = strings.ToUpper(c.Sigs[0].Key) }),
		"repeated ID":        remarshal(func(c *Envelope) { c.Sigs = append(c.Sigs, c.Sigs[0]) }),
		"pub of another key": remarshal(func(c *Envelope) { c.Sigs[0].Pub = root(5).PublicBytes() }),
	} {
		if _, err := ParseEnvelope(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Sign(m, root(0), root(0)); err == nil {
		t.Fatal("signed twice with one key")
	}
	junk := Signature{Key: root(5).IDHex(), Pub: root(5).PublicBytes(), Sig: make([]byte, keys.MLDSA65SignatureSize)}
	extra := remarshal(func(c *Envelope) { c.Sigs = append(c.Sigs, junk) })
	if _, _, err := Verify(extra, m.RootKeys); err != nil {
		t.Fatal("unknown signer entry refused:", err)
	}
}

// Audit finding S-14: a repeated key anywhere in the payload is refused by
// both Header and the full parse, so they cannot read different values.
func TestPayloadDuplicateKeys(t *testing.T) {
	m := sample()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for name, payload := range map[string][]byte{
		"top":      bytes.Replace(b, []byte(`{"v":3,`), []byte(`{"v":3,"v":3,`), 1),
		"nested":   bytes.Replace(b, []byte(`"network":{`), []byte(`"network":{"serial":99,`), 1),
		"object":   bytes.Replace(b, []byte(`"network":`), []byte(`"network":{"id":"ffffff","serial":99},"network":`), 1),
		"in array": bytes.Replace(b, []byte(`"nodes":[{`), []byte(`"nodes":[{"name":"x",`), 1),
	} {
		if bytes.Equal(payload, b) {
			t.Fatalf("%s: fixture did not apply", name)
		}
		raw, err := SignRootEnvelope(payload, root(0))
		if err != nil {
			t.Fatal(err)
		}
		e, err := ParseEnvelope(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Header(); err == nil {
			t.Errorf("%s: Header accepted a duplicate key", name)
		}
		if _, _, err := e.Manifest(); err == nil {
			t.Errorf("%s: Manifest accepted a duplicate key", name)
		}
	}
	if err := uniqueKeys([]byte(`{"a":[{"a":1},{"a":2}],"b":{"a":{}},"c":[[{"x":1}],{"x":2}]}`)); err != nil {
		t.Fatal("same key in sibling objects refused:", err)
	}
}

// FuzzHeaderMatchesManifest checks that the pre-signature Header and the full
// parse read the same id, serial and root keys whenever both succeed.
func FuzzHeaderMatchesManifest(f *testing.F) {
	b, err := json.Marshal(sample())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Add(bytes.Replace(b, []byte(`"network":`), []byte(`"NETWORK":{"id":"ffffff","serial":99},"network":`), 1))
	f.Add(bytes.Replace(b, []byte(`{"v":3,`), []byte(`{"v":3,"root_keys":[],`), 1))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > MaxPayload {
			return
		}
		e := &Envelope{V: EnvelopeVersion, Payload: payload}
		h, herr := e.Header()
		m, _, merr := e.Manifest()
		if herr != nil || merr != nil {
			return
		}
		if h.ID != m.Network.ID || h.Serial != m.Network.Serial || !slices.Equal(h.RootKeys, m.RootKeys) {
			t.Fatalf("header %+v, manifest id %q serial %d roots %v", h, m.Network.ID, m.Network.Serial, m.RootKeys)
		}
	})
}
