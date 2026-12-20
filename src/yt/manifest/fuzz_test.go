package manifest

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func payloadSeeds(f *testing.F) [][]byte {
	b, err := json.Marshal(sample())
	if err != nil {
		f.Fatal(err)
	}
	return [][]byte{b,
		bytes.Replace(b, []byte(`{"v":3,`), []byte(`{"v":3,"v":3,`), 1),
		bytes.Replace(b, []byte(`"network":{`), []byte(`"network":{"serial":99,`), 1),
		bytes.Replace(b, []byte(`"network":`), []byte(`"network":{"id":"ffffff","serial":99},"network":`), 1),
		bytes.Replace(b, []byte(`"root_keys":`), []byte(`"root_keys":[],"root_keys":`), 1),
		bytes.Replace(b, []byte(`"root_keys":`), []byte(`"Root_Keys":[],"root_keys":`), 1),
		bytes.Replace(b, []byte(`"nodes":[{`), []byte(`"nodes":[{"name":"x",`), 1),
		bytes.Replace(b, []byte(`"id":"a1b2c3"`), []byte(`"id":"a1b2c3","future":{"x":[1,2]}`), 1),
		bytes.Replace(b, []byte(`"serial":1`), []byte(`"serial":1.0`), 1),
		bytes.Replace(b, []byte(`"serial":1`), []byte(`"serial":18446744073709551616`), 1),
		[]byte(`{"v":3,"root_keys":null}`),
		[]byte(`[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]`),
	}
}

// FuzzManifestPayload parses a payload as Decode and Verify do after the
// envelope. An accepted manifest must be valid, read the same id, serial and
// root keys as Header, and survive its own encoding unchanged.
func FuzzManifestPayload(f *testing.F) {
	for _, s := range payloadSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		e := &Envelope{V: EnvelopeVersion, Payload: payload}
		h, herr := e.Header()
		m, _, err := e.Manifest()
		if err != nil {
			return
		}
		if len(payload) > MaxPayload {
			t.Fatalf("accepted %d-byte payload", len(payload))
		}
		if _, err := m.Validate(); err != nil {
			t.Fatalf("accepted invalid manifest: %v", err)
		}
		if herr != nil {
			t.Fatalf("manifest accepted, header refused: %v", herr)
		}
		if h.ID != m.Network.ID || h.Serial != m.Network.Serial || !slices.Equal(h.RootKeys, m.RootKeys) {
			t.Fatalf("header %+v, manifest id %q serial %d roots %v", h, m.Network.ID, m.Network.Serial, m.RootKeys)
		}
		again, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		m2, _, err := parsePayload(again, false)
		if err != nil {
			t.Fatalf("re-encoded manifest refused: %v", err)
		}
		if !reflect.DeepEqual(m, m2) {
			t.Fatalf("round trip changed the manifest:\n%+v\n%+v", m, m2)
		}
	})
}

// FuzzManifestSource parses the editable HJSON document an administrator
// signs. Whatever it accepts must parse again from its JSON encoding.
func FuzzManifestSource(f *testing.F) {
	for _, s := range payloadSeeds(f) {
		f.Add(s)
	}
	f.Add([]byte("# comment\n{\n  v: 3\n  network: {id: 31e450, base_domain: home.test, serial: 1}\n  root_keys: []\n  nodes: []\n  acl: []\n}\n"))
	f.Add([]byte("{v: 3, v: 3}"))
	f.Add([]byte("v: 3\nnetwork: {id: '''a1b2c3'''}"))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 4*MaxPayload {
			return
		}
		m, _, err := ParseSource(source)
		if err != nil {
			return
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parsePayload(raw, true); err != nil {
			t.Fatalf("accepted source does not parse again: %v", err)
		}
	})
}
