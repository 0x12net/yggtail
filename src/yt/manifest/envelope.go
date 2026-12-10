package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

const ManifestContext = "yggtail-manifest-v1"
const MaxEnvelope = 60 * 1024

var ErrUnknownSigner = errors.New("manifest has no valid signature from a trusted root")
var ErrBadSignature = errors.New("invalid signature")

type Signature struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}
type Envelope struct {
	V       int         `json:"v"`
	Payload []byte      `json:"payload"`
	Sigs    []Signature `json:"sigs"`
}

func message(context string, payload []byte) []byte {
	b := make([]byte, 0, len(context)+1+len(payload))
	b = append(b, context...)
	b = append(b, 0)
	return append(b, payload...)
}
func SignEnvelope(context string, payload []byte, privateKeys ...ed25519.PrivateKey) ([]byte, error) {
	if len(privateKeys) < 1 || len(privateKeys) > 8 {
		return nil, errors.New("expected 1 to 8 signing keys")
	}
	e := Envelope{V: 1, Payload: payload}
	msg := message(context, payload)
	for _, k := range privateKeys {
		if len(k) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid signing key")
		}
		e.Sigs = append(e.Sigs, Signature{Key: keys.PublicHex(k), Sig: ed25519.Sign(k, msg)})
	}
	return json.Marshal(e)
}

func Sign(m *Manifest, privateKeys ...ed25519.PrivateKey) ([]byte, error) {
	if _, err := m.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxPayload {
		return nil, errors.New("manifest payload exceeds 40 KiB")
	}
	return SignEnvelope(ManifestContext, b, privateKeys...)
}
func ParseEnvelope(raw []byte) (*Envelope, error) {
	if len(raw) > MaxEnvelope {
		return nil, errors.New("envelope exceeds 60 KiB")
	}
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	if e.V != 1 || e.Payload == nil || len(e.Sigs) < 1 || len(e.Sigs) > 8 {
		return nil, errors.New("invalid envelope version, payload, or signature count")
	}
	return &e, nil
}

// Signers verifies the original payload bytes and returns the trusted keys that signed it.
func (e *Envelope) Signers(context string, roots []string) ([]string, error) {
	trusted := map[string]bool{}
	for _, s := range roots {
		trusted[s] = true
	}
	msg := message(context, e.Payload)
	var signers []string
	known, validUnknown := false, false
	for _, s := range e.Sigs {
		pub, err := keys.ParsePublic(s.Key)
		if err != nil {
			continue
		}
		known = known || trusted[s.Key]
		if !ed25519.Verify(pub, msg, s.Sig) {
			continue
		}
		if trusted[s.Key] {
			signers = append(signers, s.Key)
		} else {
			validUnknown = true
		}
	}
	if len(signers) > 0 {
		return signers, nil
	}
	if validUnknown && !known {
		return nil, ErrUnknownSigner
	}
	return nil, ErrBadSignature
}

func parsePayload(data []byte, strict bool) (*Manifest, []string, error) {
	if len(data) > MaxPayload {
		return nil, nil, errors.New("manifest payload exceeds 40 KiB")
	}
	var m Manifest
	var fields any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&fields); err != nil {
		return nil, nil, err
	}
	var warnings []string
	if err := inspectFields(fields, reflect.TypeFor[Manifest](), "", &warnings); err != nil {
		return nil, nil, err
	}
	if strict && len(warnings) > 0 {
		return nil, nil, errors.New(warnings[0])
	}
	if !json.Valid(data) {
		return nil, nil, errors.New("invalid manifest JSON")
	}
	if len(warnings) > 0 {
		var err error
		data, err = json.Marshal(fields)
		if err != nil {
			return nil, nil, err
		}
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, err
	}
	if strict {
		m.normalize()
	}
	w, err := m.Validate()
	if err != nil {
		return nil, nil, err
	}
	return &m, append(warnings, w...), nil
}

// inspectFields detects unknown keys at each nesting level. encoding/json's
// case-insensitive aliases would otherwise allow an unknown key to set policy.
func inspectFields(value any, t reflect.Type, path string, warnings *[]string) error {
	if value == nil {
		return fmt.Errorf("null value at %s", path)
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("expected object at %s", path)
		}
		for key, v := range obj {
			var typ reflect.Type
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name == key {
					typ = f.Type
					break
				}
			}
			if typ == nil {
				delete(obj, key)
				*warnings = append(*warnings, "unknown field "+path+key)
				continue
			}
			if err := inspectFields(v, typ, path+key+".", warnings); err != nil {
				return err
			}
		}
	case reflect.Slice:
		values, ok := value.([]any)
		if !ok {
			return fmt.Errorf("expected array at %s", path)
		}
		for _, v := range values {
			if err := inspectFields(v, t.Elem(), path, warnings); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manifest) normalize() {
	m.Network.BaseDomain = strings.ToLower(m.Network.BaseDomain)
	for i := range m.Nodes {
		n := &m.Nodes[i]
		n.Name = strings.ToLower(n.Name)
		for j, s := range n.Tags {
			n.Tags[j] = strings.ToLower(s)
		}
		for j, s := range n.Domains {
			n.Domains[j] = strings.ToLower(s)
		}
	}
	for i := range m.ACL {
		for _, list := range [][]string{m.ACL[i].From, m.ACL[i].To} {
			for j, s := range list {
				list[j] = strings.ToLower(s)
			}
		}
	}
}

// SourceDocument reads the editable HJSON tree, retaining comments and exact
// number tokens. Older writers emitted IDs such as 31e450 without quotes.
func SourceDocument(source []byte) (*hjson.Node, error) {
	opts := hjson.DefaultDecoderOptions()
	opts.UseJSONNumber = true
	opts.DisallowDuplicateKeys = true
	var doc hjson.Node
	if err := hjson.UnmarshalWithOptions(source, &doc, opts); err != nil {
		return nil, err
	}
	if id := doc.NK("network").NK("id"); id != nil {
		if number, ok := id.Value.(json.Number); ok && ValidID(number.String()) {
			id.Value = number.String()
		}
	}
	return &doc, nil
}

// ParseSource validates the editable HJSON document before signing.
func ParseSource(source []byte) (*Manifest, []string, error) {
	doc, err := SourceDocument(source)
	if err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	return parsePayload(data, true)
}
func Decode(raw []byte) (*Manifest, []string, error) {
	e, err := ParseEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	return parsePayload(e.Payload, false)
}

// Verify checks the signatures against roots before the payload is parsed,
// so an envelope nobody trusted signed costs one signature check, not a
// full validation.
func Verify(raw []byte, roots []string) (*Manifest, []string, error) {
	e, err := ParseEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	if _, err = e.Signers(ManifestContext, roots); err != nil {
		return nil, nil, err
	}
	return e.Manifest()
}

// VerifyLocal verifies using roots from a file received locally from an
// administrator (section 15 item 108). Only root_keys is read before the
// signature check.
func VerifyLocal(raw []byte) (*Manifest, []string, error) {
	e, err := ParseEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	h, err := e.Header()
	if err != nil {
		return nil, nil, err
	}
	if _, err = e.Signers(ManifestContext, h.RootKeys); err != nil {
		return nil, nil, err
	}
	m, w, err := e.Manifest()
	if err == nil && !slices.Equal(m.RootKeys, h.RootKeys) {
		err = errors.New("root keys changed while parsing")
	}
	if err != nil {
		return nil, nil, err
	}
	return m, w, nil
}

// Manifest parses and validates the payload without checking signatures.
func (e *Envelope) Manifest() (*Manifest, []string, error) {
	return parsePayload(e.Payload, false)
}

// Header is what can be read from a payload before its signature is
// accepted: no validation, exact key names only (as inspectFields).
type Header struct {
	ID       string
	Serial   uint64
	RootKeys []string
}

// Header reads the network id, serial and root keys of the payload without
// validating it. Only root_keys must decode; an id or serial that does not is
// left empty, since they only label a missed rotation.
func (e *Envelope) Header() (Header, error) {
	var h Header
	if len(e.Payload) > MaxPayload {
		return h, errors.New("manifest payload exceeds 40 KiB")
	}
	var fields, network map[string]json.RawMessage
	if err := json.Unmarshal(e.Payload, &fields); err != nil {
		return h, err
	}
	if raw, ok := fields["root_keys"]; ok {
		if err := json.Unmarshal(raw, &h.RootKeys); err != nil {
			return h, err
		}
	}
	if json.Unmarshal(fields["network"], &network) == nil {
		var id string
		var serial uint64
		if json.Unmarshal(network["id"], &id) == nil && json.Unmarshal(network["serial"], &serial) == nil {
			h.ID, h.Serial = id, serial
		}
	}
	return h, nil
}
