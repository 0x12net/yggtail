package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

const ManifestContext = "yggtail-manifest-v2"
const EnvelopeVersion = 2
const MaxEnvelope = wirelimits.MaxManifestEnvelope

var ErrUnknownSigner = errors.New("manifest has no valid signature from a trusted root")
var ErrBadSignature = errors.New("invalid signature")

type Signature struct {
	Key string `json:"key"`
	Pub []byte `json:"pub,omitempty"`
	Sig []byte `json:"sig"`
}
type Envelope struct {
	V       int         `json:"v"`
	Payload []byte      `json:"payload"`
	Sigs    []Signature `json:"sigs"`
}

func Sign(m *Manifest, privateKeys ...*keys.MLDSA65Identity) ([]byte, error) {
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
	return SignRootEnvelope(b, privateKeys...)
}

// SignRootEnvelope signs the original payload with ML-DSA-65 and embeds
// the public keys used to derive the signer IDs.
func SignRootEnvelope(payload []byte, privateKeys ...*keys.MLDSA65Identity) ([]byte, error) {
	return SignEnvelope(ManifestContext, payload, privateKeys...)
}

// SignEnvelope embeds ML-DSA-65 public keys and context-bound signatures.
func SignEnvelope(context string, payload []byte, privateKeys ...*keys.MLDSA65Identity) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, errors.New("manifest payload exceeds 40 KiB")
	}
	if len(privateKeys) < 1 || len(privateKeys) > wirelimits.MaxSignatures {
		return nil, errors.New("expected 1 to 8 signing keys")
	}
	e := Envelope{V: EnvelopeVersion, Payload: payload}
	seen := make(map[string]bool, len(privateKeys))
	for _, key := range privateKeys {
		// ParseEnvelope refuses a repeated signer: fail before anything is written.
		if seen[key.IDHex()] {
			return nil, errors.New("the same signing key is given twice")
		}
		seen[key.IDHex()] = true
		sig, err := key.SignContext(context, payload)
		if err != nil {
			return nil, err
		}
		e.Sigs = append(e.Sigs, Signature{Key: key.IDHex(), Pub: key.PublicBytes(), Sig: sig})
	}
	return json.Marshal(e)
}

// ParseEnvelope accepts only the compact encoding [SignEnvelope] writes:
// exactly the bytes json.Marshal gives for the decoded envelope, and every
// signature entry well-formed (lowercase hex ID that is the hash of its
// public key, signature of the exact ML-DSA-65 size, no repeated ID). Envelopes are stored and
// relayed verbatim, so a relay cannot inflate one with whitespace, unknown
// fields, ignored base64 line breaks or malformed entries (section 5.2).
// Entries of unknown signers stay allowed within the 1 to 8 limit: during a
// rotation an envelope carries roots this node does not trust yet.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	if len(raw) > MaxEnvelope {
		return nil, fmt.Errorf("envelope exceeds %d bytes", MaxEnvelope)
	}
	var e Envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	if e.V != EnvelopeVersion || e.Payload == nil || len(e.Sigs) < 1 || len(e.Sigs) > wirelimits.MaxSignatures {
		return nil, errors.New("invalid envelope version, payload, or signature count")
	}
	if len(e.Payload) > MaxPayload {
		return nil, errors.New("manifest payload exceeds 40 KiB")
	}
	seen := make(map[string]bool, len(e.Sigs))
	suite := keys.MLDSA65Suite{}
	for _, sig := range e.Sigs {
		id, err := keys.ParseNodeID(sig.Key)
		actual, ok := suite.ID(sig.Pub)
		if err != nil || seen[sig.Key] || !ok || actual != id || len(sig.Sig) != keys.MLDSA65SignatureSize {
			return nil, fmt.Errorf("%w: malformed or repeated signature entry", ErrBadSignature)
		}
		seen[sig.Key] = true
	}
	canonical, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, raw) {
		return nil, errors.New("envelope is not in compact form")
	}
	return &e, nil
}

// ParseManifestEnvelope parses the ML-DSA-65 envelope shared by signed records.
func ParseManifestEnvelope(raw []byte) (*Envelope, error) { return ParseEnvelope(raw) }

// Signers verifies only signatures whose claimed IDs occur in the supplied
// list. Unknown IDs are classified structurally without signature verification.
func (e *Envelope) Signers(context string, ids []string) ([]string, error) {
	if e.V != EnvelopeVersion {
		return nil, errors.New("unsupported envelope version")
	}
	trusted := make(map[string]bool, len(ids))
	for _, id := range ids {
		trusted[id] = true
	}
	var signers []string
	seen := make(map[string]bool)
	known, unknown := false, false
	suite := keys.MLDSA65Suite{}
	for _, signature := range e.Sigs {
		id, err := keys.ParseNodeID(signature.Key)
		if err != nil {
			continue
		}
		if !trusted[signature.Key] {
			actual, ok := suite.ID(signature.Pub)
			unknown = unknown || ok && actual == id && len(signature.Sig) == suite.SignatureSize()
			continue
		}
		known = true
		if !seen[signature.Key] && suite.Verify(id, signature.Pub, context, e.Payload, signature.Sig) {
			signers = append(signers, signature.Key)
			seen[signature.Key] = true
		}
	}
	if len(signers) > 0 {
		return signers, nil
	}
	if unknown && !known {
		return nil, ErrUnknownSigner
	}
	return nil, ErrBadSignature
}

// RootSigners checks the manifest context against the typed trust roots.
func (e *Envelope) RootSigners(roots []keys.RootID) ([]keys.RootID, error) {
	ids := make([]string, len(roots))
	for i, id := range roots {
		ids[i] = id.String()
	}
	signers, err := e.Signers(ManifestContext, ids)
	if err != nil {
		return nil, err
	}
	verified := make([]keys.RootID, len(signers))
	for i, id := range signers {
		verified[i] = keys.RootID(id)
	}
	return verified, nil
}

func parsePayload(data []byte, strict bool) (*Manifest, []string, error) {
	if len(data) > MaxPayload {
		return nil, nil, errors.New("manifest payload exceeds 40 KiB")
	}
	if err := uniqueKeys(data); err != nil {
		return nil, nil, err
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

// uniqueKeys rejects a JSON object with a repeated key at any depth. The
// payload is read by a map (Header), a generic tree (inspectFields) and the
// struct decoder; with a repeated key they would disagree on its value.
func uniqueKeys(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	// One entry per open container: the keys seen, or nil for an array.
	var stack []map[string]bool
	key := false // a string token now is an object key
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if name, ok := tok.(string); ok && key {
			top := stack[len(stack)-1]
			if top[name] {
				return fmt.Errorf("duplicate key %q", name)
			}
			top[name] = true
			key = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, map[string]bool{})
		case json.Delim('['):
			stack = append(stack, nil)
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		key = len(stack) > 0 && stack[len(stack)-1] != nil
	}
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
	version := doc.NK("v")
	if version == nil || version.Value != json.Number(fmt.Sprint(Version)) {
		return nil, errors.New("unsupported manifest version")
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
	e, err := ParseManifestEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	return parsePayload(e.Payload, false)
}

// Verify checks signatures claiming trusted root IDs before parsing the
// payload. Untrusted signatures cannot cause full manifest validation.
func Verify(raw []byte, roots []keys.RootID) (*Manifest, []string, error) {
	e, err := ParseManifestEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	if _, err = e.RootSigners(roots); err != nil {
		return nil, nil, err
	}
	return e.Manifest()
}

// VerifyLocal verifies using roots from a file received locally from an
// administrator (section 15 item 108). Only root_keys is read before the
// signature check.
func VerifyLocal(raw []byte) (*Manifest, []string, error) {
	e, err := ParseManifestEnvelope(raw)
	if err != nil {
		return nil, nil, err
	}
	h, err := e.Header()
	if err != nil {
		return nil, nil, err
	}
	if _, err = e.RootSigners(h.RootKeys); err != nil {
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
	if e.V != EnvelopeVersion {
		return nil, nil, errors.New("unsupported manifest envelope version")
	}
	return parsePayload(e.Payload, false)
}

// Header is what can be read from a payload before its signature is
// accepted: no validation, exact key names only (as inspectFields).
type Header struct {
	ID       string
	Serial   uint64
	RootKeys []keys.RootID
}

// Header reads the network id, serial and root keys of the payload without
// validating it. Only root_keys must decode; an id or serial that does not is
// left empty, since they only label a missed rotation.
func (e *Envelope) Header() (Header, error) {
	var h Header
	if e.V != EnvelopeVersion {
		return h, errors.New("unsupported manifest envelope version")
	}
	if len(e.Payload) > MaxPayload {
		return h, errors.New("manifest payload exceeds 40 KiB")
	}
	if err := uniqueKeys(e.Payload); err != nil {
		return h, err
	}
	var fields, network map[string]json.RawMessage
	if err := json.Unmarshal(e.Payload, &fields); err != nil {
		return h, err
	}
	var version int
	if json.Unmarshal(fields["v"], &version) != nil || version != Version {
		return h, errors.New("unsupported manifest version")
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
