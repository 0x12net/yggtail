package wirelimits_test

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

// The limits are computed by hand from field sizes. These tests marshal the
// largest valid value through the real wire types, so a field added to a
// type, a renamed JSON key or a changed key size fails here instead of
// rejecting a legitimate envelope, record or invite on the network.

const (
	idHex       = 64   // SHA-256 identity ID
	mlDSAPublic = 1952 // ML-DSA-65 public key
	mlDSASig    = 3309 // ML-DSA-65 signature
)

func fullSignature(v byte) manifest.Signature {
	return manifest.Signature{
		Key: strings.Repeat(string('a'+v), idHex),
		Pub: make([]byte, mlDSAPublic),
		Sig: make([]byte, mlDSASig),
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func maxEnvelope(t *testing.T) []byte {
	e := manifest.Envelope{V: manifest.EnvelopeVersion, Payload: make([]byte, wirelimits.MaxManifestPayload)}
	for i := range wirelimits.MaxSignatures {
		e.Sigs = append(e.Sigs, fullSignature(byte(i)))
	}
	return marshal(t, e)
}

func TestManifestEnvelopeLimit(t *testing.T) {
	if got := len(maxEnvelope(t)); got != wirelimits.MaxManifestEnvelope {
		t.Fatalf("largest envelope is %d bytes, limit %d", got, wirelimits.MaxManifestEnvelope)
	}
	if manifest.MaxEnvelope != wirelimits.MaxManifestEnvelope || manifest.MaxPayload != wirelimits.MaxManifestPayload {
		t.Fatal("manifest limits differ from wirelimits")
	}
}

func TestEndpointRecordLimit(t *testing.T) {
	uri := "tls://" + strings.Repeat("h", wirelimits.MaxBootstrapURI-len("tls://"))
	r := endpoints.Record{
		V:         endpoints.Version,
		ID:        "a1b2c3",
		Key:       strings.Repeat("f", idHex),
		Seq:       math.MaxUint64,
		Endpoints: make([]string, wirelimits.MaxEndpoints),
		NAT:       "symmetric", // the longest NAT type
		Punch:     true,
	}
	for i := range r.Endpoints {
		r.Endpoints[i] = uri
	}
	e := manifest.Envelope{V: manifest.EnvelopeVersion, Payload: marshal(t, r), Sigs: []manifest.Signature{fullSignature(0)}}
	if got := len(marshal(t, e)); got != wirelimits.MaxEndpointRecord {
		t.Fatalf("largest endpoint record is %d bytes, limit %d", got, wirelimits.MaxEndpointRecord)
	}
	if endpoints.MaxRecord != wirelimits.MaxEndpointRecord {
		t.Fatal("endpoint limit differs from wirelimits")
	}
}

// The invite file mirrors the unexported outer struct of package invite;
// the plaintext uses the real Invite type. Bootstrap URIs are made of '&',
// the worst case of JSON escaping (six bytes each).
func TestInviteFileLimit(t *testing.T) {
	inv := invite.Invite{
		V:         invite.Version,
		ID:        "a1b2c3",
		Name:      strings.Repeat("n", 63),
		Bootstrap: make([]string, wirelimits.MaxBootstrap),
		Manifest:  maxEnvelope(t),
		Key:       strings.Repeat("0", 64),
	}
	for i := range wirelimits.MaxSignatures {
		inv.RootKeys = append(inv.RootKeys, keys.RootID(strings.Repeat(string("0123456789abcdef"[i]), idHex)))
	}
	for i := range inv.Bootstrap {
		inv.Bootstrap[i] = strings.Repeat("&", wirelimits.MaxBootstrapURI)
	}
	plain := marshal(t, inv)
	type kdf struct {
		Alg   string `json:"alg"`
		Log2N int    `json:"log2n"`
		R     int    `json:"r"`
		P     int    `json:"p"`
	}
	file := struct {
		V     int    `json:"v"`
		KDF   kdf    `json:"kdf"`
		Salt  []byte `json:"salt"`
		Nonce []byte `json:"nonce"`
		CT    []byte `json:"ct"`
	}{invite.Version, kdf{"scrypt", 18, 8, 1}, make([]byte, 16), make([]byte, 24), make([]byte, len(plain)+16)}
	if got := len(marshal(t, file)) + 1; got != wirelimits.MaxInviteFile {
		t.Fatalf("largest invite file is %d bytes, limit %d", got, wirelimits.MaxInviteFile)
	}
	if invite.MaxFile != wirelimits.MaxInviteFile {
		t.Fatal("invite limit differs from wirelimits")
	}
}
