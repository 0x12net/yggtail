package keys

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	MLDSA65SeedSize      = mldsa.PrivateKeySize
	MLDSA65PublicKeySize = 1952
	MLDSA65SignatureSize = 3309
)

// MLDSA65Suite derives fixed-width node IDs from raw FIPS 204 public keys.
// Public keys travel alongside their context-bound signatures.
type MLDSA65Suite struct{}

func (MLDSA65Suite) InlineKeySize() int { return MLDSA65PublicKeySize }
func (MLDSA65Suite) SignatureSize() int { return MLDSA65SignatureSize }

// Every 32-byte value is a possible SHA-256 digest. Authentication requires
// the raw public key to match that digest and a valid signature under it.
func (MLDSA65Suite) ValidID(types.NodeID) bool { return true }

func (MLDSA65Suite) ID(public []byte) (types.NodeID, bool) {
	if len(public) != MLDSA65PublicKeySize {
		return types.NodeID{}, false
	}
	return sha256.Sum256(public), true
}

func (s MLDSA65Suite) CertificateID(public crypto.PublicKey) (types.NodeID, bool) {
	key, ok := public.(*mldsa.PublicKey)
	if !ok || key == nil || key.Parameters() != mldsa.MLDSA65() {
		return types.NodeID{}, false
	}
	return s.ID(key.Bytes())
}

func (s MLDSA65Suite) Verify(id types.NodeID, public []byte, context string, message, signature []byte) bool {
	if len(signature) != MLDSA65SignatureSize || len(context) > 255 {
		return false
	}
	got, ok := s.ID(public)
	if !ok || got != id {
		return false
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	return err == nil && mldsa.Verify(key, message, signature, &mldsa.Options{Context: context}) == nil
}

// MLDSA65Identity holds an immutable ML-DSA-65 seed-derived signing key.
// The standard library's key supports concurrent use.
type MLDSA65Identity struct{ private *mldsa.PrivateKey }

var _ types.NodeIdentity = (*MLDSA65Identity)(nil)
var _ types.IdentitySuite = MLDSA65Suite{}

func GenerateMLDSA65() (*MLDSA65Identity, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &MLDSA65Identity{private: key}, nil
}

func NewMLDSA65Identity(seed []byte) (*MLDSA65Identity, error) {
	if len(seed) != MLDSA65SeedSize {
		return nil, errors.New("expected a 32-byte ML-DSA-65 seed")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	return &MLDSA65Identity{private: key}, nil
}

func (*MLDSA65Identity) Suite() types.IdentitySuite        { return MLDSA65Suite{} }
func (key *MLDSA65Identity) PublicBytes() []byte           { return key.private.PublicKey().Bytes() }
func (key *MLDSA65Identity) Seed() []byte                  { return key.private.Bytes() }
func (key *MLDSA65Identity) PrivateKey() *mldsa.PrivateKey { return key.private }
func (key *MLDSA65Identity) ID() types.NodeID              { return sha256.Sum256(key.PublicBytes()) }
func (key *MLDSA65Identity) IDHex() string                 { id := key.ID(); return hex.EncodeToString(id[:]) }

func (key *MLDSA65Identity) Sign(context string, message []byte) []byte {
	sig, err := key.SignContext(context, message)
	if err != nil {
		return nil
	}
	return sig
}

func (key *MLDSA65Identity) SignContext(context string, message []byte) ([]byte, error) {
	if key == nil || key.private == nil {
		return nil, errors.New("missing ML-DSA-65 signing key")
	}
	return key.private.Sign(nil, message, &mldsa.Options{Context: context})
}

func ParseNodeID(s string) (types.NodeID, error) {
	var id types.NodeID
	if len(s) != hex.EncodedLen(len(id)) || strings.ToLower(s) != s {
		return id, errors.New("expected a 64-character lowercase hexadecimal node ID")
	}
	_, err := hex.Decode(id[:], []byte(s))
	if err != nil {
		return types.NodeID{}, err
	}
	return id, nil
}

// MarshalMLDSA65 serializes an identity as a seed-only PKCS#8 private key.
func MarshalMLDSA65(key *MLDSA65Identity) ([]byte, error) {
	if key == nil || key.private == nil {
		return nil, errors.New("missing ML-DSA-65 signing key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key.private)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParseMLDSA65(data []byte) (*MLDSA65Identity, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, errors.New("expected a PKCS#8 PRIVATE KEY PEM")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PRIVATE KEY PEM block")
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("expected an ML-DSA-65 key")
	}
	return &MLDSA65Identity{private: key}, nil
}
