// Package invite encodes the passphrase-encrypted invite files that let a node join a network.
package invite

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

const (
	// MaxFile is the largest invite file accepted.
	MaxFile = wirelimits.MaxInviteFile
	// MinPassphrase is the minimum passphrase length in characters.
	MinPassphrase = 8
	saltLen       = 16
	log2N         = 16
)

// Version distinguishes invites containing ML-DSA-65 root IDs and node seeds.
const Version = 3
const additional = "yggtail-invite-v3"

// Invite is the decrypted content of an invite file.
type Invite struct {
	V         int           `json:"v"`
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	RootKeys  []keys.RootID `json:"root_keys"`
	Bootstrap []string      `json:"bootstrap"`
	Manifest  []byte        `json:"manifest"`
	Key       string        `json:"key,omitempty"`
}

type kdf struct {
	Alg   string `json:"alg"`
	Log2N int    `json:"log2n"`
	R     int    `json:"r"`
	P     int    `json:"p"`
}

type file struct {
	V     int    `json:"v"`
	KDF   kdf    `json:"kdf"`
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	CT    []byte `json:"ct"`
}

// ValidateURI checks a bootstrap hint: a quic or tls URI with an optional
// ?key=<64 lowercase hex> pin and no other query (section 5.6, package linkmgr).
func ValidateURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > wirelimits.MaxBootstrapURI || !strings.Contains(raw, "://") || u.Fragment != "" || u.Path != "" || u.ForceQuery || !validPin(u.RawQuery) {
		return errors.New("invalid bootstrap URI")
	}
	return config.ValidateEndpoint(raw, false)
}

func validPin(query string) bool {
	if query == "" {
		return true
	}
	key, ok := strings.CutPrefix(query, "key=")
	_, err := keys.ParseNodeID(key)
	return ok && err == nil
}

// PinnedKey returns the key of a ?key= query, or "".
func PinnedKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !validPin(u.RawQuery) {
		return ""
	}
	return strings.TrimPrefix(u.RawQuery, "key=")
}

// NodeKey returns the key of the named node in m.
func NodeKey(m *manifest.Manifest, name string) (string, bool) {
	for _, n := range m.Nodes {
		if n.Name == name {
			return n.Key, true
		}
	}
	return "", false
}

// Check validates the invite and verifies its manifest against its root keys.
func (i Invite) Check() (*manifest.Manifest, error) {
	if i.V != Version || !manifest.ValidID(i.ID) {
		return nil, errors.New("invalid invite version or network id")
	}
	if err := manifest.ValidateRoots(i.RootKeys); err != nil {
		return nil, err
	}
	if len(i.Bootstrap) > wirelimits.MaxBootstrap {
		return nil, errors.New("too many bootstrap URIs")
	}
	for _, u := range i.Bootstrap {
		if err := ValidateURI(u); err != nil {
			return nil, err
		}
	}
	m, _, err := manifest.Verify(i.Manifest, i.RootKeys)
	if err != nil {
		return nil, fmt.Errorf("invite manifest: %w", err)
	}
	if m.Network.ID != i.ID {
		return nil, errors.New("invite manifest belongs to another network")
	}
	pub, ok := NodeKey(m, i.Name)
	if !ok {
		return nil, fmt.Errorf("node %q is not in the invite manifest", i.Name)
	}
	if i.Key != "" {
		seed, err := hex.DecodeString(i.Key)
		if err != nil || len(seed) != keys.MLDSA65SeedSize || i.Key != strings.ToLower(i.Key) {
			return nil, errors.New("invalid invite node key")
		}
		priv, err := keys.NewMLDSA65Identity(seed)
		clear(seed)
		if err != nil || priv.IDHex() != pub {
			return nil, fmt.Errorf("invite key differs from the key of %s in the manifest", i.Name)
		}
	}
	return m, nil
}

// Seal validates the invite and encrypts it with the passphrase.
func (i Invite) Seal(pass []byte) ([]byte, error) {
	if utf8.RuneCount(pass) < MinPassphrase {
		return nil, fmt.Errorf("the passphrase must be at least %d characters", MinPassphrase)
	}
	if _, err := i.Check(); err != nil {
		return nil, err
	}
	if i.Bootstrap == nil {
		i.Bootstrap = []string{}
	}
	plain, err := json.Marshal(i)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	f := file{V: Version, KDF: kdf{"scrypt", log2N, 8, 1}, Salt: make([]byte, saltLen), Nonce: make([]byte, chacha20poly1305.NonceSizeX)}
	if _, err := rand.Read(f.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(f.Nonce); err != nil {
		return nil, err
	}
	aead, err := f.cipher(pass)
	if err != nil {
		return nil, err
	}
	f.CT = aead.Seal(nil, f.Nonce, plain, f.ad())
	out, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	if len(out)+1 > MaxFile {
		return nil, fmt.Errorf("invite file exceeds %d bytes", MaxFile)
	}
	return append(out, '\n'), nil
}

func (f file) ad() []byte {
	return append([]byte(additional), byte(f.KDF.Log2N), byte(f.KDF.R), byte(f.KDF.P))
}

func (f file) cipher(pass []byte) (cipher.AEAD, error) {
	k, err := scrypt.Key(pass, f.Salt, 1<<f.KDF.Log2N, f.KDF.R, f.KDF.P, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return chacha20poly1305.NewX(k)
}

func strict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected data after JSON")
	}
	return nil
}

// Open decrypts an invite file and verifies its content.
func Open(data, pass []byte) (Invite, *manifest.Manifest, error) {
	f, err := parseFile(data)
	if err != nil {
		return Invite{}, nil, err
	}
	if len(pass) == 0 {
		return Invite{}, nil, errors.New("empty invite passphrase")
	}
	aead, err := f.cipher(pass)
	if err != nil {
		return Invite{}, nil, err
	}
	plain, err := aead.Open(nil, f.Nonce, f.CT, f.ad())
	if err != nil {
		return Invite{}, nil, errors.New("wrong passphrase or damaged invite file")
	}
	defer clear(plain)
	return parsePayload(plain)
}

// parseFile reads the outer invite file and bounds its KDF parameters
// before any key derivation.
func parseFile(data []byte) (file, error) {
	var f file
	if len(data) > MaxFile {
		return f, fmt.Errorf("invite file exceeds %d bytes", MaxFile)
	}
	if err := strict(data, &f); err != nil {
		return f, fmt.Errorf("invalid invite file: %w", err)
	}
	k := f.KDF
	if f.V != Version || k.Alg != "scrypt" || k.Log2N < 15 || k.Log2N > 16 || k.R != 8 || k.P != 1 {
		return f, errors.New("unsupported invite file version or KDF parameters")
	}
	if len(f.Salt) != saltLen || len(f.Nonce) != chacha20poly1305.NonceSizeX || len(f.CT) < chacha20poly1305.Overhead {
		return f, errors.New("invalid invite salt, nonce or ciphertext")
	}
	return f, nil
}

// parsePayload reads and checks the decrypted invite.
func parsePayload(plain []byte) (Invite, *manifest.Manifest, error) {
	var i Invite
	if err := strict(plain, &i); err != nil {
		return Invite{}, nil, errors.New("invalid invite payload")
	}
	m, err := i.Check()
	if err != nil {
		return Invite{}, nil, err
	}
	return i, m, nil
}
