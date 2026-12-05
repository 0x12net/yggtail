// Package invite encodes offline invitations to join a network.
package invite

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"io"
	"net/url"

	"strings"
)

const prefix = "yggtail://join/"
const encryptedPrefix = "yggtail://join-enc/"
const saltLen = 16

type Invite struct {
	Key       string   `json:"key,omitempty"`
	V         int      `json:"v"`
	ID        string   `json:"id"`
	RootKeys  []string `json:"root_keys"`
	Bootstrap []string `json:"bootstrap"`
}

// ValidateURI checks a bootstrap hint: a quic or tls URI with an optional
// ?key=<64 lowercase hex> pin and no other query (sections 5.6, 7.4).
func ValidateURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 270 || !strings.Contains(raw, "://") || u.Fragment != "" || u.Path != "" || u.ForceQuery || !validPin(u.RawQuery) {
		return errors.New("invalid bootstrap URI")
	}
	return config.ValidateEndpoint(raw, false)
}

func validPin(query string) bool {
	if query == "" {
		return true
	}
	key, ok := strings.CutPrefix(query, "key=")
	b, err := hex.DecodeString(key)
	return ok && err == nil && len(b) == ed25519.PublicKeySize && key == strings.ToLower(key)
}

func (i Invite) validate() error {
	if i.Key != "" {
		seed, err := hex.DecodeString(i.Key)
		if err != nil || len(seed) != ed25519.SeedSize || i.Key != strings.ToLower(i.Key) {
			return errors.New("invalid invite node key")
		}
	}
	if i.V != 1 || !manifest.ValidID(i.ID) {
		return errors.New("invalid invite version or network id")
	}
	if err := manifest.ValidateRoots(i.RootKeys); err != nil {
		return err
	}
	if len(i.Bootstrap) > 8 {
		return errors.New("too many bootstrap URIs")
	}
	for _, u := range i.Bootstrap {
		if err := ValidateURI(u); err != nil {
			return err
		}
	}
	return nil
}

func (i Invite) Encode() (string, error) { return i.encode(nil) }
func (i Invite) EncodeEncrypted(passphrase []byte) (string, error) {
	if len(passphrase) == 0 {
		return "", errors.New("empty invite passphrase")
	}
	return i.encode(passphrase)
}
func (i Invite) encode(passphrase []byte) (string, error) {
	if err := i.validate(); err != nil {
		return "", err
	}
	if i.Bootstrap == nil {
		i.Bootstrap = []string{}
	}
	payload, err := json.Marshal(i)
	if err != nil {
		return "", err
	}
	if passphrase == nil {
		return prefix + base64.RawURLEncoding.EncodeToString(payload), nil
	}
	header := make([]byte, saltLen+chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(header); err != nil {
		return "", err
	}
	aead, err := cipherFor(passphrase, header[:saltLen])
	if err != nil {
		return "", err
	}
	data := aead.Seal(header, header[saltLen:], payload, []byte("yggtail-invite-v1"))
	return encryptedPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}
func cipherFor(pass, salt []byte) (cipher.AEAD, error) {
	k, err := scrypt.Key(pass, salt, 32768, 8, 1, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return chacha20poly1305.NewX(k)
}
func IsEncrypted(s string) bool       { return strings.HasPrefix(s, encryptedPrefix) }
func Decode(s string) (Invite, error) { return decode(s, nil) }
func DecodeEncrypted(s string, pass []byte) (Invite, error) {
	if !IsEncrypted(s) || len(pass) == 0 {
		return Invite{}, errors.New("expected an encrypted invite and passphrase")
	}
	return decode(s, pass)
}
func decode(s string, pass []byte) (Invite, error) {
	var i Invite
	kind := prefix
	if IsEncrypted(s) {
		kind = encryptedPrefix
		if len(pass) == 0 {
			return i, errors.New("passphrase required for this invite")
		}
	}
	b64, ok := strings.CutPrefix(s, kind)
	if !ok || len(b64) > 8192 {
		return i, errors.New("invalid invite format")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(b64)
	if err != nil {
		return i, errors.New("invalid invite encoding")
	}
	if kind == encryptedPrefix {
		const head = saltLen + chacha20poly1305.NonceSizeX
		if len(data) < head+chacha20poly1305.Overhead {
			return i, errors.New("truncated encrypted invite")
		}
		aead, err := cipherFor(pass, data[:saltLen])
		if err != nil {
			return i, err
		}
		data, err = aead.Open(nil, data[saltLen:head], data[head:], []byte("yggtail-invite-v1"))
		if err != nil {
			return i, errors.New("invite authentication failed")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&i); err != nil {
		return Invite{}, errors.New("invalid invite payload")
	}
	if dec.Decode(new(any)) != io.EOF {
		return i, errors.New("unexpected data after invite")
	}
	return i, i.validate()
}
