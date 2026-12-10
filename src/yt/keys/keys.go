// Package keys handles yggtail ML-DSA-65 root and node identities and legacy Ed25519 key formats.
package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

func Generate() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}
func PublicHex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}
func ParsePublic(s string) (ed25519.PublicKey, error) {
	if len(s) != 64 || strings.ToLower(s) != s {
		return nil, errors.New("expected a 64-character lowercase hexadecimal public key")
	}
	b, err := hex.DecodeString(s)
	return ed25519.PublicKey(b), err
}
func Fingerprint(pub ed25519.PublicKey) string {
	digest := sha256.Sum256(pub)
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:]))
	return strings.Join([]string{s[:4], s[4:8], s[8:12], s[12:16], s[16:20]}, "-")
}
func Marshal(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(priv, ed25519.NewKeyFromSeed(priv.Seed())) {
		return nil, errors.New("invalid Ed25519 private key")
	}
	b, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}
func Parse(data []byte) (ed25519.PrivateKey, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN PRIVATE KEY-----")) {
		return nil, errors.New("expected a PKCS#8 PRIVATE KEY PEM")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PRIVATE KEY PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("expected an Ed25519 key")
	}
	return priv, nil
}
func Load(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}
func Save(path string, priv ed25519.PrivateKey) error {
	data, err := Marshal(priv)
	if err != nil {
		return err
	}
	return statefile.Write(path, data, 0600)
}
