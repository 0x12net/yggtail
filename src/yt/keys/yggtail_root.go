package keys

import (
	"errors"
	"os"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

// RootID is a SHA-256 digest of an ML-DSA-65 raw public key, written as
// lowercase hexadecimal. It is distinct from an Ed25519 public key.
type RootID string

func ParseRootID(s string) (RootID, error) {
	if _, err := ParseNodeID(s); err != nil {
		return "", errors.New("expected a 64-character lowercase hexadecimal root ID")
	}
	return RootID(s), nil
}

func (id RootID) String() string { return string(id) }

// Bytes returns the digest of an ID already validated by ParseRootID,
// UnmarshalText or manifest.ValidateRoots.
func (id RootID) Bytes() types.NodeID {
	raw, _ := ParseNodeID(string(id))
	return raw
}

func (id RootID) MarshalText() ([]byte, error) {
	if _, err := ParseRootID(string(id)); err != nil {
		return nil, err
	}
	return []byte(id), nil
}

func (id *RootID) UnmarshalText(text []byte) error {
	value, err := ParseRootID(string(text))
	if err != nil {
		return err
	}
	*id = value
	return nil
}

func (key *MLDSA65Identity) RootID() RootID { return RootID(key.IDHex()) }

// RootFingerprint is the existing short base32 fingerprint representation of
// the digest of the raw public key. The root ID already contains that digest.
func RootFingerprint(id RootID) string {
	if _, err := ParseRootID(string(id)); err != nil {
		return ""
	}
	return NodeFingerprint(id.Bytes())
}

func LoadMLDSA65(path string) (*MLDSA65Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ParseMLDSA65(data)
}

func SaveMLDSA65(path string, key *MLDSA65Identity) error {
	data, err := MarshalMLDSA65(key)
	if err != nil {
		return err
	}
	defer clear(data)
	return statefile.Write(path, data, 0600)
}
