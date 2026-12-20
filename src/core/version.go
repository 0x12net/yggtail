package core

// This file contains the version metadata struct
// Used in the initial connection setup and key exchange
// Some of this could arguably go in wire.go instead

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"io"

	"golang.org/x/crypto/blake2b"
)

// This is the version-specific metadata exchanged at the start of a connection.
// It must always begin with the 4 bytes "meta" and a wire formatted uint64 major version number.
// The current version also includes a minor version number, and the box/sig/link keys that need to be exchanged to open a connection.
type version_metadata struct {
	majorVer  uint16
	minorVer  uint16
	publicKey ed25519.PublicKey
	inlineKey []byte
	priority  uint8
	nonce     []byte // yggtail: link proof challenge, sent only with AuthenticatedHandshake.
}

const (
	ProtocolVersionMajor uint16 = 0
	ProtocolVersionMinor uint16 = 5
)

// Once a major/minor version is released, it is not safe to change any of these
// (including their ordering), it is only safe to add new ones.
const (
	metaVersionMajor uint16 = iota // uint16
	metaVersionMinor               // uint16
	metaPublicKey                  // [32]byte
	metaPriority                   // uint8
)

// yggtail: kept far from the upstream sequence so future upstream fields cannot collide.
const metaNonce uint16 = 0x7974 // [32]byte

type handshakeError string

func (e handshakeError) Error() string { return string(e) }

const ErrHandshakeInvalidPreamble = handshakeError("invalid handshake, remote side is not Yggdrasil")
const ErrHandshakeInvalidLength = handshakeError("invalid handshake length, possible version mismatch")
const ErrHandshakeInvalidPassword = handshakeError("invalid password supplied, check your config")
const ErrHandshakeHashFailure = handshakeError("invalid hash length")
const ErrHandshakeIncorrectPassword = handshakeError("password does not match remote side")

// Gets a base metadata with no keys set, but with the correct version numbers.
func version_getBaseMetadata() version_metadata {
	return version_metadata{
		majorVer: ProtocolVersionMajor,
		minorVer: ProtocolVersionMinor,
	}
}

// Encodes version metadata into its wire format.
func (m *version_metadata) encode(privateKey ed25519.PrivateKey, password []byte) ([]byte, error) {
	identity, err := types.NewEd25519Identity(privateKey)
	if err != nil {
		return nil, err
	}
	return m.encodeIdentity(identity, password)
}
func (m *version_metadata) encodeIdentity(identity types.NodeIdentity, password []byte) ([]byte, error) {
	bs := make([]byte, 0, 64)
	bs = append(bs, 'm', 'e', 't', 'a')
	bs = append(bs, 0, 0) // Remaining message length

	bs = binary.BigEndian.AppendUint16(bs, metaVersionMajor)
	bs = binary.BigEndian.AppendUint16(bs, 2)
	bs = binary.BigEndian.AppendUint16(bs, m.majorVer)

	bs = binary.BigEndian.AppendUint16(bs, metaVersionMinor)
	bs = binary.BigEndian.AppendUint16(bs, 2)
	bs = binary.BigEndian.AppendUint16(bs, m.minorVer)

	bs = binary.BigEndian.AppendUint16(bs, metaPublicKey)
	bs = binary.BigEndian.AppendUint16(bs, ed25519.PublicKeySize)
	bs = append(bs, m.publicKey[:]...)

	bs = binary.BigEndian.AppendUint16(bs, metaPriority)
	bs = binary.BigEndian.AppendUint16(bs, 1)
	bs = append(bs, m.priority)

	if len(m.nonce) > 0 { // yggtail: authenticated handshake challenge.
		bs = binary.BigEndian.AppendUint16(bs, metaNonce)
		bs = binary.BigEndian.AppendUint16(bs, uint16(len(m.nonce)))
		bs = append(bs, m.nonce...)
	}

	hasher, err := blake2b.New512(password)
	if err != nil {
		return nil, err
	}
	n, err := hasher.Write(m.publicKey)
	if err != nil {
		return nil, err
	}
	if n != ed25519.PublicKeySize {
		return nil, ErrHandshakeHashFailure
	}
	hash := hasher.Sum(nil)
	if identity.Suite().InlineKeySize() != 0 {
		bs = append(bs, identity.PublicBytes()...)
	}
	proof, err := identity.Sign(metadataIdentityContext(identity.Suite()), hash) // yggtail: signing reports its error.
	if err != nil {
		return nil, err
	}
	if len(proof) != identity.Suite().SignatureSize() {
		return nil, ErrHandshakeInvalidProof
	}
	bs = append(bs, proof...)
	if len(bs)-6 > 65535 {
		return nil, ErrHandshakeInvalidLength
	}

	binary.BigEndian.PutUint16(bs[4:6], uint16(len(bs)-6))
	return bs, nil
}

// Decodes version metadata from its wire format into the struct.
func (m *version_metadata) decode(r io.Reader, password []byte) error {
	return m.decodeIdentity(r, password, types.Ed25519Suite{})
}
func (m *version_metadata) decodeIdentity(r io.Reader, password []byte, suite types.IdentitySuite) error {
	bh := [6]byte{}
	if _, err := io.ReadFull(r, bh[:]); err != nil {
		return err
	}
	meta := [4]byte{'m', 'e', 't', 'a'}
	if !bytes.Equal(bh[:4], meta[:]) {
		return ErrHandshakeInvalidPreamble
	}
	hl := binary.BigEndian.Uint16(bh[4:6])
	proofSize := suite.SignatureSize() + suite.InlineKeySize()
	// yggtail: the inline-key link format has exactly five metadata fields,
	// followed by its fixed public key and signature. Bound before allocation.
	const inlineMetadataSize = 6 + 6 + 36 + 5 + 36
	if int(hl) < proofSize || suite.InlineKeySize() != 0 && int(hl) != inlineMetadataSize+proofSize {
		return ErrHandshakeInvalidLength
	}
	bs := make([]byte, hl)
	if _, err := io.ReadFull(r, bs); err != nil {
		return err
	}
	sig := bs[len(bs)-suite.SignatureSize():]
	bs = bs[:len(bs)-suite.SignatureSize()]
	if n := suite.InlineKeySize(); n != 0 {
		m.inlineKey = bs[len(bs)-n:]
		bs = bs[:len(bs)-n]
	}

	var seen map[uint16]bool
	if suite.InlineKeySize() != 0 {
		seen = make(map[uint16]bool, 5)
	}
	for len(bs) >= 4 {
		op := binary.BigEndian.Uint16(bs[:2])
		oplen := int(binary.BigEndian.Uint16(bs[2:4]))
		if bs = bs[4:]; len(bs) < oplen {
			return ErrHandshakeInvalidLength
		}
		field := bs[:oplen]
		if suite.InlineKeySize() != 0 {
			if seen[op] {
				return ErrHandshakeInvalidLength
			}
			seen[op] = true
		}
		switch op {
		case metaVersionMajor:
			if len(field) != 2 {
				return ErrHandshakeInvalidLength
			}
			m.majorVer = binary.BigEndian.Uint16(field)

		case metaVersionMinor:
			if len(field) != 2 {
				return ErrHandshakeInvalidLength
			}
			m.minorVer = binary.BigEndian.Uint16(field)

		case metaPublicKey:
			if len(field) != ed25519.PublicKeySize {
				return ErrHandshakeInvalidLength
			}
			m.publicKey = append(m.publicKey[:0], field...)

		case metaPriority:
			if len(field) != 1 {
				return ErrHandshakeInvalidLength
			}
			m.priority = field[0]

		case metaNonce: // yggtail: authenticated handshake challenge.
			if len(field) != linkNonceSize {
				return ErrHandshakeInvalidLength
			}
			m.nonce = append(m.nonce[:0], field...)
		default:
			if suite.InlineKeySize() != 0 {
				return ErrHandshakeInvalidLength
			}
		}
		bs = bs[oplen:]
	}
	if len(bs) != 0 || suite.InlineKeySize() != 0 && len(seen) != 5 {
		return ErrHandshakeInvalidLength
	}

	hasher, err := blake2b.New512(password)
	if err != nil {
		return ErrHandshakeInvalidPassword
	}
	n, err := hasher.Write(m.publicKey)
	if err != nil || n != ed25519.PublicKeySize {
		return ErrHandshakeHashFailure
	}
	hash := hasher.Sum(nil)
	if !suite.Verify(types.NodeID(m.publicKey), m.signerPublic(), metadataIdentityContext(suite), hash, sig) {
		return ErrHandshakeIncorrectPassword
	}
	return nil
}

// Checks that the "meta" bytes and the version numbers are the expected values.
// yggtail: the expected versions come from base, which depends on AuthenticatedHandshake.
func (m *version_metadata) check(base version_metadata) bool {
	switch {
	case m.majorVer != base.majorVer:
		return false
	case m.minorVer != base.minorVer:
		return false
	case len(m.publicKey) != ed25519.PublicKeySize:
		return false
	default:
		return true
	}
}
