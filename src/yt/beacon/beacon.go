// Package beacon encrypts multicast advertisements for members of a yggtail network.
package beacon

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"path"
	"regexp"
	"sync/atomic"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	label   = "yggtail-beacon-v1"
	version = 2
	// plainSize is version(2) || port(2) || sender key(32).
	plainSize = 4 + ed25519.PublicKeySize
)

type Service struct {
	id        [3]byte
	ad        []byte
	self      ed25519.PublicKey
	member    func(ed25519.PublicKey) bool
	boxes     atomic.Pointer[[]cipher.AEAD]
	multicast *multicast.Multicast
}

func matches(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// Start advertises this node to members; a beacon is dialed only if member accepts its sender key.
func Start(c *core.Core, logger core.Logger, cfg config.Multicast, id string, roots []string, member func(ed25519.PublicKey) bool) (*Service, error) {
	if !manifest.ValidID(id) {
		return nil, errors.New("invalid network id")
	}
	raw, _ := manifest.RawID(id)
	s := &Service{id: raw, ad: append([]byte(label), raw[:]...), self: c.PublicKey(), member: member}
	if err := s.Update(roots); err != nil {
		return nil, err
	}
	filter := func(iface string) bool {
		return !matches(cfg.Exclude, iface) && (len(cfg.Include) == 0 || matches(cfg.Include, iface))
	}
	var err error
	s.multicast, err = multicast.New(c, logger,
		multicast.GroupAddress("[ff02::fd5a]:9001"),
		multicast.InterfaceFilter(filter),
		multicast.MulticastInterface{Regex: regexp.MustCompile(".*"), Listen: cfg.Enabled, Beacon: cfg.Enabled},
		multicast.BeaconCodec{Encode: s.encode, Decode: s.decode})
	if err != nil {
		return nil, err
	}
	return s, nil
}
func (s *Service) Update(roots []string) error {
	if err := manifest.ValidateRoots(roots); err != nil {
		return err
	}
	boxes := make([]cipher.AEAD, 0, len(roots))
	for _, root := range roots {
		pk, _ := keys.ParsePublic(root)
		material := append([]byte(label), pk...)
		material = append(material, s.id[:]...)
		key := blake2b.Sum256(material)
		aead, err := chacha20poly1305.NewX(key[:])
		if err != nil {
			return err
		}
		boxes = append(boxes, aead)
	}
	s.boxes.Store(&boxes)
	return nil
}
func (s *Service) Close() error { return s.multicast.Stop() }
func (s *Service) encode(port uint16) [][]byte {
	if port == 0 {
		return nil
	}
	var plain [plainSize]byte
	binary.BigEndian.PutUint16(plain[:], version)
	binary.BigEndian.PutUint16(plain[2:], port)
	copy(plain[4:], s.self)
	var result [][]byte
	for _, box := range *s.boxes.Load() {
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := rand.Read(nonce); err != nil {
			continue
		}
		result = append(result, box.Seal(nonce, nonce, plain[:], s.ad))
	}
	return result
}

// decode opens a v2 beacon and decides to dial only a member key other than ours.
func (s *Service) decode(pkt []byte) (uint16, ed25519.PublicKey, bool) {
	const n = chacha20poly1305.NonceSizeX
	if len(pkt) != n+plainSize+chacha20poly1305.Overhead {
		return 0, nil, false
	}
	for _, box := range *s.boxes.Load() {
		plain, err := box.Open(nil, pkt[:n], pkt[n:], s.ad)
		if err != nil {
			continue
		}
		port, key := binary.BigEndian.Uint16(plain[2:]), ed25519.PublicKey(plain[4:])
		return port, key, binary.BigEndian.Uint16(plain) == version && port != 0 && !key.Equal(s.self) && s.member(key)
	}
	return 0, nil, false
}
