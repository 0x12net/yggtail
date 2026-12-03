// Package beacon encrypts multicast advertisements for members of a yggtail network.
package beacon

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"path"
	"regexp"
	"strconv"
	"sync/atomic"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

const label = "yggtail-beacon-v1"

type Service struct {
	id        byte
	ad        []byte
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
func Start(c *core.Core, logger core.Logger, cfg config.Multicast, id string, roots []string) (*Service, error) {
	if !manifest.ValidID(id) {
		return nil, errors.New("invalid network id")
	}
	i, _ := strconv.ParseUint(id, 16, 8)
	s := &Service{id: byte(i), ad: append([]byte(label), byte(i))}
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
		material = append(material, s.id)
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
	var plain [4]byte
	binary.BigEndian.PutUint16(plain[:], 1)
	binary.BigEndian.PutUint16(plain[2:], port)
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
func (s *Service) decode(pkt []byte) (uint16, bool) {
	const n = chacha20poly1305.NonceSizeX
	if len(pkt) != n+4+chacha20poly1305.Overhead {
		return 0, false
	}
	for _, box := range *s.boxes.Load() {
		plain, err := box.Open(nil, pkt[:n], pkt[n:], s.ad)
		if err != nil {
			continue
		}
		port := binary.BigEndian.Uint16(plain[2:])
		return port, binary.BigEndian.Uint16(plain) == 1 && port != 0
	}
	return 0, false
}
