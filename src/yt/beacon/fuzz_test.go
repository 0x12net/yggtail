package beacon

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"golang.org/x/crypto/chacha20poly1305"
)

func fuzzServices(t testing.TB) (sender, receiver *Service) {
	roots := []keys.RootID{keys.RootID(strings.Repeat("12", 32)), keys.RootID(strings.Repeat("34", 32))}
	id := [3]byte{0xa1, 0xb2, 0xc3}
	member := func(k ed25519.PublicKey) bool { return k[0] != 0xee }
	mk := func(self byte) *Service {
		s := &Service{id: id, ad: append([]byte(label), id[:]...), self: bytes.Repeat([]byte{self}, ed25519.PublicKeySize), member: member}
		if err := s.Update(roots); err != nil {
			t.Fatal(err)
		}
		return s
	}
	return mk(1), mk(2)
}

func checkDecoded(t *testing.T, r *Service, port uint16, key ed25519.PublicKey, ok bool) {
	if ok && (port == 0 || len(key) != ed25519.PublicKeySize || key.Equal(r.self) || key[0] == 0xee) {
		t.Fatalf("dial decision for port %d key %x", port, key)
	}
}

// FuzzBeaconPacket feeds raw multicast packets to the receiver.
func FuzzBeaconPacket(f *testing.F) {
	sender, receiver := fuzzServices(f)
	for _, p := range sender.encode(23235) {
		f.Add(p)
		f.Add(p[:len(p)-1])
	}
	f.Add([]byte{})
	f.Add(make([]byte, chacha20poly1305.NonceSizeX+plainSize+chacha20poly1305.Overhead))
	f.Fuzz(func(t *testing.T, pkt []byte) {
		port, key, ok := receiver.decode(pkt)
		checkDecoded(t, receiver, port, key, ok)
	})
}

// FuzzBeaconPlaintext seals arbitrary plaintexts under a network key, so the
// fields after decryption are fuzzed too.
func FuzzBeaconPlaintext(f *testing.F) {
	sender, receiver := fuzzServices(f)
	var plain [plainSize]byte
	binary.BigEndian.PutUint16(plain[:], version)
	binary.BigEndian.PutUint16(plain[2:], 23235)
	copy(plain[4:], sender.self)
	f.Add(plain[:])
	self := bytes.Clone(plain[:])
	copy(self[4:], receiver.self)
	f.Add(self)
	f.Add(plain[:4])
	old := bytes.Clone(plain[:])
	old[1] = 3
	f.Add(old)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	f.Fuzz(func(t *testing.T, plain []byte) {
		box := (*receiver.boxes.Load())[1]
		pkt := box.Seal(bytes.Clone(nonce), nonce, plain, receiver.ad)
		port, key, ok := receiver.decode(pkt)
		checkDecoded(t, receiver, port, key, ok)
		want := len(plain) == plainSize && binary.BigEndian.Uint16(plain) == version && binary.BigEndian.Uint16(plain[2:]) != 0 &&
			!bytes.Equal(plain[4:], receiver.self) && plain[4] != 0xee
		if ok != want {
			t.Fatalf("decision %v for plaintext %x", ok, plain)
		}
		if ok && (port != binary.BigEndian.Uint16(plain[2:]) || !bytes.Equal(key, plain[4:])) {
			t.Fatalf("decoded port %d key %x from %x", port, key, plain)
		}
	})
}
