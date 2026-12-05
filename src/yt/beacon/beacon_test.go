package beacon

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func codec(t *testing.T, id [3]byte, self byte, member func(ed25519.PublicKey) bool, roots ...string) *Service {
	t.Helper()
	s := &Service{id: id, ad: append([]byte(label), id[:]...), self: bytes.Repeat([]byte{self}, ed25519.PublicKeySize), member: member}
	if err := s.Update(roots); err != nil {
		t.Fatal(err)
	}
	return s
}
func anyKey(ed25519.PublicKey) bool { return true }

func TestCodecAndRotation(t *testing.T) {
	const port = 23235
	a, b := strings.Repeat("12", 32), strings.Repeat("34", 32)
	id := [3]byte{0xa1, 0xb2, 0xc3}
	old, rotation, newer, other := codec(t, id, 1, anyKey, a), codec(t, id, 2, anyKey, a, b), codec(t, id, 3, anyKey, b), codec(t, [3]byte{0xa1, 0xb2, 0xc5}, 4, anyKey, a)
	pkts := rotation.encode(port)
	if len(pkts) != 2 || len(pkts[0]) != 76 || bytes.Equal(pkts[0], rotation.encode(port)[0]) {
		t.Fatal("invalid nonce or packet shape")
	}
	for i, s := range []*Service{old, newer} {
		if p, key, ok := s.decode(pkts[i]); !ok || p != port || !key.Equal(rotation.self) {
			t.Fatal(p, key, ok)
		}
		if _, _, ok := s.decode(pkts[1-i]); ok {
			t.Fatal("foreign root accepted")
		}
	}
	if _, _, ok := other.decode(pkts[0]); ok {
		t.Fatal("foreign id accepted")
	}
	original := bytes.Clone(pkts[0])
	for i := range original {
		pkt := bytes.Clone(original)
		pkt[i] ^= 1
		if _, _, ok := old.decode(pkt); ok {
			t.Fatal("tampered beacon accepted", i)
		}
	}
	for _, length := range []int{0, 44, 75, 77, 1024} {
		if _, _, ok := old.decode(make([]byte, length)); ok {
			t.Fatal(length)
		}
	}
	if err := old.Update([]string{b}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := old.decode(original); ok {
		t.Fatal("removed root still accepted")
	}
}

func TestDialDecision(t *testing.T) {
	root, id := strings.Repeat("12", 32), [3]byte{0xa1, 0xb2, 0xc3}
	var members [][]byte
	member := func(k ed25519.PublicKey) bool {
		for _, m := range members {
			if bytes.Equal(m, k) {
				return true
			}
		}
		return false
	}
	sender, receiver := codec(t, id, 1, anyKey, root), codec(t, id, 2, member, root)
	pkt := sender.encode(23235)[0]
	if _, key, ok := receiver.decode(pkt); ok || !key.Equal(sender.self) {
		t.Fatal("non-member key dialed")
	}
	members = append(members, sender.self)
	if _, _, ok := receiver.decode(pkt); !ok {
		t.Fatal("member key not dialed")
	}
	if _, _, ok := sender.decode(pkt); ok {
		t.Fatal("own beacon dialed")
	}

	// A v1 beacon (version 1, port only) and a v1 plaintext padded to v2 size are ignored.
	box := (*receiver.boxes.Load())[0]
	seal := func(plain []byte) []byte {
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		_, _ = rand.Read(nonce)
		return box.Seal(nonce, nonce, plain, receiver.ad)
	}
	v1 := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, 1), 23235)
	if pkt := seal(v1); len(pkt) != 44 {
		t.Fatal(len(pkt))
	} else if _, _, ok := receiver.decode(pkt); ok {
		t.Fatal("v1 beacon accepted")
	}
	if _, _, ok := receiver.decode(seal(append(v1, sender.self...))); ok {
		t.Fatal("version 1 accepted")
	}
	if _, _, ok := receiver.decode(seal(append(binary.BigEndian.AppendUint16(nil, 2), append([]byte{0, 0}, sender.self...)...))); ok {
		t.Fatal("zero port accepted")
	}
}
