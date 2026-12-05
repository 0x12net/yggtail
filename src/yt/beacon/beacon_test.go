package beacon

import (
	"bytes"
	"strings"
	"testing"
)

func TestCodecAndRotation(t *testing.T) {
	const port = 23235
	a, b := strings.Repeat("12", 32), strings.Repeat("34", 32)
	codec := func(id [3]byte, roots ...string) *Service {
		t.Helper()
		s := &Service{id: id, ad: append([]byte(label), id[:]...)}
		if err := s.Update(roots); err != nil {
			t.Fatal(err)
		}
		return s
	}
	old, rotation, newer, other := codec([3]byte{0xa1, 0xb2, 0xc3}, a), codec([3]byte{0xa1, 0xb2, 0xc3}, a, b), codec([3]byte{0xa1, 0xb2, 0xc3}, b), codec([3]byte{0xa1, 0xb2, 0xc5}, a)
	pkts := rotation.encode(port)
	if len(pkts) != 2 || len(pkts[0]) != 44 || bytes.Equal(pkts[0], rotation.encode(port)[0]) {
		t.Fatal("invalid nonce or packet shape")
	}
	for i, s := range []*Service{old, newer} {
		if p, ok := s.decode(pkts[i]); !ok || p != port {
			t.Fatal(p, ok)
		}
		if _, ok := s.decode(pkts[1-i]); ok {
			t.Fatal("foreign root accepted")
		}
	}
	if _, ok := other.decode(pkts[0]); ok {
		t.Fatal("foreign id accepted")
	}
	original := bytes.Clone(pkts[0])
	for i := range original {
		pkt := bytes.Clone(original)
		pkt[i] ^= 1
		if _, ok := rotation.decode(pkt); ok {
			t.Fatal("tampered beacon accepted", i)
		}
	}
	for _, length := range []int{0, 43, 45, 1024} {
		if _, ok := old.decode(make([]byte, length)); ok {
			t.Fatal(length)
		}
	}
	if err := rotation.Update([]string{b}); err != nil {
		t.Fatal(err)
	}
	if _, ok := rotation.decode(original); ok {
		t.Fatal("removed root still accepted")
	}
}
