package hybrid

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

var testSender = types.NodeID{1}
var testReceiver = types.NodeID{2}

func testProbe(parent *Parent) []byte {
	p := make([]byte, 131)
	p[0], p[1] = 1, 1
	copy(p[3:35], testSender[:])
	copy(p[35:67], testReceiver[:])
	p[83] = 3
	if parent != nil {
		p[2] = 1
		copy(p[67:83], parent.ID[:])
		mac := hmac.New(sha256.New, parent.Receive[:])
		mac.Write(p)
		p = append(p, mac.Sum(nil)[:16]...)
	}
	return p
}

func TestCookieWireAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewCookieService()
	p := testProbe(nil)
	reply := s.Answer(now, testReceiver, testSender, p, nil, nil)
	if len(reply) != 131 || reply[1] != 2 {
		t.Fatal("invalid Cookie framing")
	}
	mac := hmac.New(sha256.New, s.secret[:])
	mac.Write([]byte("yt-cookie-v1"))
	mac.Write(p[:99])
	mac.Write(binary.BigEndian.AppendUint64(nil, 100))
	if !hmac.Equal(mac.Sum(nil), reply[99:]) {
		t.Fatal("wrong Cookie preimage")
	}
	reply[1] = 3
	for _, tc := range []struct {
		seconds int
		valid   bool
	}{{0, true}, {19, true}, {20, false}} {
		if s.ValidInitCookie(now.Add(time.Duration(tc.seconds)*time.Second), reply) != tc.valid {
			t.Fatalf("cookie at +%ds", tc.seconds)
		}
	}
	for _, i := range []int{2, 3, 35, 67, 83, 99} {
		reply[i] ^= 1
		if s.ValidInitCookie(now, reply) {
			t.Fatalf("accepted modified byte %d", i)
		}
		reply[i] ^= 1
	}
}

func TestCookieIsolation(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewCookieService()
	parent := Parent{ID: EpochID{1}, Receive: [32]byte{2}, Send: [32]byte{3}}
	var budget PeerCookieBudget
	answer := func(packet []byte) []byte { return s.Answer(now, testReceiver, testSender, packet, &parent, &budget) }
	p := testProbe(nil)
	for i := range 4097 {
		if ok := answer(p) != nil; ok != (i < 4096) {
			t.Fatalf("setup packet %d", i)
		}
	}
	r := testProbe(&parent)
	badTag := bytes.Clone(r)
	badTag[len(r)-1] ^= 1
	oldParent := parent
	oldParent.ID[0]++
	for i := 0; i < 256; i++ {
		if answer(badTag) != nil || answer(testProbe(&oldParent)) != nil {
			t.Fatal("accepted invalid rekey")
		}
	}
	for i := range 9 {
		reply := answer(r)
		if (reply != nil) != (i < 8) {
			t.Fatalf("rekey packet %d", i)
		}
		if reply != nil {
			mac := hmac.New(sha256.New, parent.Send[:])
			mac.Write(reply[:131])
			if len(reply) != 147 || !hmac.Equal(mac.Sum(nil)[:16], reply[131:]) {
				t.Fatal("wrong rekey reply MAC")
			}
		}
	}
	now = now.Add(125 * time.Millisecond)
	if answer(r) == nil || answer(r) != nil {
		t.Fatal("per-ID refill")
	}
}

func TestGlobalRekeyCookieBudget(t *testing.T) {
	s := NewCookieService()
	now := time.Unix(1000, 0)
	parent := Parent{ID: EpochID{1}}
	for i := range 17 {
		var budget PeerCookieBudget
		id := types.NodeID{10 + byte(i)}
		p := testProbe(&parent)
		copy(p[3:35], id[:])
		copy(p[131:], outerTag(&parent.Receive, p[:131]))
		for range 8 {
			if ok := s.Answer(now, testReceiver, id, p, &parent, &budget) != nil; ok != (i < 16) {
				t.Fatalf("peer %d", i)
			}
		}
	}
	if s.Answer(now, testReceiver, testSender, testProbe(nil), nil, nil) == nil {
		t.Fatal("rekeys consumed setup budget")
	}
}

func FuzzCookieProbe(f *testing.F) {
	parent := Parent{ID: EpochID{1}}
	f.Add(testProbe(nil))
	f.Add(testProbe(&parent))
	f.Fuzz(func(t *testing.T, p []byte) {
		s := NewCookieService()
		var b PeerCookieBudget
		reply := s.Answer(time.Unix(1000, 0), testReceiver, testSender, p, &parent, &b)
		if reply == nil {
			return
		}
		expected := testProbe(nil)
		if p[2] == rekey {
			expected = testProbe(&parent)
		}
		copy(expected[83:99], p[83:99])
		if p[2] == rekey {
			copy(expected[131:], outerTag(&parent.Receive, expected[:131]))
		}
		if len(reply) != len(p) || !bytes.Equal(p, expected) {
			t.Fatal("accepted malformed Probe")
		}
	})
}

func TestUninitializedCookieService(t *testing.T) {
	var uninitialized CookieService
	now := time.Unix(1000, 0)
	p := testProbe(nil)
	if uninitialized.Answer(now, testReceiver, testSender, p, nil, nil) != nil {
		t.Fatal("uninitialized service answered Probe")
	}
	known := CookieService{secret: new([32]byte)}
	init := known.Answer(now, testReceiver, testSender, p, nil, nil)
	init[1] = 3
	if uninitialized.ValidInitCookie(now, init) {
		t.Fatal("uninitialized service accepted known-key Cookie")
	}
}
