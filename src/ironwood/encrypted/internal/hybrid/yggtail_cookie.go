// Package hybrid implements the endpoint session protocol in spec 6.8.
package hybrid

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	version    = 1
	probe      = 1
	cookie     = 2
	setup      = 0
	rekey      = 1
	headerSize = 99
	probeSize  = headerSize + sha256.Size
	tagSize    = 16
)

type EpochID [16]byte

// Parent contains the current peer epoch's local receive and send rekey keys.
// The session manager owns its lifetime.
type Parent struct {
	ID            EpochID
	Receive, Send [32]byte
}

// PeerCookieBudget belongs to one admitted ID across epoch replacements.
// The zero value is ready for use by one CookieService.
type PeerCookieBudget struct{ bucket bucket }

type bucket struct {
	last   time.Time
	credit int64 // nanoseconds of tokens; one token costs one second
}

func (b *bucket) refill(now time.Time, rate int64) {
	capacity := rate * int64(time.Second)
	if b.last.IsZero() {
		b.credit = capacity
	} else {
		elapsed := now.Sub(b.last)
		if elapsed <= 0 {
			return
		}
		b.credit = min(capacity, b.credit+rate*int64(min(elapsed, time.Second)))
	}
	b.last = now
}

// CookieService is shared by all sessions on a node. Answer is called after
// membership admission. No setup Probe creates or consults a per-peer bucket.
type CookieService struct {
	secret                   *[32]byte
	mu                       sync.Mutex
	setupBudget, rekeyBudget bucket
}

func NewCookieService() *CookieService {
	s := &CookieService{secret: new([32]byte)}
	rand.Read(s.secret[:])
	return s
}

func (s *CookieService) allow(now time.Time, peer *PeerCookieBudget) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	global, rate := &s.setupBudget, int64(4096)
	if peer != nil {
		global, rate = &s.rekeyBudget, 128
		peer.bucket.refill(now, 8)
		if peer.bucket.credit < int64(time.Second) {
			return false
		}
	}
	global.refill(now, rate)
	if global.credit < int64(time.Second) {
		return false
	}
	global.credit -= int64(time.Second)
	if peer != nil {
		peer.bucket.credit -= int64(time.Second)
	}
	return true
}

func outerTag(key *[32]byte, flight []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(flight)
	return mac.Sum(nil)[:tagSize]
}

func (s *CookieService) value(header []byte, slot uint64) []byte {
	mac := hmac.New(sha256.New, s.secret[:])
	mac.Write([]byte("yt-cookie-v1"))
	mac.Write([]byte{version, probe})
	mac.Write(header[2:headerSize])
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], slot)
	mac.Write(counter[:])
	return mac.Sum(nil)
}

// Answer validates the exact Probe, its sender role and, for rekey, the
// current parent and outer MAC before charging the corresponding budget.
// The caller supplies a stable snapshot of the admitted peer's current parent
// and its persistent rate bucket, or nil when there is no current epoch.
func (s *CookieService) Answer(now time.Time, local, source types.NodeID, packet []byte, parent *Parent, budget *PeerCookieBudget) []byte {
	if s.secret == nil || len(packet) < probeSize || packet[0] != version || packet[1] != probe || local == source ||
		!bytes.Equal(packet[3:35], source[:]) || !bytes.Equal(packet[35:67], local[:]) {
		return nil
	}
	mode := packet[2]
	switch mode {
	case setup:
		if len(packet) != probeSize || EpochID(packet[67:83]) != (EpochID{}) {
			return nil
		}
		budget = nil
	case rekey:
		if len(packet) != probeSize+tagSize || parent == nil || budget == nil || parent.ID == (EpochID{}) || EpochID(packet[67:83]) != parent.ID {
			return nil
		}
	default:
		return nil
	}
	if [32]byte(packet[headerSize:probeSize]) != ([32]byte{}) {
		return nil
	}
	if mode == rekey && !hmac.Equal(packet[probeSize:], outerTag(&parent.Receive, packet[:probeSize])) {
		return nil
	}
	if !s.allow(now, budget) {
		return nil
	}
	reply := make([]byte, headerSize, len(packet))
	copy(reply, packet[:headerSize])
	reply[1] = cookie
	reply = append(reply, s.value(reply, uint64(now.Unix()/10))...)
	if mode == rekey {
		reply = append(reply, outerTag(&parent.Send, reply)...)
	}
	return reply
}

// ValidInitCookie checks the cookie in an already size- and role-checked Init.
// Its preimage uses the same header fields as the corresponding Probe.
func (s *CookieService) ValidInitCookie(now time.Time, init []byte) bool {
	_, ok := s.InitCookieSlot(now, init)
	return ok
}

// InitCookieSlot returns the matched slot for spent-attempt expiry.
func (s *CookieService) InitCookieSlot(now time.Time, init []byte) (uint64, bool) {
	if s.secret == nil || len(init) < probeSize || init[0] != version || init[1] != 3 {
		return 0, false
	}
	slot := uint64(now.Unix() / 10)
	got := init[headerSize:probeSize]
	current := hmac.Equal(got, s.value(init, slot))
	previous := hmac.Equal(got, s.value(init, slot-1))
	if current {
		return slot, true
	}
	return slot - 1, previous
}
