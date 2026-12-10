package hybrid

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	attemptTimeout    = 8 * time.Second
	initialRetransmit = 250 * time.Millisecond
	maxRetransmit     = 2 * time.Second
	ackCacheTimeout   = 10 * time.Second
)

// Flight describes a size- and role-checked handshake packet. Body contains
// the complete untagged wire bytes, including the handshake header.
type Flight struct {
	Header       Header
	Kind         byte
	Body, Packet []byte
}

// ParseFlight performs cheap structural checks before any signature work or
// state allocation. The returned slices borrow the input buffer.
func ParseFlight(local, source types.NodeID, suite types.IdentitySuite, packet []byte) (Flight, bool) {
	if len(packet) < headerSize || packet[0] != version || packet[2] > rekey {
		return Flight{}, false
	}
	h := Header{Mode: packet[2], Initiator: types.NodeID(packet[3:35]), Responder: types.NodeID(packet[35:67]), Parent: EpochID(packet[67:83]), Attempt: EpochID(packet[83:99])}
	if !h.valid() {
		return Flight{}, false
	}
	kind := packet[1]
	var bodySize int
	switch kind {
	case probe, initType, finishType:
		if source != h.Initiator || local != h.Responder {
			return Flight{}, false
		}
	case cookie, replyType, ackType:
		if source != h.Responder || local != h.Initiator {
			return Flight{}, false
		}
	default:
		return Flight{}, false
	}
	switch kind {
	case probe, cookie, finishType, ackType:
		bodySize = 32
	case initType:
		bodySize = initBodySize + suite.InlineKeySize() + suite.SignatureSize()
	case replyType:
		bodySize = replyBodySize + suite.InlineKeySize() + suite.SignatureSize()
	}
	size := headerSize + bodySize
	total := size
	if h.Mode == rekey {
		total += tagSize
	}
	if len(packet) != total {
		return Flight{}, false
	}
	if kind == probe && [32]byte(packet[headerSize:size]) != ([32]byte{}) {
		return Flight{}, false
	}
	return Flight{Header: h, Kind: kind, Body: packet[:size], Packet: packet}, true
}

// Authenticate must precede the use of reserved rekey resources. A setup
// flight is structurally valid here; its later cookie/signature checks remain
// mandatory.
func (f Flight) Authenticate(parent *Parent) bool {
	if f.Header.Mode == setup {
		return true
	}
	return parent != nil && parent.ID == f.Header.Parent &&
		hmac.Equal(f.Packet[len(f.Body):], outerTag(&parent.Receive, f.Body))
}

// MarshalFlight attaches a mode 1 MAC to the complete untagged flight.
func MarshalFlight(h Header, body []byte, parent *Parent) ([]byte, error) {
	if len(body) < headerSize || !h.valid() || !bytes.Equal(body[:headerSize], h.wire(body[1])) {
		return nil, errExchange
	}
	out := bytes.Clone(body)
	if h.Mode == rekey {
		if parent == nil || parent.ID != h.Parent {
			return nil, errExchange
		}
		out = append(out, outerTag(&parent.Send, out)...)
	}
	return out, nil
}

// NewHeader constructs a locally initiated exchange with fresh attempt ID.
func NewHeader(local, peer types.NodeID, parent EpochID) Header {
	h := Header{Initiator: local, Responder: peer, Parent: parent}
	if parent != (EpochID{}) {
		h.Mode = rekey
	}
	rand.Read(h.Attempt[:])
	return h
}

// Attempt belongs to the serialized session manager. It owns its ephemeral
// material, candidate secrets and cached flights until confirmation or expiry.
type Attempt struct {
	Header    Header
	Ephemeral *Ephemeral
	Secrets   *Secrets
	Candidate *Epoch
	Init      []byte

	local       types.NodeID
	deadline    time.Time
	nextRetry   time.Time
	delay       time.Duration
	expected    byte
	incoming    [32]byte
	hasIncoming bool
	outgoing    []byte
}

func NewAttempt(now time.Time, h Header, local types.NodeID) *Attempt {
	if !h.valid() || local != h.Initiator && local != h.Responder {
		return nil
	}
	a := &Attempt{Header: h, local: local, deadline: now.Add(attemptTimeout)}
	if local == h.Initiator {
		a.expected = cookie
	} else {
		a.expected = initType
	}
	return a
}

func (a *Attempt) Expired(now time.Time) bool { return !now.Before(a.deadline) }
func (a *Attempt) Expected(kind byte) bool    { return kind == a.expected && kind != 0 }
func (a *Attempt) WaitingForAck() bool        { return a.expected == ackType }
func (a *Attempt) Deadline() time.Time        { return a.deadline }

// RecordFlight records a newly authenticated transition. For the initiator's
// first Probe pass nil incoming. expectedKind is zero for the final flight.
// Only successful transitions reset the retransmission backoff.
func (a *Attempt) RecordFlight(now time.Time, incoming, outgoing []byte, expectedKind byte) {
	a.hasIncoming = len(incoming) >= headerSize && incoming[0] == version &&
		(incoming[1] == initType || incoming[1] == replyType || incoming[1] == finishType)
	a.incoming = sha256.Sum256(incoming)
	a.outgoing = bytes.Clone(outgoing)
	a.expected = expectedKind
	a.delay = initialRetransmit
	a.nextRetry = now.Add(a.delay)
}

// Duplicate returns a clone of the cached response only for a byte-identical
// prior authenticated flight, represented by its SHA-256 digest.
func (a *Attempt) Duplicate(now time.Time, incoming []byte) []byte {
	if a.Expired(now) || !a.hasIncoming || a.incoming != sha256.Sum256(incoming) {
		return nil
	}
	return bytes.Clone(a.outgoing)
}

// Retry returns the last flight when due and doubles its retry interval,
// independently of duplicate-driven retransmission.
func (a *Attempt) Retry(now time.Time) []byte {
	if a.Expired(now) || a.expected == 0 || len(a.outgoing) == 0 || now.Before(a.nextRetry) {
		return nil
	}
	a.delay = min(a.delay*2, maxRetransmit)
	a.nextRetry = now.Add(a.delay)
	return bytes.Clone(a.outgoing)
}

// Discard clears an unpromoted attempt. The caller transfers Candidate
// ownership by setting it to nil after a successful EpochSet.Promote.
func (a *Attempt) Discard() {
	if a.Candidate != nil {
		a.Candidate.Discard()
	}
	if a.Ephemeral != nil {
		a.Ephemeral.Discard()
	}
	if a.Secrets != nil {
		*a.Secrets = Secrets{}
	}
	clear(a.Init)
	clear(a.outgoing)
	*a = Attempt{}
}

// AckCache remembers the exact accepted Finish even when its parent has
// been replaced. Callers must check admission before requesting the Ack.
type AckCache struct {
	finish  [32]byte
	ack     []byte
	expires time.Time
}

func NewAckCache(now time.Time, finish, ack []byte) *AckCache {
	return &AckCache{finish: sha256.Sum256(finish), ack: bytes.Clone(ack), expires: now.Add(ackCacheTimeout)}
}

func (c *AckCache) Expired(now time.Time) bool { return !now.Before(c.expires) }
func (c *AckCache) Response(now time.Time, finish []byte) []byte {
	if c == nil || c.Expired(now) || c.finish != sha256.Sum256(finish) {
		return nil
	}
	return bytes.Clone(c.ack)
}
