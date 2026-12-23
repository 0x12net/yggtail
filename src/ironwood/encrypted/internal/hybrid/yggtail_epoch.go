package hybrid

import (
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const receiveOverlap = 2 * time.Second

// Epoch holds the traffic state of a candidate or confirmed session.
// A candidate has no Lifetime until it is confirmed. The owning session
// actor serializes all accesses to this object; see TrafficDirection for the
// one part of the work that may run outside.
type Epoch struct {
	ID            EpochID
	Lifetime      *Lifetime
	send, receive *TrafficDirection
	parent        Parent
}

// NewEpoch constructs traffic state in the local role. The caller owns the
// supplied secrets and clears them when confirmation no longer needs them.
func NewEpoch(h Header, secrets *Secrets, local types.NodeID) (*Epoch, error) {
	if secrets == nil || !h.valid() {
		return nil, errExchange
	}
	var send, receive Direction
	var remote types.NodeID
	switch local {
	case h.Initiator:
		send, receive = secrets.Initiator, secrets.Responder
		remote = h.Responder
	case h.Responder:
		send, receive = secrets.Responder, secrets.Initiator
		remote = h.Initiator
	default:
		return nil, errExchange
	}
	tx, err := NewTrafficDirection(send, secrets.Epoch, local, remote)
	if err != nil {
		return nil, err
	}
	rx, err := NewTrafficDirection(receive, secrets.Epoch, remote, local)
	if err != nil {
		tx.Discard()
		return nil, err
	}
	return &Epoch{ID: secrets.Epoch, send: tx, receive: rx,
		parent: Parent{ID: secrets.Epoch, Send: send.Rekey, Receive: receive.Rekey}}, nil
}

// Open verifies a candidate packet before confirmation or a confirmed packet
// after the owning EpochSet has enforced its receive deadline. Promotion
// retains this same receive direction and its replay window.
func (e *Epoch) Open(packet []byte, mtu int) ([]byte, error) {
	if e.receive == nil {
		return nil, errData
	}
	return e.receive.Open(packet, mtu)
}

func (e *Epoch) disableSend() {
	if e.send != nil {
		e.send.Discard()
		e.send = nil
	}
	e.parent = Parent{}
}

// Discard erases both traffic directions and all rekey material.
func (e *Epoch) Discard() {
	e.disableSend()
	if e.receive != nil {
		e.receive.Discard()
		e.receive = nil
	}
	e.Lifetime = nil
	e.ID = EpochID{}
}

type retainedEpoch struct {
	epoch   *Epoch
	expires time.Time
}

// EpochSet stores one confirmed epoch and the previous receive-only epoch
// for a peer. Its zero value has no keys. Call Tick before each event.
type EpochSet struct {
	Current *Epoch
	old     retainedEpoch
}

func (s *EpochSet) Parent() *Parent {
	if s.Current == nil || s.Current.send == nil || !s.Current.Lifetime.CanSend() {
		return nil
	}
	return &s.Current.parent
}

func (s *EpochSet) Contains(id EpochID) bool {
	return (s.Current != nil && s.Current.ID == id) || (s.old.epoch != nil && s.old.epoch.ID == id)
}

// Promote installs candidate traffic state atomically in the actor. It
// retains the old receive replay window for up to two seconds. The caller
// checks admission, attempt deadline and matching parent before promotion.
func (s *EpochSet) Promote(now time.Time, mode byte, candidate *Epoch) bool {
	if candidate == nil || candidate.Lifetime != nil || candidate.send == nil || candidate.receive == nil || s.Contains(candidate.ID) {
		return false
	}
	switch mode {
	case setup:
		candidate.Lifetime = NewLifetime(now)
	case rekey:
		if s.Current == nil || s.Current.Lifetime == nil {
			return false
		}
		lifetime := *s.Current.Lifetime
		if !lifetime.InstallRekey(now) {
			return false
		}
		candidate.Lifetime = &lifetime
	default:
		return false
	}
	if s.old.epoch != nil {
		s.old.epoch.Discard()
	}
	s.old = retainedEpoch{}
	if s.Current != nil {
		old := s.Current
		old.disableSend()
		if old.receive != nil && old.Lifetime.CanReceive() {
			deadline := old.Lifetime.lastActivity.Add(idleReceiveTimeout)
			s.old = retainedEpoch{epoch: old, expires: minTime(now.Add(receiveOverlap), deadline)}
		} else {
			old.Discard()
		}
	}
	s.Current = candidate
	return true
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Tick applies deadlines and sender counter limits before any crypto. A
// nonnegative prospectiveBytes checks a proposed write against hard limits.
func (s *EpochSet) Tick(now time.Time, prospectiveBytes int, demand bool) LifetimeAction {
	if s.old.epoch != nil && !now.Before(s.old.expires) {
		s.old.epoch.Discard()
		s.old = retainedEpoch{}
	}
	if s.Current == nil {
		return LifetimeAction{StartSetup: demand}
	}
	e := s.Current
	soft, hard := false, false
	if e.send != nil {
		soft = e.send.NeedsRekey()
		hard = e.send.next >= hardPackets || e.send.plaintextBytes >= hardBytes
		if prospectiveBytes >= 0 {
			hard = hard || !e.send.CanSeal(prospectiveBytes)
		}
	}
	action := e.Lifetime.Tick(now, soft, hard, demand)
	if action.DisableSend {
		e.disableSend()
	}
	if action.EraseReceive {
		e.Discard()
		s.Current = nil
	}
	return action
}

// Reserve consumes one nonce and counts the packet before it is sealed and
// before any router write. The caller first applies Tick with the prospective
// plaintext size.
func (s *EpochSet) Reserve(now time.Time, n, mtu int) (*packetCipher, error) {
	e := s.Current
	if e == nil || e.send == nil || !e.Lifetime.CanSend() {
		return nil, errData
	}
	c, err := e.send.Reserve(n, mtu)
	if err != nil {
		return nil, err
	}
	e.Lifetime.Sent(now, n != 0)
	return c, nil
}

// Seal reserves and seals in one step.
func (s *EpochSet) Seal(now time.Time, plain []byte, mtu int) ([]byte, error) {
	c, err := s.Reserve(now, len(plain), mtu)
	if err != nil {
		return nil, err
	}
	return c.seal(plain), nil
}

// Check finds the current or retained epoch of a packet and tests its replay
// window. It changes nothing. The owner may run the cipher of the result outside
// the serialization.
func (s *EpochSet) Check(now time.Time, packet []byte, mtu int) (*opening, error) {
	if len(packet) < DataOverhead {
		return nil, errData
	}
	var d *TrafficDirection
	id := EpochID(packet[2:18])
	if s.Current != nil && s.Current.ID == id && s.Current.Lifetime.CanReceive() {
		d = s.Current.receive
	} else if s.old.epoch != nil && now.Before(s.old.expires) && s.old.epoch.ID == id {
		d = s.old.epoch.receive
	}
	if d == nil {
		return nil, errData
	}
	return d.Check(packet, mtu)
}

// Accept marks an authenticated packet as received. It fails if its epoch was
// erased or expired since Check, or if another copy was accepted first. An
// epoch replaced since then counts as the retained one. The returned Lifetime
// is the one the packet may refresh: nil for the retained epoch and for a
// current one whose sending deadline passed before the owner could apply it.
func (s *EpochSet) Accept(now time.Time, o *opening) (*Lifetime, bool) {
	switch {
	case s.Current != nil && s.Current.receive == o.direction:
		l := s.Current.Lifetime
		if !l.CanReceive() || now.Sub(l.lastActivity) >= idleReceiveTimeout || !o.direction.accept(o.seq) {
			return nil, false
		}
		if l.sendExpired(now) {
			return nil, true
		}
		return l, true
	case s.old.epoch != nil && s.old.epoch.receive == o.direction && now.Before(s.old.expires):
		return nil, o.direction.accept(o.seq)
	}
	return nil, false
}

// Open authenticates current or retained receive traffic. Only fresh current
// data affects liveness and idle deadlines. Empty plaintext is a keepalive
// and must be consumed by the caller rather than delivered to the application.
func (s *EpochSet) Open(now time.Time, packet []byte, mtu int) ([]byte, error) {
	return s.openAuthorized(now, packet, mtu, func([]byte) bool { return true })
}

func (s *EpochSet) openAuthorized(now time.Time, packet []byte, mtu int, allowed func([]byte) bool) ([]byte, error) {
	o, err := s.Check(now, packet, mtu)
	if err != nil {
		return nil, err
	}
	plain, err := o.open(packet)
	if err != nil {
		return nil, err
	}
	lifetime, ok := s.Accept(now, o)
	if !ok {
		return nil, errData
	}
	if lifetime != nil {
		lifetime.Received(now, len(plain) != 0 && allowed(plain))
	}
	return plain, nil
}

func (s *EpochSet) Discard() {
	if s.Current != nil {
		s.Current.Discard()
	}
	if s.old.epoch != nil {
		s.old.epoch.Discard()
	}
	*s = EpochSet{}
}
