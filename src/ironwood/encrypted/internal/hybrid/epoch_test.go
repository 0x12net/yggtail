package hybrid

import (
	"bytes"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func epochPair(t *testing.T, mode byte, old, id EpochID) (*Epoch, *Epoch) {
	t.Helper()
	a, b := types.NodeID{1}, types.NodeID{2}
	h := Header{Mode: mode, Initiator: a, Responder: b, Parent: old}
	s := &Secrets{Epoch: id, Initiator: Direction{Key: [32]byte{1, id[0]}, Rekey: [32]byte{3, id[0]}},
		Responder: Direction{Key: [32]byte{2, id[0]}, Rekey: [32]byte{4, id[0]}}}
	left, err := NewEpoch(h, s, a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewEpoch(h, s, b)
	if err != nil {
		t.Fatal(err)
	}
	return left, right
}

func TestEpochPromotionAndOverlap(t *testing.T) {
	now := time.Now()
	a, b := new(EpochSet), new(EpochSet)
	left, right := epochPair(t, setup, EpochID{}, EpochID{1})
	if !a.Promote(now, setup, left) || !b.Promote(now, setup, right) {
		t.Fatal("setup promotion")
	}
	if *a.Parent() != (Parent{ID: EpochID{1}, Send: [32]byte{3, 1}, Receive: [32]byte{4, 1}}) || a.Parent().Send != b.Parent().Receive {
		t.Fatal("incorrect directional parent keys")
	}
	app := []byte("test")
	old1, err := a.Seal(now, app, 1280)
	if err != nil {
		t.Fatal(err)
	}
	old2, err := a.Seal(now, app, 1280)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := b.Open(now, old1, 1280); err != nil || !bytes.Equal(data, app) {
		t.Fatal("old current data")
	}
	at := now.Add(time.Second)
	newLeft, newRight := epochPair(t, rekey, EpochID{1}, EpochID{2})
	if !a.Promote(at, rekey, newLeft) || !b.Promote(at, rekey, newRight) {
		t.Fatal("rekey promotion")
	}
	if left.send != nil || left.parent != (Parent{}) {
		t.Fatal("old send or rekey keys retained")
	}
	if !b.Contains(EpochID{1}) || !b.Contains(EpochID{2}) {
		t.Fatal("retained collision check")
	}
	if _, err := b.Open(at, old1, 1280); err == nil {
		t.Fatal("old replay accepted")
	}
	if data, err := b.Open(at, old2, 1280); err != nil || !bytes.Equal(data, app) {
		t.Fatal("old reordered packet")
	}
	fresh, err := a.Seal(at, app, 1280)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := b.Open(at, fresh, 1280); err != nil || !bytes.Equal(data, app) {
		t.Fatal("fresh packet")
	}
	b.Tick(at.Add(receiveOverlap), -1, false)
	if b.Contains(EpochID{1}) || right.receive != nil {
		t.Fatal("old epoch retained after deadline")
	}
}

func TestEpochCandidateImplicitAck(t *testing.T) {
	now := time.Now()
	left, right := epochPair(t, setup, EpochID{}, EpochID{1})
	a, b := new(EpochSet), new(EpochSet)
	if !b.Promote(now, setup, right) {
		t.Fatal("responder promotion")
	}
	packet, err := b.Seal(now, []byte("implicit ack"), 1280)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.Open(packet, 1280); err != nil {
		t.Fatal("candidate failed authentication")
	}
	if !a.Promote(now, setup, left) {
		t.Fatal("initiator promotion")
	}
	if _, err := a.Open(now, packet, 1280); err == nil {
		t.Fatal("candidate replay state lost")
	}
}

func TestEpochHardLimitAndIdle(t *testing.T) {
	now := time.Now()
	a, b := new(EpochSet), new(EpochSet)
	left, right := epochPair(t, setup, EpochID{}, EpochID{1})
	if !a.Promote(now, setup, left) || !b.Promote(now, setup, right) {
		t.Fatal("promotion")
	}
	packet, err := b.Seal(now, []byte("late"), 1280)
	if err != nil {
		t.Fatal(err)
	}
	a.Current.send.plaintextBytes = hardBytes - 1
	if action := a.Tick(now, 2, true); !action.DisableSend || !action.StartSetup {
		t.Fatalf("hard limit: %+v", action)
	}
	if a.Parent() != nil || a.Current.send != nil {
		t.Fatal("hard limit retained sending state")
	}
	if _, err := a.Seal(now, nil, 1280); err == nil {
		t.Fatal("sealed past hard limit")
	}
	at := now.Add(200 * time.Second)
	a.Tick(at, -1, false)
	if _, err := a.Open(at, packet, 1280); err != nil {
		t.Fatal("receive-only late packet")
	}
	if action := a.Tick(now.Add(210*time.Second), -1, false); !action.EraseReceive || a.Current != nil || left.receive != nil {
		t.Fatalf("erase: %+v", action)
	}
}

func TestUnauthorizedDataDoesNotRefreshIdle(t *testing.T) {
	now := time.Now()
	a, b := new(EpochSet), new(EpochSet)
	left, right := epochPair(t, setup, EpochID{}, EpochID{1})
	if !a.Promote(now, setup, left) || !b.Promote(now, setup, right) {
		t.Fatal("promotion")
	}
	at := now.Add(100 * time.Second)
	packet, err := a.Seal(at, []byte("forbidden"), 1280)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.openAuthorized(at, packet, 1280, func([]byte) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if !b.Current.Lifetime.lastActivity.Equal(now) || !b.Current.Lifetime.replyAt.IsZero() {
		t.Fatal("forbidden data extended application activity")
	}
	if action := b.Tick(now.Add(idleSendTimeout), -1, false); !action.DisableSend {
		t.Fatal("idle expiry postponed")
	}
}
