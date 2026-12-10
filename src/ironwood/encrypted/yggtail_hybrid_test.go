package encrypted

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func newTestHybrid(t *testing.T, policy hybridPolicy) *PacketConn {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := types.NewEd25519Identity(sk)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := NewHybridPacketConn(id, policy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

func TestHybridAdapterDeadlineAndClose(t *testing.T) {
	pc := newTestHybrid(t, func(types.NodeID, bool, []byte) bool { return true })
	result := make(chan error, 1)
	read := func() {
		buf := make([]byte, 128)
		_, _, err := pc.ReadFrom(buf)
		result <- err
	}
	go read()
	if err := pc.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, types.ErrTimeout) {
			t.Fatalf("read deadline: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("setting a deadline did not wake blocked read")
	}
	if err := pc.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	go read()
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, types.ErrClosed) {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not wake blocked read")
	}
	if _, err := pc.WriteTo([]byte("closed"), pc.LocalAddr()); !errors.Is(err, types.ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

func TestHybridAdapterDeliveryAndRevocation(t *testing.T) {
	var allow atomic.Bool
	allow.Store(true)
	policy := func(types.NodeID, bool, []byte) bool { return allow.Load() }
	a := newTestHybrid(t, policy)
	b := newTestHybrid(t, policy)
	linkA, linkB := net.Pipe()
	t.Cleanup(func() { _ = linkA.Close(); _ = linkB.Close() })
	go func() { _ = a.HandleConn(ed25519.PublicKey(b.LocalAddr().(types.Addr)), linkA, 0) }()
	go func() { _ = b.HandleConn(ed25519.PublicKey(a.LocalAddr().(types.Addr)), linkB, 0) }()
	if err := b.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer close(done)
	payload := []byte("hybrid traffic")
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			_, _ = a.WriteTo(payload, b.LocalAddr())
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	buf := make([]byte, 128)
	n, from, err := b.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], payload) || from.String() != a.LocalAddr().String() {
		t.Fatalf("hybrid delivery: n=%d from=%v err=%v", n, from, err)
	}
	// Confirm data already queued for the application cannot be read after
	// the membership decision changes.
	deadline := time.Now().Add(time.Second)
	for len(b.hybrid.recv) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(b.hybrid.recv) == 0 {
		t.Fatal("no queued application packet")
	}
	allow.Store(false)
	if err := b.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ReadFrom(buf); !errors.Is(err, types.ErrTimeout) {
		t.Fatalf("queued packet after revocation: %v", err)
	}
}
