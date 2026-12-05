package core

import (
	"crypto/ed25519"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func extKey(prefix byte, i int) keyArray {
	return keyArray{prefix, byte(i >> 8), byte(i)}
}

// yggtail: non-members never reach the rate-limit map or spawn goroutines.
func TestExtFilterBeforeRateLimit(t *testing.T) {
	var c Core
	c.proto.core = &c
	c.SetKeyFilter(func(k ed25519.PublicKey, _ bool) bool { return k[0] == 1 })
	var delivered atomic.Int32
	c.SetExtHandler(func(ed25519.PublicKey, byte, []byte) { delivered.Add(1) })
	defer c.SetExtHandler(nil)
	before := runtime.NumGoroutine()
	for i := range 10000 {
		c.proto.receiveExt(extKey(2, i), []byte{1, '{', '}'})
	}
	if n := len(c.proto.extRates); n != 0 {
		t.Fatalf("%d rate-limit entries for non-members", n)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
	c.proto.receiveExt(extKey(1, 0), []byte{1})
	for deadline := time.Now().Add(time.Second); delivered.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if delivered.Load() != 1 || len(c.proto.extRates) != 1 {
		t.Fatalf("member delivery = %d, entries = %d", delivered.Load(), len(c.proto.extRates))
	}
	// An ExtFilter overrides KeyFilter and sees the subtype.
	c.proto.extFilter = func(k ed25519.PublicKey, sub byte) bool { return k[0] == 3 && sub == 2 }
	c.proto.receiveExt(extKey(1, 1), []byte{1})
	c.proto.receiveExt(extKey(3, 0), []byte{1})
	if len(c.proto.extRates) != 1 {
		t.Fatal("ExtFilter ignored")
	}
	c.proto.receiveExt(extKey(3, 0), []byte{2})
	if len(c.proto.extRates) != 2 {
		t.Fatal("ExtFilter rejected an allowed subtype")
	}
}

// yggtail: a full queue drops messages instead of blocking or spawning goroutines.
func TestExtQueueFull(t *testing.T) {
	var c Core
	entered := make(chan struct{}, extWorkers)
	release := make(chan struct{})
	var delivered atomic.Int32
	c.SetExtHandler(func(ed25519.PublicKey, byte, []byte) {
		if delivered.Add(1) <= extWorkers {
			entered <- struct{}{}
		}
		<-release
	})
	defer c.SetExtHandler(nil)
	for i := range extWorkers {
		c.proto.receiveExt(extKey(1, i), []byte{1})
	}
	for range extWorkers {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	before := runtime.NumGoroutine()
	for i := range extQueueSize + 1000 { // blocking here would hang the test
		c.proto.receiveExt(extKey(2, i), []byte{1})
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
	close(release)
	want := int32(extWorkers + extQueueSize)
	for deadline := time.Now().Add(2 * time.Second); delivered.Load() < want && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if got := delivered.Load(); got != want {
		t.Fatalf("delivered %d, want %d", got, want)
	}
}
