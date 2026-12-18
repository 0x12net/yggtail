package node

import (
	"os"
	"sync"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/sys/unix"
)

// fakeTun is a tun device whose reads end with readErr and whose writes
// return writeErr.
type fakeTun struct {
	readErr  chan error
	writeErr error
	mu       sync.Mutex
	writes   int
	closed   bool
}

func (f *fakeTun) Read([]byte) (int, error) { return 0, <-f.readErr }
func (f *fakeTun) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(p), nil
}
func (f *fakeTun) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}
func (f *fakeTun) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func activeTestNode(t *testing.T) (*runtimeNode, *manifest.Manifest) {
	n := testNode(t)
	n.cfg.DNS.Enabled = false
	m := &manifest.Manifest{Network: manifest.Network{ID: n.id, Serial: 1}, Nodes: []manifest.Node{{Name: "self", Key: n.self}}}
	n.setView(m, nil)
	return n, m
}

// A read error on the current device (the interface was deleted) closes it,
// records tun_error and schedules the service retry (R-01); a rebuild that
// fails again keeps the node running and retrying.
func TestTunReadFailure(t *testing.T) {
	n, _ := activeTestNode(t)
	dev := &fakeTun{readErr: make(chan error, 1)}
	d := &tunDevice{dev}
	n.device.Store(d)
	done := make(chan struct{})
	go func() { defer close(done); n.readTun(d) }()
	before := time.Now()
	dev.readErr <- unix.EBADFD
	<-done
	n.running = true
	if err := n.syncServices(); err != nil {
		t.Fatal(err)
	}
	if n.device.Load() != nil || !dev.isClosed() || n.tunError == "" || n.retry.Before(before.Add(59*time.Second)) {
		t.Fatalf("failed device kept: error %q, retry %v", n.tunError, n.retry)
	}
	if os.Geteuid() == 0 {
		return // the rebuild below would create a real interface
	}
	// Without privileges the rebuild fails: not fatal, retried again.
	n.retry = time.Time{}
	if err := n.syncServices(); err != nil || n.tunError == "" || n.retry.IsZero() {
		t.Fatalf("failed rebuild: %v, error %q", err, n.tunError)
	}
	// A node that becomes pending keeps tun down and drops the error.
	n.setView(&manifest.Manifest{Network: manifest.Network{ID: n.id, Serial: 2}}, nil)
	if err := n.syncServices(); err != nil || n.tunError != "" {
		t.Fatalf("pending: %v, error %q", err, n.tunError)
	}
}

// A device closed on purpose is not a failure.
func TestTunStopIsNotFailure(t *testing.T) {
	n, _ := activeTestNode(t)
	dev := &fakeTun{readErr: make(chan error, 1)}
	d := &tunDevice{dev}
	n.device.Store(d)
	done := make(chan struct{})
	go func() { defer close(done); n.readTun(d) }()
	n.stopTun()
	dev.readErr <- os.ErrClosed
	<-done
	if n.tunError != "" || !n.retry.IsZero() {
		t.Fatal("deliberate stop recorded as a failure:", n.tunError)
	}
}

// Per-packet write errors are tolerated; a dead-device error or a run of
// maxTunWriteFailures failures closes the device.
func TestTunWriteFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		writes int
	}{
		{"dead device", unix.EBADFD, 1},
		{"no device", os.ErrClosed, 1},
		{"refused packets", unix.EINVAL, maxTunWriteFailures},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _ := activeTestNode(t)
			dev := &fakeTun{writeErr: tc.err}
			n.device.Store(&tunDevice{dev})
			var w tunWriter
			for i := range tc.writes - 1 {
				n.writeTun(&w, []byte{0x60})
				if n.device.Load() == nil {
					t.Fatal("device closed after", i+1, "writes")
				}
			}
			n.writeTun(&w, []byte{0x60})
			if n.device.Load() != nil || !dev.isClosed() || n.tunFault.Load() == nil {
				t.Fatalf("device kept after %d writes", dev.writes)
			}
		})
	}
	// A success resets the count.
	n, _ := activeTestNode(t)
	dev := &fakeTun{writeErr: unix.EINVAL}
	n.device.Store(&tunDevice{dev})
	var w tunWriter
	for range maxTunWriteFailures - 1 {
		n.writeTun(&w, []byte{0x60})
	}
	dev.mu.Lock()
	dev.writeErr = nil
	dev.mu.Unlock()
	n.writeTun(&w, []byte{0x60})
	dev.mu.Lock()
	dev.writeErr = unix.EINVAL
	dev.mu.Unlock()
	n.writeTun(&w, []byte{0x60})
	if n.device.Load() == nil || w.failures != 1 {
		t.Fatal("success did not reset the failure count", w.failures)
	}
}
