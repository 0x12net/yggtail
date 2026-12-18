package node

import (
	"context"
	"encoding/hex"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// A pending node with a stored manifest (excluded, or not yet listed) links
// and serves the manifest only to its members (section 13, item 12, finding M1).
func TestPendingWithManifest(t *testing.T) {
	self, member, stranger := testKey(1), testKey(2), testKey(3)
	n := &runtimeNode{self: hex.EncodeToString(self)}
	n.view.Store(&membership{serial: 3, members: map[string]manifest.Node{hex.EncodeToString(member): {}}})
	if !n.allowKey(member, false) || n.allowKey(member, true) || n.allowKey(stranger, false) || n.allowKey(self, false) {
		t.Fatal("pending node with a manifest links outside its members")
	}
	for _, sub := range allSubtypes {
		if n.allowExt(stranger, sub) {
			t.Fatalf("subtype %#x from a non-member", sub)
		}
		if got := n.allowExt(member, sub); got != ext.IsManifest(sub) {
			t.Fatalf("subtype %#x from a member: %v", sub, got)
		}
	}
	// n.core is nil: answering would panic, so returning proves no ManifestData is sent.
	n.receive(stranger, ext.ManifestGet, append(make([]byte, manifestGetSize-1), allManifestChunks))
}

type dialRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (d *dialRecorder) GetPeers() []core.PeerInfo         { return nil }
func (d *dialRecorder) GetSessions() []core.SessionInfo   { return nil }
func (d *dialRecorder) RemovePeer(*url.URL, string) error { return nil }
func (d *dialRecorder) CallPeer(u *url.URL, _ string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !slices.Contains(d.calls, u.String()) {
		d.calls = append(d.calls, u.String())
	}
	return nil
}

// Without a manifest the node has nothing to leak: it accepts any key on an
// unpinned bootstrap dial, and a pinned hint reaches core with its ?key=.
func TestPendingBootstrapDial(t *testing.T) {
	n := &runtimeNode{dir: t.TempDir(), self: hex.EncodeToString(testKey(1))}
	n.view.Store(&membership{members: map[string]manifest.Node{}})
	if !n.allowKey(testKey(9), false) || n.allowKey(testKey(9), true) {
		t.Fatal("pending node without a manifest must dial anyone and accept no inbound links")
	}
	d := &dialRecorder{}
	n.manager = linkmgr.New(d, n.self, 1, time.Minute, nil)
	unpinned := "quic://203.0.113.10:23235"
	pinned := "tls://203.0.113.11:443?key=" + hex.EncodeToString(testKey(2))
	if err := n.loadCache([]string{unpinned, pinned}); err != nil {
		t.Fatal(err)
	}
	reload := runtimeNode{dir: n.dir}
	if err := n.saveCache(); err != nil || reload.loadCache(nil) != nil || !slices.Equal(reload.cache.Bootstrap, []string{unpinned, pinned}) {
		t.Fatal("pinned hint not kept in peers.cache", err, reload.cache.Bootstrap)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.manager.Run(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.mu.Lock()
		calls := slices.Clone(d.calls)
		d.mu.Unlock()
		if len(calls) == 2 {
			if !slices.Contains(calls, unpinned) || !slices.Contains(calls, pinned) {
				t.Fatal(calls)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("bootstrap hints not dialed:", calls)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Entries of a v1 cache (Ed25519 keys) are never reused as node IDs: the
// file is ignored with a warning and the node starts with an empty cache.
func TestLegacyPeerCacheRejected(t *testing.T) {
	n := runtimeNode{dir: t.TempDir(), log: log.New(io.Discard, "", 0)}
	raw := []byte(`{"v":1,"bootstrap":["tls://203.0.113.11:443?key=` + hex.EncodeToString(testKey(2)) + `"],"records":{"x":{}},"dial":{"y":{}}}`)
	if err := os.WriteFile(filepath.Join(n.dir, "peers.cache"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := n.loadCache(nil); err != nil {
		t.Fatal("legacy cache stops the node:", err)
	}
	if n.cache.Version != PeerCacheVersion || len(n.cache.Bootstrap) != 0 || len(n.cache.Records) != 0 || len(n.cache.Dial) != 0 || !n.dirty {
		t.Fatal("legacy Ed25519 peer cache entries reused", n.cache)
	}
}

// peers.cache is rebuildable: an empty, truncated or foreign-version file
// and a cached hint that no longer validates do not stop the node (R-04);
// a --bootstrap argument that does not validate still does.
func TestUnreadablePeerCache(t *testing.T) {
	good := "tls://203.0.113.11:443?key=" + hex.EncodeToString(testKey(2))
	valid := `{"v":2,"bootstrap":["` + good + `"],"records":{},"dial":{}}`
	for name, content := range map[string]string{
		"empty":      "",
		"truncated":  valid[:len(valid)/2],
		"foreign":    `{"v":3,"bootstrap":["` + good + `"],"records":{},"dial":{}}`,
		"not json":   "\x00\x01",
		"wrong type": `{"v":2,"bootstrap":"tls://203.0.113.11:443"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var logged strings.Builder
			n := runtimeNode{dir: t.TempDir(), log: warnLogger(&logged)}
			if err := os.WriteFile(filepath.Join(n.dir, "peers.cache"), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
			if err := n.loadCache([]string{good}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(n.cache.Bootstrap, []string{good}) || n.cache.Records == nil || n.cache.Dial == nil || n.cache.Version != PeerCacheVersion {
				t.Fatal("cache not reset", n.cache)
			}
			if !strings.Contains(logged.String(), "Ignoring the peer cache") {
				t.Fatal("no warning:", logged.String())
			}
			// The next save replaces the bad file.
			if err := n.saveCache(); err != nil {
				t.Fatal(err)
			}
			reload := runtimeNode{dir: n.dir, log: n.log}
			if err := reload.loadCache(nil); err != nil || !slices.Equal(reload.cache.Bootstrap, []string{good}) {
				t.Fatal("rewritten cache", err, reload.cache)
			}
		})
	}
	// One bad cached hint is dropped, the others stay.
	var logged strings.Builder
	n := runtimeNode{dir: t.TempDir(), log: warnLogger(&logged)}
	raw := `{"v":2,"bootstrap":["tcp://203.0.113.12:1","` + good + `"],"records":{},"dial":{}}`
	if err := os.WriteFile(filepath.Join(n.dir, "peers.cache"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := n.loadCache(nil); err != nil || !slices.Equal(n.cache.Bootstrap, []string{good}) || !strings.Contains(logged.String(), "Dropping cached bootstrap hint") {
		t.Fatal("bad cached hint:", err, n.cache.Bootstrap, logged.String())
	}
	if err := n.loadCache([]string{"tcp://203.0.113.12:1"}); err == nil {
		t.Fatal("invalid --bootstrap argument accepted")
	}
}

func warnLogger(w io.Writer) *log.Logger {
	l := log.New(w, "", 0)
	l.EnableLevel("warn")
	return l
}
