package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// hungNft is an nft that hangs on every script until released, and counts
// the scripts it was given.
type hungNft struct {
	mu      sync.Mutex
	scripts []string
	entered chan struct{}
	release chan struct{}
	fake    fakeFirewall
}

func newHungNft(fw *acl.Firewall) *hungNft {
	h := &hungNft{entered: make(chan struct{}, 16), release: make(chan struct{})}
	h.fake.install(fw)
	answer := fw.Exec
	fw.Exec = func(input string, args ...string) (string, error) {
		if input != "" {
			h.mu.Lock()
			h.scripts = append(h.scripts, input)
			h.mu.Unlock()
			h.entered <- struct{}{}
			<-h.release
		}
		return answer(input, args...)
	}
	return h
}

func (h *hungNft) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.scripts)
}

// within fails the test if f does not return within five seconds.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s waits for nft", what)
	}
}

// startWorker runs the service worker of n until the test ends.
func startWorker(t *testing.T, n *runtimeNode) {
	n.wake = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.serviceWorker(ctx, nil, nil) }()
	t.Cleanup(func() { cancel(); <-done })
}

// settled waits until the worker has installed the policy of the current view.
func settled(t *testing.T, n *runtimeNode) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		n.svcMu.Lock()
		ok := n.aclView == n.view.Load()
		n.svcMu.Unlock()
		if ok {
			return
		}
		if time.Now().After(end) {
			t.Fatal("service worker did not settle")
		}
	}
}

// aclManifest is a manifest listing self, with one ACL rule for port.
func aclManifest(self, root string, serial uint64, port int) *manifest.Manifest {
	return &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: "a1b2c3", BaseDomain: "home.test", Serial: serial},
		RootKeys: []keys.RootID{keys.RootID(root)}, Nodes: []manifest.Node{{Name: "nas", Key: self}},
		ACL: []manifest.Rule{{From: []string{"*"}, To: []string{"*"}, Ports: []string{fmt.Sprintf("tcp/%d", port)}}}}
}

// A hung nft holds only the service worker: manifest gossip, the admin API
// and the grace expiry of the tick go on (R-05).
func TestHungNftDoesNotBlockNode(t *testing.T) {
	n, bad, honest := turnsNode(t)
	n.firewall = &acl.Firewall{ID: n.id, Interface: n.tunName(), Self: n.self}
	nft := newHungNft(n.firewall)
	n.initNAT(t.Context())
	t.Cleanup(n.natWorkers.Wait)
	n.device.Store(&tunDevice{&fakeTun{readErr: make(chan error, 1)}})
	startWorker(t, n)
	m := aclManifest(n.self, testNode(t).self, 1, 22)
	m.Nodes = append(m.Nodes, manifest.Node{Name: "bad", Key: bad.IDHex()}, manifest.Node{Name: "honest", Key: honest.IDHex()})
	n.mu.Lock()
	n.swapView(m, []byte("{}"))
	n.mu.Unlock()
	select {
	case <-nft.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not run nft")
	}
	if !n.packets.blocked {
		t.Fatal("packets pass before the policy of the new view is installed")
	}
	raw, _ := json.Marshal(offerOf(1, "same"))
	within(t, "manifest gossip", func() { n.receive(honest.NodeBytes(), ext.ManifestHave, raw) })
	n.mu.Lock()
	_, offered := n.offers[honest.IDHex()]
	n.mu.Unlock()
	if !offered {
		t.Fatal("manifest offer not processed")
	}
	within(t, "getStatus", func() {
		res, err := n.request("getStatus", nil)
		if err != nil || res.(map[string]any)["state"] != "active" {
			t.Error("getStatus:", res, err)
		}
	})
	n.grace.Store(bad.IDHex(), time.Now().Add(-time.Second))
	within(t, "tick", func() { n.tick(time.Now()) })
	if _, ok := n.grace.Load(bad.IDHex()); ok {
		t.Fatal("grace expiry did not run")
	}
	close(nft.release)
	settled(t, n)
	within(t, "aclShow", func() {
		if _, err := n.request("aclShow", nil); err != nil {
			t.Error("aclShow:", err)
		}
	})
}

// Manifests that arrive while a sync runs collapse into one more sync of
// the latest view; the gate opens only for the view whose policy is in.
func TestServiceSyncCoalesces(t *testing.T) {
	n := testNode(t)
	n.cfg.DNS.Enabled = false
	root := testNode(t).self
	n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
	nft := newHungNft(n.firewall)
	n.setView(aclManifest(n.self, root, 1, 1001), nil)
	n.device.Store(&tunDevice{&fakeTun{readErr: make(chan error, 1)}})
	startWorker(t, n)
	n.swapView(aclManifest(n.self, root, 2, 1002), nil)
	<-nft.entered
	for serial := uint64(3); serial <= 5; serial++ {
		n.swapView(aclManifest(n.self, root, serial, int(1000+serial)), nil)
	}
	close(nft.release)
	settled(t, n)
	if c := nft.count(); c != 2 {
		t.Fatalf("%d installations, want 2 (the first and the latest view)", c)
	}
	nft.mu.Lock()
	last := nft.scripts[1]
	nft.mu.Unlock()
	if !strings.Contains(last, "tcp dport 1005") || n.packets.blocked {
		t.Fatalf("latest view not installed or gate closed:\n%s", last)
	}
}

// fakeResolver records whether tun was still open when DNS closed.
type fakeResolver struct {
	tun          *fakeTun
	closed       bool
	tunWasClosed bool
	updates      int
}

func (r *fakeResolver) Update(*manifest.Manifest) error { r.updates++; return nil }
func (r *fakeResolver) Close() error {
	r.closed = true
	r.tunWasClosed = r.tun.isClosed()
	return nil
}
func (r *fakeResolver) Status() map[string]any { return map[string]any{} }

// A DNS error is retried alone: the firewall is not reinstalled and the
// packet gate stays open (R-06).
func TestDNSErrorRetriesOnlyDNS(t *testing.T) {
	n := testNode(t)
	root := testNode(t).self
	n.cfg.DNS.Enabled = true
	n.rwc = &ipv6rwc.ReadWriteCloser{}
	n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
	fake := &fakeFirewall{}
	fake.install(n.firewall)
	starts := 0
	failing := errors.New("DNS bind: address already in use")
	t.Cleanup(func(prev func(config.DNS, string, string, netip.Addr, *manifest.Manifest, func(string)) (resolver, error)) func() {
		return func() { startResolver = prev }
	}(startResolver))
	startResolver = func(config.DNS, string, string, netip.Addr, *manifest.Manifest, func(string)) (resolver, error) {
		starts++
		return nil, failing
	}
	n.setView(aclManifest(n.self, root, 1, 22), nil)
	n.device.Store(&tunDevice{&fakeTun{readErr: make(chan error, 1)}})
	if err := n.syncServices(); err != nil {
		t.Fatal(err)
	}
	if len(fake.scripts) != 1 || starts != 1 || n.dnsError == "" || n.aclError != "" {
		t.Fatalf("first sync: %d scripts, %d DNS starts, dns %q, acl %q", len(fake.scripts), starts, n.dnsError, n.aclError)
	}
	if !n.retryDue(n.retry) {
		t.Fatal("DNS error not retried")
	}
	n.retry = time.Time{}
	n.packets.setBlocked(false)
	if err := n.syncServices(); err != nil {
		t.Fatal(err)
	}
	if len(fake.scripts) != 1 || starts != 2 || n.dnsError == "" || n.packets.blocked {
		t.Fatalf("DNS retry: %d scripts (firewall reinstalled?), %d DNS starts, gate blocked %v", len(fake.scripts), starts, n.packets.blocked)
	}
	// Once DNS works, the error clears; the next pass changes nothing.
	r := &fakeResolver{tun: &fakeTun{}}
	startResolver = func(config.DNS, string, string, netip.Addr, *manifest.Manifest, func(string)) (resolver, error) {
		return r, nil
	}
	n.retry = time.Time{}
	if err := n.syncServices(); err != nil || n.dnsError != "" || n.resolver != r {
		t.Fatal("DNS not recovered:", err, n.dnsError)
	}
	if err := n.syncServices(); err != nil || len(fake.scripts) != 1 || r.updates != 0 {
		t.Fatalf("idle pass: %d scripts, %d updates", len(fake.scripts), r.updates)
	}
}

// DNS stops before tun on every path that closes both: `resolvectl revert
// <tun>` fails once tun is gone.
func TestDNSStopsBeforeTun(t *testing.T) {
	root := testNode(t).self
	for _, path := range []string{"acl error", "drift", "pending", "shutdown"} {
		t.Run(path, func(t *testing.T) {
			n := testNode(t)
			n.cfg.DNS.Enabled = false
			n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
			fake := &fakeFirewall{}
			fake.install(n.firewall)
			m := aclManifest(n.self, root, 1, 22)
			n.setView(m, nil)
			dev := &fakeTun{readErr: make(chan error, 1)}
			n.device.Store(&tunDevice{dev})
			if err := n.syncServices(); err != nil {
				t.Fatal(err)
			}
			r := &fakeResolver{tun: dev}
			n.resolver = r
			switch path {
			case "acl error":
				fake.nft = true
				n.setView(aclManifest(n.self, root, 2, 23), nil)
				_ = n.syncServices()
			case "drift":
				fake.all = true
				n.checkFirewall()
			case "pending":
				n.setView(&manifest.Manifest{Network: manifest.Network{ID: n.id, Serial: 2}}, nil)
				_ = n.syncServices()
			case "shutdown":
				n.stopServices()
			}
			if !r.closed || !dev.isClosed() || r.tunWasClosed {
				t.Fatalf("DNS closed %v, tun closed %v, tun closed before DNS %v", r.closed, dev.isClosed(), r.tunWasClosed)
			}
		})
	}
}

// After startup a tun that an ACL error closed and that then fails to come
// back is retried; it never stops the node (18.16 rule).
func TestTunRetryAfterACLErrorNotFatal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the rebuild would create a real interface")
	}
	n := testNode(t)
	n.cfg.DNS.Enabled = false
	n.fatal = make(chan error, 1)
	n.running = true
	n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
	fake := &fakeFirewall{nft: true}
	fake.install(n.firewall)
	n.setView(aclManifest(n.self, testNode(t).self, 1, 22), nil)
	n.device.Store(&tunDevice{&fakeTun{readErr: make(chan error, 1)}})
	if err := n.syncServices(); err != nil || n.aclError == "" || n.device.Load() != nil || n.tunError != "" {
		t.Fatalf("ACL error: %v, acl %q, tun %q", err, n.aclError, n.tunError)
	}
	fake.nft = false
	n.retry = time.Time{}
	n.runSync() // the retry: the ACL goes in, tun creation fails without privileges
	if len(n.fatal) != 0 || n.aclError != "" || n.tunError == "" || !n.retryDue(n.retry) {
		t.Fatalf("failed tun rebuild: fatal %d, acl %q, tun %q", len(n.fatal), n.aclError, n.tunError)
	}
	// During startup the same failure is fatal.
	n.running = false
	n.tunError = ""
	n.retry = time.Time{}
	if err := n.syncServices(); err == nil {
		t.Fatal("first tun start failure at startup ignored")
	}
}

// A tun.name that names an existing interface other than a tun is refused
// before any firewall is installed; an absent name or a leftover tun is not.
func TestTunNameOfExistingInterface(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no nft: reaching it fails with "startup firewall"
	t.Cleanup(func(prev func(string) (netlink.Link, error)) func() {
		return func() { linkByName = prev }
	}(linkByName))
	for name, tc := range map[string]struct {
		link    netlink.Link
		err     error
		refused bool
	}{
		"absent":   {nil, netlink.LinkNotFoundError{}, false},
		"leftover": {&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}, nil, false},
		"ethernet": {&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eth0"}}, nil, true},
		"lookup":   {nil, errors.New("netlink: denied"), true},
	} {
		t.Run(name, func(t *testing.T) {
			linkByName = func(string) (netlink.Link, error) { return tc.link, tc.err }
			for _, mode := range []string{"nftables", "none"} {
				n := testNode(t)
				n.cfg.Tun.Name = "eth0"
				n.cfg.Firewall = mode
				err := n.prepareFirewall()
				switch {
				case tc.refused && (err == nil || strings.Contains(err.Error(), "startup firewall")):
					t.Fatalf("%s: not refused before the firewall: %v", mode, err)
				case !tc.refused && mode == "nftables" && (err == nil || !strings.Contains(err.Error(), "startup firewall")):
					t.Fatalf("%s: did not proceed to the firewall: %v", mode, err)
				case !tc.refused && mode == "none" && err != nil:
					t.Fatalf("%s: %v", mode, err)
				}
			}
		})
	}
}
