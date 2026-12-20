package node

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
)

// Invariant 6: when the instance table changes or disappears, checkFirewall
// closes DNS, then tun, gates packets, records the drift and reinstalls
// the policy; tun stays closed until it can be reopened under the verified
// policy, and a failed reinstall leaves the deny-all table.
func TestCheckFirewallDrift(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the rebuild would create a real tun")
	}
	n := testNode(t)
	n.cfg.DNS.Enabled = false
	clock := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	n.clock = func() time.Time { return clock }
	n.running = true
	n.setView(aclManifest(n.self, testNode(t).self, 1, 22), nil)
	n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
	fake := &fakeFirewall{}
	fake.install(n.firewall)
	answer := n.firewall.Exec
	var removed bool
	calls := 0
	n.firewall.Exec = func(input string, args ...string) (string, error) {
		calls++
		if removed && input == "" {
			removed = false
			return "", errors.New("Error: No such file or directory")
		}
		return answer(input, args...)
	}
	denyAll, _ := n.firewall.Script(nil)
	dev := &fakeTun{readErr: make(chan error, 1)}
	n.device.Store(&tunDevice{dev})
	res := &fakeResolver{tun: dev}
	n.resolver = res
	if err := n.syncServices(); err != nil || n.aclError != "" || n.packets.blocked {
		t.Fatalf("start: %v %q", err, n.aclError)
	}

	// An unchanged table: nothing happens besides the listing.
	installed := len(fake.scripts)
	n.checkFirewall()
	if dev.isClosed() || res.closed || n.packets.blocked || len(fake.scripts) != installed || n.lastACLDrift != "" {
		t.Fatal("verified table closed the node")
	}

	// The table was deleted by another writer.
	removed = true
	n.checkFirewall()
	if !res.closed || res.tunWasClosed || !dev.isClosed() || n.device.Load() != nil {
		t.Fatal("DNS and tun not closed in this order on drift")
	}
	if n.lastACLDrift != "2026-01-02T03:04:05Z" || n.serviceState().aclLastDrift != n.lastACLDrift {
		t.Fatalf("drift time %q", n.lastACLDrift)
	}
	if len(fake.scripts) != installed+1 || !strings.Contains(fake.last(), "tcp dport 22") || n.aclError != "" {
		t.Fatalf("policy not reinstalled: %q", n.aclError)
	}
	// Without privileges tun cannot be rebuilt: it stays closed, gated,
	// and is retried in a minute by the clock of the node.
	if !n.packets.blocked || n.tunError == "" || !n.retry.Equal(clock.Add(time.Minute)) {
		t.Fatalf("after drift: gate %v, tun error %q, retry %v", n.packets.blocked, n.tunError, n.retry)
	}

	// A drift whose reinstall fails leaves the deny-all table and an ACL error.
	fake.nft = true
	removed = true
	clock = clock.Add(time.Hour)
	n.checkFirewall()
	if fake.last() != denyAll || n.aclError == "" || !n.packets.blocked || n.firewallStatus() != "error" {
		t.Fatalf("failed reinstall: %q, gate %v", n.aclError, n.packets.blocked)
	}
	if n.lastACLDrift != "2026-01-02T04:04:05Z" {
		t.Fatalf("drift time %q", n.lastACLDrift)
	}

	// With an ACL error the retry owns recovery: no verification at all.
	before := calls
	n.checkFirewall()
	if calls != before {
		t.Fatal("verified while already closed")
	}
	// Without a firewall there is nothing to verify.
	n.aclError = ""
	fw := n.firewall
	n.firewall = nil
	n.checkFirewall()
	n.firewall = fw
	if calls != before {
		t.Fatal("verified without a firewall")
	}
}
