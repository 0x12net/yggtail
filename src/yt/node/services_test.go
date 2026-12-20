package node

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestStartupWithoutNft(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	private, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	n := runtimeNode{id: "a1b2c3", self: private.IDHex(), cfg: config.Default(), log: log.New(io.Discard, "", 0)}
	if err := n.prepareFirewall(); err == nil || !strings.Contains(err.Error(), "startup firewall") {
		t.Fatalf("missing nft: %v", err)
	}
	if n.device.Load() != nil {
		t.Fatal("TUN created after startup failure")
	}
	// A failing nft process must also prevent startup, even on subsequent runs.
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := n.prepareFirewall(); err == nil {
		t.Fatal("continued after nft failure")
	}
	n.cfg.Firewall = "none"
	n.firewall = nil
	if err := n.prepareFirewall(); err != nil || n.firewallStatus() != "none" {
		t.Fatalf("disabled firewall: %v", err)
	}
}

// fakeFirewall records applied nft scripts. With nft set, nft rejects every
// script with manifest rules and accepts the deny-all table; with revoke set,
// the conntrack revocation fails.
type fakeFirewall struct {
	scripts     []string
	nft, revoke bool
	all         bool
}

func (f *fakeFirewall) install(fw *acl.Firewall) {
	fw.Exec = func(input string, args ...string) (string, error) {
		if f.all || f.nft && strings.Contains(input, "comment \"acl[") {
			return "", errors.New("nft: broken")
		}
		name := "yggtail_" + fw.ID
		table := `{"table":{"family":"inet","name":"` + name + `","handle":2}}`
		rule := `{"rule":{"family":"inet","table":"` + name + `","chain":"in_ygg","handle":9,"expr":[{"drop":null}]}}`
		if input == "" {
			return `{"nftables":[` + table + `,` + rule + `]}`, nil
		}
		f.scripts = append(f.scripts, input)
		return `{"nftables":[{"add":` + table + `},{"add":` + rule + `}]}`, nil
	}
	fw.Revoke = func(netlink.CustomConntrackFilter) error {
		if f.revoke {
			return errors.New("conntrack: broken")
		}
		return nil
	}
}
func (f *fakeFirewall) last() string { return f.scripts[len(f.scripts)-1] }

func testNode(t *testing.T) *runtimeNode {
	private, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return &runtimeNode{id: "a1b2c3", self: private.IDHex(), cfg: config.Default(), log: log.New(io.Discard, "", 0)}
}

func TestFirewallUsesCreatedTun(t *testing.T) {
	n := testNode(t)
	n.cfg.Tun.Name = "mesh0"
	fake := &fakeFirewall{}
	n.firewall = &acl.Firewall{ID: n.id, Interface: n.tunName(), Self: n.self}
	fake.install(n.firewall)
	if err := n.firewall.Apply(nil); err != nil || !strings.Contains(fake.last(), `iifname "mesh0"`) {
		t.Fatalf("startup table: %v", err)
	}
	// The kernel created another interface than the configured one.
	if err := n.tunCreated("mesh1", nil); err != nil {
		t.Fatal(err)
	}
	if s := fake.last(); !strings.Contains(s, `iifname "mesh1"`) || strings.Contains(s, "mesh0") || n.tunName() != "mesh1" {
		t.Fatalf("firewall not rebuilt for the created interface:\n%s", s)
	}
	count := len(fake.scripts)
	if err := n.tunCreated("mesh1", nil); err != nil || len(fake.scripts) != count {
		t.Fatalf("unchanged name reapplied: %v", err)
	}
}

func TestACLFailureDenyAll(t *testing.T) {
	n := testNode(t)
	n.cfg.DNS.Enabled = false
	n.firewall = &acl.Firewall{ID: n.id, Interface: "yggtail-a1b2c3", Self: n.self}
	denyAll, err := n.firewall.Script(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: n.id, BaseDomain: "home.test", Serial: 1}, RootKeys: []keys.RootID{keys.RootID(testNode(t).self)}, Nodes: []manifest.Node{{Name: "nas", Key: n.self}}, ACL: []manifest.Rule{{From: []string{"*"}, To: []string{"*"}, Ports: []string{"tcp/22"}}}}
	n.setView(m, nil)
	broken := *m
	broken.ACL = nil // fails to compile
	for _, tc := range []struct {
		name             string
		m                *manifest.Manifest
		nft, revoke, all bool
	}{{"compile", &broken, false, false, false}, {"nft", m, true, false, false}, {"conntrack", m, false, true, false}, {"all nft writes", m, false, false, true}} {
		fake := &fakeFirewall{}
		fake.install(n.firewall)
		device, err := os.CreateTemp(t.TempDir(), "tun")
		if err != nil {
			t.Fatal(err)
		}
		n.device.Store(&tunDevice{device})
		n.setView(m, nil)
		if err := n.syncServices(); err != nil {
			t.Fatal(err)
		}
		if n.aclError != "" || !strings.Contains(fake.last(), `comment "acl[0]"`) {
			t.Fatalf("%s: manifest ACL not applied: %s", tc.name, n.aclError)
		}
		fake.nft, fake.revoke, fake.all = tc.nft, tc.revoke, tc.all
		before := time.Now()
		n.setView(tc.m, nil)
		if err := n.syncServices(); err != nil {
			t.Fatal(err)
		}
		if n.device.Load() != nil || !n.packets.blocked {
			t.Fatalf("%s: data path still open after ACL failure", tc.name)
		}
		if !tc.all && fake.last() != denyAll || n.firewallStatus() != "error" || n.retry.Before(before.Add(59*time.Second)) {
			t.Fatalf("%s: status %s, retry %v, last script:\n%s", tc.name, n.firewallStatus(), n.retry, fake.last())
		}
		// The retry after recovery restores the manifest ACL and clears the error.
		fake.nft, fake.revoke, fake.all = false, false, false
		device, err = os.CreateTemp(t.TempDir(), "recovered-tun")
		if err != nil {
			t.Fatal(err)
		}
		n.device.Store(&tunDevice{device})
		n.setView(m, nil)
		if err := n.syncServices(); err != nil {
			t.Fatal(err)
		}
		n.stopTun()
		if n.firewallStatus() != "nftables" || !strings.Contains(fake.last(), `comment "acl[0]"`) {
			t.Fatalf("%s: not recovered: %s", tc.name, n.aclError)
		}
	}
}

func TestPacketGateDrainsBeforePolicyChange(t *testing.T) {
	var g packetGate
	entered, release, paused := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go g.forward(func() { close(entered); <-release })
	<-entered
	attempt := make(chan struct{})
	go func() { close(attempt); g.setBlocked(true); close(paused) }()
	<-attempt
	select {
	case <-paused:
		t.Fatal("policy changed with an old writer in flight")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-paused
	called := false
	g.forward(func() { called = true })
	if called {
		t.Fatal("packet forwarded while policy blocked")
	}
	g.setBlocked(false)
	g.forward(func() { called = true })
	if !called {
		t.Fatal("packet forwarding did not resume")
	}
}

// The node logs the config warnings at start: subnet.interfaces with
// firewall "none" is not enforced.
func TestStartupLogsConfigWarnings(t *testing.T) {
	t.Cleanup(func(prev func(string) (netlink.Link, error)) func() {
		return func() { linkByName = prev }
	}(linkByName))
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	var out bytes.Buffer
	l := log.New(&out, "", 0)
	l.EnableLevel("warn")
	cfg := config.Default()
	cfg.Firewall = "none"
	cfg.Subnet.Interfaces = []string{"lan0"}
	n := runtimeNode{id: "a1b2c3", self: strings.Repeat("ab", 32), cfg: cfg, log: l}
	if err := n.prepareFirewall(); err != nil {
		t.Fatal(err)
	}
	if want := cfg.Warnings(); len(want) != 1 || !strings.Contains(out.String(), want[0]) {
		t.Fatalf("log %q, warnings %q", out.String(), want)
	}
}
