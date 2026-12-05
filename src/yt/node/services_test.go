package node

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gologme/log"
	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func TestStartupWithoutNft(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	private, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	n := runtimeNode{id: "a1b2c3", self: keys.PublicHex(private), cfg: config.Default(), log: log.New(io.Discard, "", 0)}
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

// fakeFirewall records nft scripts; nft and revoke make that step fail.
type fakeFirewall struct {
	scripts     []string
	nft, revoke bool
}

func (f *fakeFirewall) install(fw *acl.Firewall) {
	fw.Exec = func(input string, args ...string) (string, error) {
		if f.nft {
			return "", errors.New("nft: broken")
		}
		f.scripts = append(f.scripts, input)
		return "", nil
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
	private, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return &runtimeNode{id: "a1b2c3", self: keys.PublicHex(private), cfg: config.Default(), log: log.New(io.Discard, "", 0)}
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
	if err := n.tunCreated("mesh1"); err != nil {
		t.Fatal(err)
	}
	if s := fake.last(); !strings.Contains(s, `iifname "mesh1"`) || strings.Contains(s, "mesh0") || n.tunName() != "mesh1" {
		t.Fatalf("firewall not rebuilt for the created interface:\n%s", s)
	}
	count := len(fake.scripts)
	if err := n.tunCreated("mesh1"); err != nil || len(fake.scripts) != count {
		t.Fatalf("unchanged name reapplied: %v", err)
	}
}
