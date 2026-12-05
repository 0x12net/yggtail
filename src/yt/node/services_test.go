package node

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gologme/log"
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
