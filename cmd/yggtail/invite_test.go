package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func TestGeneratedInvite(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	pass := filepath.Join(d, "pass")
	if err := os.WriteFile(pass, []byte("not a production secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 2, "net add-node", "--dir", d, "--name", "worker", "--generate-key", "--json")
	if _, err := os.Stat(filepath.Join(d, "network.signed")); !os.IsNotExist(err) {
		t.Fatal("failed command modified the manifest")
	}
	out := f.call(t, 0, "net add-node", "--dir", d, "--name", "worker", "--generate-key", "--passphrase-file", pass)
	if !strings.HasPrefix(out, "yggtail://join-enc/") || strings.Contains(out, "\n") || !strings.Contains(f.err.String(), "contains a private key") {
		t.Fatal("expected one protected invite and a warning")
	}
	f.call(t, 2, "join", out, "--passphrase-file", pass, "--key", "unused", "--no-start")
	joined := f.call(t, 0, "join", out, "--passphrase-file", pass, "--no-start", "--json")
	key, err := keys.Load(filepath.Join(f.state, "a1b2c3", "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := localManifest(filepath.Join(d, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Nodes) != 1 || m.Nodes[0].Key != keys.PublicHex(key) || !strings.Contains(joined, m.Nodes[0].Key) {
		t.Fatal("node identity differs from manifest")
	}
	other := testCLI(t)
	out = f.call(t, 0, "net invite", "--dir", d, "--passphrase-file", pass)
	result := other.call(t, 0, "join", out, "--passphrase-file", pass, "--no-start")
	if !strings.Contains(result, "Send this to the admin") {
		t.Fatal("missing key registration instructions")
	}
}
