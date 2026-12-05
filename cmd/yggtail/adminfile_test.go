package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
)

func TestInitCreatesAdminFile(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	raw, err := os.ReadFile(filepath.Join(d, "admin.hjson"))
	if err != nil || !bytes.Contains(raw, []byte("# Reachable members")) {
		t.Fatal("admin.hjson without comments", err)
	}
	a, err := readAdmin(d)
	if err != nil || a.Bootstrap == nil || len(a.Bootstrap) != 0 {
		t.Fatalf("bootstrap = %#v, %v", a.Bootstrap, err)
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	if !strings.Contains(f.err.String(), "no bootstrap addresses") {
		t.Fatal("no warning about missing bootstrap addresses:", f.err.String())
	}

	e := t.TempDir()
	existing := []byte("# mine\n{bootstrap: [\"tls://192.0.2.8:23235\"]}  \n")
	if err := os.WriteFile(filepath.Join(e, "admin.hjson"), existing, 0644); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net init", "--dir", e, "--base-domain", "test.lab")
	if raw, err := os.ReadFile(filepath.Join(e, "admin.hjson")); err != nil || !bytes.Equal(raw, existing) {
		t.Fatal("net init changed an existing admin.hjson", err)
	}
	f.call(t, 0, "net add-node", "--dir", e, "--name", "n1", "--generate-key")
	if strings.Contains(f.err.String(), "no bootstrap addresses") {
		t.Fatal("warned with bootstrap addresses present")
	}
	if err := os.WriteFile(filepath.Join(e, "admin.hjson"), []byte("{bootstrap: [], typo: 1}"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAdmin(e); err == nil {
		t.Fatal("accepted an unknown admin.hjson key")
	}
}

func TestAddNodeAddress(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	adminFile := filepath.Join(d, "admin.hjson")
	raw, err := os.ReadFile(adminFile)
	if err != nil {
		t.Fatal(err)
	}
	// An unrelated entry and comments survive all edits.
	other := "tls://198.51.100.9:443"
	raw = bytes.Replace(raw, []byte("bootstrap: []"), []byte("# kept entry\n  bootstrap: [\""+other+"\"]"), 1)
	if err := os.WriteFile(adminFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"127.0.0.1", "[::1]:443", "fe80::1", "169.254.1.1", "[fda1:b2c3::1]:23235", "201::1", "tcp://203.0.113.5:1", "quic://203.0.113.5", "tls://203.0.113.5:443/path", "tls://203.0.113.5:443?key=00"} {
		f.call(t, 2, "net add-node", "--dir", d, "--name", "bad", "--generate-key", "--address", bad)
	}
	if _, err := os.Stat(filepath.Join(d, "keys", "bad.key")); !os.IsNotExist(err) {
		t.Fatal("a rejected address left a key", err)
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "pub1", "--generate-key", "--address", "203.0.113.5", "--address", "203.0.113.5")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "pub2", "--generate-key", "--address", "vpn.example.com:443", "--address", "tls://vpn.example.com:8443")
	if strings.Contains(f.err.String(), "no bootstrap addresses") {
		t.Fatal("warned with bootstrap addresses present")
	}
	before, _ := os.ReadFile(adminFile)
	fresh := strings.Fields(f.call(t, 0, "keygen", "--out", filepath.Join(t.TempDir(), "k")))[0]
	f.call(t, 1, "net add-node", "--dir", d, "--name", "pub1", "--key", fresh, "--address", "203.0.113.6")
	if after, _ := os.ReadFile(adminFile); !bytes.Equal(before, after) {
		t.Fatal("a failed add-node changed admin.hjson")
	}
	m, _, err := localManifest(filepath.Join(d, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := invite.NodeKey(m, "pub1")
	k2, _ := invite.NodeKey(m, "pub2")
	a, err := readAdmin(d)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{other, "quic://203.0.113.5:23235?key=" + k1, "tls://203.0.113.5:23235?key=" + k1,
		"quic://vpn.example.com:443?key=" + k2, "tls://vpn.example.com:443?key=" + k2, "tls://vpn.example.com:8443?key=" + k2}
	if !slices.Equal(a.Bootstrap, want) {
		t.Fatalf("bootstrap = %q", a.Bootstrap)
	}
	if raw, _ := os.ReadFile(adminFile); !bytes.Contains(raw, []byte("# kept entry")) || !bytes.Contains(raw, []byte("# Reachable members")) {
		t.Fatal("lost comments:", string(raw))
	}

	// Each invite lists the other node only.
	pass := passFile(t, "address passphrase")
	for node, peer := range map[string]string{"pub1": k2, "pub2": k1} {
		f.call(t, 0, "net invite", "--dir", d, "--name", node, "--passphrase-file", pass)
		data, err := os.ReadFile(filepath.Join(d, node+".invite"))
		if err != nil {
			t.Fatal(err)
		}
		i, _, err := invite.Open(data, []byte("address passphrase"))
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range i.Bootstrap {
			if k := invite.PinnedKey(u); k != "" && k != peer {
				t.Fatalf("%s invite lists %s", node, u)
			}
		}
		if len(i.Bootstrap) != 1+map[string]int{"pub1": 3, "pub2": 2}[node] {
			t.Fatalf("%s invite: %q", node, i.Bootstrap)
		}
	}

	f.call(t, 0, "net remove-node", "--dir", d, "--name", "pub2")
	if a, err = readAdmin(d); err != nil || !slices.Equal(a.Bootstrap, want[:3]) {
		t.Fatalf("after remove-node: %q, %v", a.Bootstrap, err)
	}
	if raw, _ := os.ReadFile(adminFile); !bytes.Contains(raw, []byte("# kept entry")) || !bytes.Contains(raw, []byte("# Reachable members")) {
		t.Fatal("lost comments:", string(raw))
	}

	// Without admin.hjson, --address creates it from the template.
	e := t.TempDir()
	f.call(t, 0, "net init", "--dir", e, "--base-domain", "test.lab", "--id", "a1b2c3")
	if err := os.Remove(filepath.Join(e, "admin.hjson")); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net add-node", "--dir", e, "--name", "pub1", "--generate-key", "--address", "[2001:db8::5]:443")
	if raw, err := os.ReadFile(filepath.Join(e, "admin.hjson")); err != nil || !bytes.Contains(raw, []byte("# Reachable members")) || !bytes.Contains(raw, []byte("quic://[2001:db8::5]:443?key=")) {
		t.Fatal("admin.hjson from the template", string(raw), err)
	}
}
