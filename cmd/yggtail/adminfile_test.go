package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
