package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// TestFlagNames: file options end in -file, hex keys stay --key and --root,
// and the old spellings are gone (no release, no compatibility).
func TestFlagNames(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	for _, c := range []struct {
		cmd  string
		args []string
	}{
		{"join", []string{"x.invite", "--key", "node.key"}},
		{"keygen", []string{"--root"}},
		{"trust reset", []string{"--manifest", "network.signed"}},
		{"net sign", []string{"--dir", d, "--root-key", "root.key"}},
		{"run", []string{"--json"}},
	} {
		f.call(t, 2, c.cmd, c.args...)
		if !strings.Contains(f.err.String(), "flag provided but not defined") {
			t.Errorf("%s %v: %s", c.cmd, c.args, f.err.String())
		}
	}
	out := f.call(t, 0, "keygen", "--for-root", "--out", filepath.Join(d, "r.key"), "--json")
	if !strings.Contains(out, `"key"`) {
		t.Fatal(out)
	}
}

// TestJSONErrors: with --json an error is one JSON object on stdout.
func TestJSONErrors(t *testing.T) {
	f := testCLI(t)
	var got struct {
		Error string
		Code  int
	}
	check := func(code int, want string, cmd string, args ...string) {
		t.Helper()
		out := f.call(t, code, cmd, args...)
		got.Error, got.Code = "", 0
		if err := json.Unmarshal([]byte(out), &got); err != nil || got.Code != code || !strings.Contains(got.Error, want) || f.err.Len() != 0 {
			t.Fatalf("%s %v: %q, stderr %q, %v", cmd, args, out, f.err.String(), err)
		}
	}
	check(3, "no network is joined", "status", "--json")
	check(2, "flag provided but not defined", "status", "--json", "--bogus")
	check(2, "invalid network ID", "nodes", "--id", "../x", "--json")
	check(2, "--base-domain is required", "net init", "--dir", t.TempDir(), "--json")
	check(2, "no network is joined", "config check", "--json")
	// Without --json the error stays text on stderr.
	if out := f.call(t, 3, "status"); out != "" || !strings.Contains(f.err.String(), "no network is joined") {
		t.Fatalf("text error: %q, %q", out, f.err.String())
	}
}
