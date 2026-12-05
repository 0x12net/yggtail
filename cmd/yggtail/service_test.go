package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinPrintsStartCommands(t *testing.T) {
	admin := testCLI(t)
	d := t.TempDir()
	pass := passFile(t, "service passphrase")
	admin.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	admin.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	admin.call(t, 0, "net invite", "--dir", d, "--name", "n1", "--passphrase-file", pass)
	file := filepath.Join(d, "n1.invite")

	// Any service manager that runs leaves a marker.
	bin, marker := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	for _, name := range []string{"systemctl", "rc-update", "rc-service", "ln"} {
		script := "#!/bin/sh\necho " + name + " >> " + marker + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	for _, tc := range []struct{ dir, want string }{
		{"run/systemd/system", "systemctl enable --now yggtail@a1b2c3"},
		{"run/openrc", "rc-update add yggtail.a1b2c3 default"},
		{"init/S42yggtail", "S42yggtail start"},
		{"", "yggtail run --id a1b2c3"},
	} {
		f := testCLI(t)
		f.call(t, 2, "join", file, "--passphrase-file", pass, "--no-start")
		if tc.dir != "" {
			if err := os.MkdirAll(filepath.Join(filepath.Dir(f.state), tc.dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		out := f.call(t, 0, "join", file, "--passphrase-file", pass)
		if !strings.Contains(out, tc.want) {
			t.Fatalf("%s: missing %q in %q", tc.dir, tc.want, out)
		}
		if tc.dir == "run/openrc" && !strings.Contains(out, "rc-service yggtail.a1b2c3 start") {
			t.Fatal("missing the OpenRC start command:", out)
		}
		if _, err := os.Lstat(filepath.Join(f.init, "yggtail.a1b2c3")); !os.IsNotExist(err) {
			t.Fatal("join created the OpenRC service link")
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("join ran a service manager")
	}
}
