package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
)

func TestConfigCommands(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := execute([]string{"config", "default"}, &out, &stderr); code != 0 || out.String() != config.Template {
		t.Fatalf("default = %d, %s", code, stderr.String())
	}
	file := filepath.Join(t.TempDir(), "config.hjson")
	if err := os.WriteFile(file, []byte("{firewall: none\n}"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := execute([]string{"config", "check", "--file", file, "--json"}, &out, &stderr); code != 0 {
		t.Fatalf("check = %d, %s", code, stderr.String())
	}
	var got config.Config
	want := config.Default()
	want.Firewall = "none"
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("effective config = %+v, %v", got, err)
	}
	if strings.Contains(stderr.String(), "Warning") {
		t.Fatalf("warning without subnet.interfaces: %s", stderr.String())
	}
	// subnet.interfaces is not enforced without nftables: config check says so.
	if err := os.WriteFile(file, []byte("{firewall: none\nsubnet: {interfaces: [\"lan0\"]}\n}"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := execute([]string{"config", "check", "--file", file}, &out, &stderr); code != 0 || !strings.Contains(stderr.String(), "Warning: subnet.interfaces is enforced only with firewall \"nftables\"") {
		t.Fatalf("check = %d, stderr %q", code, stderr.String())
	}
	if err := os.WriteFile(file, []byte("{typo:true}"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := execute([]string{"config", "check", "--file", file}, &out, &stderr); code != 1 {
		t.Fatalf("invalid check = %d", code)
	}
	// The kernel would expand or reject these names while nft matches the configured string.
	for _, name := range []string{"ygg%d", "\x01", "yggtail-a1b2c3de"} {
		data, _ := json.Marshal(map[string]any{"tun": map[string]string{"name": name}})
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		if code := execute([]string{"config", "check", "--file", file}, &out, &stderr); code != 1 {
			t.Errorf("tun.name %q: check = %d", name, code)
		}
	}
	if code := execute([]string{"config", "check", "--id", "../3c"}, &out, &stderr); code != 2 {
		t.Fatalf("invalid id = %d", code)
	}
	// An explicit file that does not exist is an I/O error, not the defaults.
	out.Reset()
	missing := filepath.Join(t.TempDir(), "nonexistent.hjson")
	if code := execute([]string{"config", "check", "--file", missing}, &out, &stderr); code != 3 || out.Len() != 0 {
		t.Fatalf("missing file: check = %d, output %q", code, out.String())
	}
}
