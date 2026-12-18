package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestACLCheckOutput(t *testing.T) {
	f := testCLI(t)
	root, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	node, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{
		V:        manifest.Version,
		Network:  manifest.Network{ID: "a1b2c3", BaseDomain: "unit.test", Serial: 1},
		RootKeys: []keys.RootID{root.RootID()},
		Nodes:    []manifest.Node{{Name: "nas", Key: node.IDHex()}},
		ACL:      []manifest.Rule{{From: []string{"*"}, To: []string{"*"}, Ports: []string{"tcp/22"}}},
	}
	raw, err := manifest.Sign(&m, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		port, expected string
		denied         bool
	}{{"tcp/22", "allow (acl[0])", false}, {"udp/22", "deny", true}} {
		o := options{args: []string{"nas", "nas", tt.port}}
		f.out.Reset()
		// As the admin socket returns it: indented.
		var indented bytes.Buffer
		if err := json.Indent(&indented, raw, "", "  "); err != nil {
			t.Fatal(err)
		}
		err := f.checkACL(o, indented.Bytes())
		if errors.Is(err, errDenied) != tt.denied || (err != nil && !tt.denied) {
			t.Fatal(err)
		}
		if text := strings.TrimSpace(f.out.String()); text != tt.expected {
			t.Fatal(text)
		}
		f.out.Reset()
		o.json = true
		_ = f.checkACL(o, raw)
		var result struct {
			Allow bool
			Rule  *int
		}
		if err := json.Unmarshal(f.out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result.Allow == tt.denied || (result.Rule == nil) != tt.denied || (result.Rule != nil && *result.Rule != 0) {
			t.Fatal(result)
		}
	}
	f.call(t, 2, "acl check", "nas", "nas")
}
