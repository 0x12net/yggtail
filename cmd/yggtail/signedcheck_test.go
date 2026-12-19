package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// fakeNode accepts every publishManifest request on the instance socket.
func fakeNode(t *testing.T, f *fixture) {
	t.Helper()
	fakeNodeWith(t, f, `[]`)
}

// fakeNodeWith also answers getManifestPropagation with propagation.
func fakeNodeWith(t *testing.T, f *fixture, propagation string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	if err := os.MkdirAll(filepath.Dir(f.configFile("a1b2c3")), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.configFile("a1b2c3"), []byte(`{admin:"unix://`+sock+`"}`), 0644); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req admin.AdminSocketRequest
			if json.NewDecoder(c).Decode(&req) == nil {
				switch req.Name {
				case "publishManifest":
					_ = json.NewEncoder(c).Encode(admin.AdminSocketResponse{Status: "success", Response: json.RawMessage(`{"Accepted":true}`)})
				case "getManifestPropagation":
					_ = json.NewEncoder(c).Encode(admin.AdminSocketResponse{Status: "success", Response: json.RawMessage(propagation)})
				}
			}
			c.Close()
		}
	}()
}

func TestChecksBeforeInviteAndPublish(t *testing.T) {
	f := testCLI(t)
	fakeNode(t, f)
	d := t.TempDir()
	pass := passFile(t, "check passphrase")
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	signed, source := filepath.Join(d, "network.signed"), filepath.Join(d, "network.hjson")
	both := func(code int, extra ...string) {
		t.Helper()
		f.call(t, code, "net invite", append([]string{"--dir", d, "--name", "n1", "--passphrase-file", pass}, extra...)...)
		f.call(t, code, "net publish", append([]string{"--local", "--dir", d, "--id", "a1b2c3"}, extra...)...)
	}
	both(0)

	// Comments and formatting are not edits.
	src, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	reformatted := append([]byte("# notes\n"), bytes.ReplaceAll(src, []byte("\n"), []byte("\n\n"))...)
	if err := os.WriteFile(source, reformatted, 0600); err != nil {
		t.Fatal(err)
	}
	both(0)

	// A stale source format is rejected even when a valid v2 envelope is
	// available and the operator bypasses unsigned edits.
	alternate := filepath.Join(t.TempDir(), "legacy-source-check.signed")
	validRaw, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alternate, validRaw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", `"v":1,`, `"v":2,`} {
		legacySource := []byte("{" + prefix + `"network":{"id":"a1b2c3"},"root_keys":["` + strings.Repeat("ab", 32) + `"]}`)
		if err := os.WriteFile(source, legacySource, 0600); err != nil {
			t.Fatal(err)
		}
		f.call(t, 3, "net invite", "--dir", d, "--name", "n1", "--passphrase-file", pass, "--force")
		f.call(t, 1, "net publish", "--local", "--dir", d, "--id", "a1b2c3", "--force")
		f.call(t, 1, "net publish", "--local", alternate, "--dir", d, "--id", "a1b2c3")
	}
	if err := os.WriteFile(source, reformatted, 0600); err != nil {
		t.Fatal(err)
	}

	// An unsigned ACL edit is refused with the hint until net sign.
	edited := bytes.Replace(reformatted, []byte("*"), []byte("n1"), 1)
	if bytes.Equal(edited, reformatted) {
		t.Fatal("no ACL selector to edit")
	}
	if err := os.WriteFile(source, edited, 0600); err != nil {
		t.Fatal(err)
	}
	both(1)
	if !strings.Contains(f.err.String(), "yggtail net sign") {
		t.Fatal("missing the net sign hint:", f.err.String())
	}
	both(0, "--force")
	// Another file than ./network.signed is not compared with network.hjson.
	other := filepath.Join(t.TempDir(), "update.signed")
	raw, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net publish", "--local", other, "--dir", d, "--id", "a1b2c3")
	f.call(t, 0, "net sign", "--dir", d)
	both(0)

	// A broken network.signed is refused even with --force.
	good, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	var e manifest.Envelope
	if err := json.Unmarshal(good, &e); err != nil {
		t.Fatal(err)
	}
	e.Sigs[0].Sig[0] ^= 1
	corrupt, _ := json.Marshal(e)
	root, err := keys.LoadMLDSA65(filepath.Join(d, "root.key"))
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(e.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	payload["nodes"] = []any{}
	badPayload, _ := json.Marshal(payload)
	invalid, err := manifest.SignRootEnvelope(badPayload, root)
	if err != nil {
		t.Fatal(err)
	}
	g := t.TempDir()
	f.call(t, 0, "net init", "--dir", g, "--base-domain", "test.lab", "--id", "d4e5f6")
	f.call(t, 0, "net add-node", "--dir", g, "--name", "n1", "--generate-key")
	foreign, err := os.ReadFile(filepath.Join(g, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"corrupted signature": corrupt, "invalid schema": invalid, "foreign id": foreign} {
		if err := os.WriteFile(signed, data, 0600); err != nil {
			t.Fatal(err)
		}
		f.out.Reset()
		if got := f.command("net invite", []string{"--dir", d, "--name", "n1", "--passphrase-file", pass, "--force"}); got == 0 {
			t.Fatal("net invite accepted", name)
		}
		for _, args := range [][]string{{"--local", "--id", "a1b2c3"}, {"--to", "tls://127.0.0.1:1?key=" + strings.Repeat("ab", 32)}} {
			if got := f.command("net publish", append([]string{"--dir", d, "--force"}, args...)); got == 0 {
				t.Fatal("net publish accepted", name, args)
			}
		}
	}
}
