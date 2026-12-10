package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
	"golang.org/x/sys/unix"
)

type fixture struct {
	cli
	in, out, err bytes.Buffer
	tty          []string // answers of the fake terminal
}

func testCLI(t *testing.T) *fixture {
	t.Helper()
	f := new(fixture)
	d := t.TempDir()
	f.cli = cli{&f.in, &f.out, &f.err, filepath.Join(d, "state"), filepath.Join(d, "etc"), filepath.Join(d, "run"), filepath.Join(d, "init"), filepath.Join(d, "resolv.conf"), f.answer}
	return f
}
func (f *fixture) answer(string) ([]byte, error) {
	if len(f.tty) == 0 {
		return nil, errors.New("no terminal")
	}
	pass := f.tty[0]
	f.tty = f.tty[1:]
	return []byte(pass), nil
}
func passFile(t *testing.T, pass string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte(pass+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func (f *fixture) call(t *testing.T, code int, cmd string, args ...string) string {
	t.Helper()
	f.out.Reset()
	f.err.Reset()
	if got := f.command(cmd, args); got != code {
		t.Fatalf("%s %v: got %d, want %d: %s", cmd, args, got, code, f.err.String())
	}
	return strings.TrimSpace(f.out.String())
}
func TestOfflineLifecycle(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	nodeFile := filepath.Join(d, "n.key")
	keyData := f.call(t, 0, "keygen", "--out", nodeFile, "--json")
	var key struct{ Key, Fp string }
	if err := json.Unmarshal([]byte(keyData), &key); err != nil || len(key.Key) != 64 || key.Fp == "" {
		t.Fatal(key, err)
	}
	f.call(t, 3, "keygen", "--out", nodeFile)
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "Test.Lab", "--id", "a1b2c3")
	f.call(t, 3, "net init", "--dir", d, "--base-domain", "Test.Lab", "--id", "a1b2c3")
	source := filepath.Join(d, "network.hjson")
	b, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(source, append([]byte("# Network operators' notes\n"), b...), 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "a1", "--tags", "client", "--key", key.Key)
	f.call(t, 1, "net add-node", "--dir", d, "--name", "a2", "--key", key.Key)
	signed := filepath.Join(d, "network.signed")
	first, _, err := localManifest(signed)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net sign", "--dir", d)
	next, _, err := localManifest(signed)
	if err != nil || next.Network.Serial <= first.Network.Serial {
		t.Fatal(next, err)
	}
	f.call(t, 0, "net verify", signed, "--dir", d)
	other, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := keys.PublicHex(other)
	f.call(t, 0, "net root add", pub, "--dir", d)
	f.call(t, 0, "net root remove", "--dir", d, keys.Fingerprint(other.Public().(ed25519.PublicKey)))
	f.call(t, 0, "net add-node", "--dir", d, "--name", "other", "--key", pub)
	f.call(t, 0, "net remove-node", "--dir", d, "--name", "other")
	b, err = os.ReadFile(source)
	if err != nil || !bytes.Contains(b, []byte("Network operators' notes")) {
		t.Fatal("lost comments", err)
	}
	pass := passFile(t, "invite passphrase")
	f.call(t, 0, "net invite", "--dir", d, "--name", "a1", "--passphrase-file", pass)
	inviteFile := filepath.Join(d, "a1.invite")
	f.call(t, 0, "join", inviteFile, "--key", nodeFile, "--passphrase-file", pass)
	dir := filepath.Join(f.state, "a1b2c3")
	s, err := trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, m, _ := s.Snapshot()
	if m == nil || len(m.Nodes) != 1 || m.Nodes[0].Name != "a1" {
		t.Fatal(m)
	}
	conf, err := os.ReadFile(f.configFile("a1b2c3"))
	if err != nil || !bytes.Contains(conf, []byte(`system: "off"`)) {
		t.Fatal("resolved mode", err)
	}
	f.call(t, 3, "join", inviteFile, "--key", nodeFile, "--passphrase-file", pass)
	l, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := unix.Flock(int(l.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "trust reset", "--id", "a1b2c3", "--root", pub)
	if err := unix.Flock(int(l.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "trust reset", "--root", pub)
	s, err = trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, m, _ := s.Snapshot()
	if m != nil || st.RootKeys[0] != pub {
		t.Fatal(st, m)
	}
	// The file is still verified against its own root_keys.
	current, _, err := localManifest(signed)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := manifest.Sign(current, other)
	if err != nil {
		t.Fatal(err)
	}
	forgedFile := filepath.Join(d, "forged.signed")
	if err = os.WriteFile(forgedFile, forged, 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "trust reset", "--manifest", forgedFile)
	if s, err = trust.Open(dir); err != nil {
		t.Fatal(err)
	}
	if st, m, _ = s.Snapshot(); m != nil || st.RootKeys[0] != pub {
		t.Fatal("forged manifest changed trust")
	}
	f.call(t, 0, "trust reset", "--manifest", signed)
	s, err = trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, m, _ = s.Snapshot()
	if m == nil {
		t.Fatal("manifest missing after reset")
	}
	hint := "tls://192.0.2.8:23235"
	if err = os.WriteFile(filepath.Join(d, "admin.hjson"), []byte(`{bootstrap:["`+hint+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net invite", "--dir", d, "--name", "a1", "--passphrase-file", pass)
	g := testCLI(t)
	if err = os.MkdirAll(filepath.Dir(g.configFile("a1b2c3")), 0755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(g.configFile("a1b2c3"), []byte("existing"), 0644); err != nil {
		t.Fatal(err)
	}
	if out := g.call(t, 0, "join", inviteFile, "--key", nodeFile, "--passphrase-file", pass, "--json"); !strings.Contains(out, key.Key) {
		t.Fatal(out)
	}
	b, err = os.ReadFile(g.configFile("a1b2c3"))
	if err != nil || string(b) != "existing" {
		t.Fatal("overwrote config")
	}
	b, err = os.ReadFile(filepath.Join(g.state, "a1b2c3", "peers.cache"))
	if err != nil || !bytes.Contains(b, []byte(hint)) {
		t.Fatal(string(b), err)
	}
	s, err = trust.Open(filepath.Join(g.state, "a1b2c3"))
	if err != nil {
		t.Fatal(err)
	}
	_, m, _ = s.Snapshot()
	if m == nil || m.Nodes[0].Name != "a1" {
		t.Fatal("the invite manifest was not stored")
	}
	// Verify detects tampering and does not write the source.
	var envelope manifest.Envelope
	b, err = os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Sigs[0].Sig[0] ^= 1
	b, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(d, "bad")
	if err = os.WriteFile(bad, b, 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 1, "net verify", bad, "--dir", d)
}
func TestAdminClient(t *testing.T) {
	f := testCLI(t)
	path := filepath.Join(t.TempDir(), "s")
	if err := os.MkdirAll(filepath.Dir(f.configFile("a1b2c3")), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.configFile("a1b2c3"), []byte(`{admin:"unix://`+path+`"}`), 0644); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		var req admin.AdminSocketRequest
		if err = json.NewDecoder(c).Decode(&req); err != nil {
			done <- err
			return
		}
		if req.Name != "connect" || !bytes.Contains(req.Arguments, []byte(`"forget":true`)) {
			done <- os.ErrInvalid
			return
		}
		done <- json.NewEncoder(c).Encode(admin.AdminSocketResponse{Status: "success", Response: json.RawMessage(`{"ok":true}`)})
	}()
	f.call(t, 0, "connect", "tls://example.org:23235", "--id", "a1b2c3", "--forget", "--json")
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
func TestStatusEndpoints(t *testing.T) {
	f := testCLI(t)
	path := filepath.Join(t.TempDir(), "s")
	if err := os.MkdirAll(filepath.Dir(f.configFile("a1b2c3")), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.configFile("a1b2c3"), []byte(`{admin:"unix://`+path+`"}`), 0644); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const raw = `{"state":"active","self":{"key":"` + testKey + `","name":"a"},"endpoints":[{"uri":"quic://203.0.113.5:23235?key=ab","source":"observed","scope":"public"}]}`
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req admin.AdminSocketRequest
			_ = json.NewDecoder(c).Decode(&req)
			_ = json.NewEncoder(c).Encode(admin.AdminSocketResponse{Status: "success", Response: json.RawMessage(raw)})
			c.Close()
		}
	}()
	out := f.call(t, 0, "status", "--id", "a1b2c3")
	if !strings.HasPrefix(out, "state: active\nname: a\nendpoints: [\n  {\n    uri: quic://203.0.113.5:23235?key=ab\n") {
		t.Fatalf("unexpected status output:\n%s", out)
	}
	// --json is the admin response as it came, for scripts.
	if out = f.call(t, 0, "status", "--id", "a1b2c3", "--json"); out != raw {
		t.Fatalf("--json output changed:\n%s", out)
	}
}
func TestNetInitRandomID(t *testing.T) {
	f := testCLI(t)
	ids := map[string]bool{}
	for range 4 {
		d := t.TempDir()
		f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab")
		raw, err := os.ReadFile(filepath.Join(d, "network.hjson"))
		if err != nil {
			t.Fatal(err)
		}
		var head manifest.Manifest
		if err := hjson.Unmarshal(raw, &head); err != nil || !manifest.ValidID(head.Network.ID) {
			t.Fatalf("invalid id %q: %v", head.Network.ID, err)
		}
		ids[head.Network.ID] = true
	}
	if len(ids) < 2 {
		t.Fatal("net init repeats ids", ids)
	}
	f.call(t, 2, "net init", "--dir", t.TempDir(), "--base-domain", "test.lab", "--id", "3c")
}

func TestNumericLookingNetworkID(t *testing.T) {
	for _, id := range []string{"31e450", "000001", "123456", "1e0002"} {
		t.Run(id, func(t *testing.T) {
			f, dir := testCLI(t), t.TempDir()
			path := filepath.Join(dir, "network.hjson")
			checkID := func() {
				t.Helper()
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var doc hjson.Node
				opts := hjson.DefaultDecoderOptions()
				opts.UseJSONNumber = true
				if err := hjson.UnmarshalWithOptions(raw, &doc, opts); err != nil {
					t.Fatal(err)
				}
				got := doc.NK("network").NK("id").Value
				if got != id {
					t.Fatalf("network.hjson id = %#v (%T), want string %q", got, got, id)
				}
			}
			f.call(t, 0, "net init", "--dir", dir, "--base-domain", "test.lab", "--id", id)
			checkID()
			f.call(t, 0, "net add-node", "--dir", dir, "--name", "n1", "--generate-key")
			checkID()
			f.call(t, 0, "net sign", "--dir", dir)
			m, _, err := localManifest(filepath.Join(dir, "network.signed"))
			if err != nil {
				t.Fatal(err)
			}
			if m.Network.ID != id {
				t.Fatalf("signed ID = %q, want %q", m.Network.ID, id)
			}
		})
	}
}

func TestPreviouslyUnquotedNetworkID(t *testing.T) {
	const id = "31e450"
	f, dir := testCLI(t), t.TempDir()
	source := filepath.Join(dir, "network.hjson")
	makeUnquoted := func() {
		t.Helper()
		raw, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		raw = bytes.Replace(raw, []byte(`id: "31e450"`), []byte("id: 31e450"), 1)
		if !bytes.Contains(raw, []byte("id: 31e450")) {
			t.Fatal("fixture does not have an unquoted ID")
		}
		if err := os.WriteFile(source, append([]byte("# operator note\n"), raw...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.call(t, 0, "net init", "--dir", dir, "--id", id, "--base-domain", "test.lab")
	makeUnquoted()
	f.call(t, 0, "net add-node", "--dir", dir, "--name", "n1", "--generate-key", "--address", "203.0.113.1")
	makeUnquoted()
	f.call(t, 0, "net invite", "--dir", dir, "--name", "n1", "--passphrase-file", passFile(t, "invite passphrase"))
	f.call(t, 0, "net sign", "--dir", dir)
	raw, err := os.ReadFile(source)
	if err != nil || !bytes.Contains(raw, []byte("# operator note")) {
		t.Fatal("lost source comments", err)
	}
	if !bytes.Contains(raw, []byte(`id: "31e450"`)) {
		t.Fatal("net sign did not quote the repaired ID")
	}
	f.call(t, 0, "net verify", "--dir", dir)
}

func TestDNSRestore(t *testing.T) {
	f := testCLI(t)
	dir := filepath.Join(f.state, "a1b2c3")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	orig := filepath.Join(dir, "resolv.conf.orig")
	write := func(path, s string) {
		if err := os.WriteFile(path, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// Not taken over: nothing to do, also when resolv.conf does not exist.
	f.call(t, 0, "dns restore")
	write(f.resolv, "nameserver 192.0.2.1\n")
	write(orig, "nameserver 192.0.2.9\n")
	if out := f.call(t, 0, "dns restore", "--id", "a1b2c3"); !strings.Contains(out, "nothing to restore") {
		t.Fatal(out)
	}
	write(f.resolv, "# Generated by yggtail (network d4e5f6). Do not edit: restored when the node stops.\nnameserver fdd4:e5f6::1\n")
	f.call(t, 0, "dns restore")
	if b, _ := os.ReadFile(orig); string(b) != "nameserver 192.0.2.9\n" {
		t.Fatal("original of another network's file used")
	}
	write(f.resolv, "# Generated by yggtail (network a1b2c3). Do not edit: restored when the node stops.\nnameserver fda1:b2c3::1\n")
	if out := f.call(t, 0, "dns restore", "--json"); !strings.Contains(out, `"restored":true`) {
		t.Fatal(out)
	}
	if b, _ := os.ReadFile(f.resolv); string(b) != "nameserver 192.0.2.9\n" || exists(orig) {
		t.Fatal(string(b))
	}
	// The node's file without a saved original is an error.
	write(f.resolv, "# Generated by yggtail (network a1b2c3).\n")
	f.call(t, 3, "dns restore")
	f.call(t, 2, "dns restore", "--id", "zz")
}
