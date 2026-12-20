package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/node"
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
	nodeIdentity, err := keys.LoadMLDSA65(nodeFile)
	if err != nil || key.Key != nodeIdentity.IDHex() || key.Fp != keys.NodeFingerprint(nodeIdentity.ID()) {
		t.Fatalf("node keygen did not return the saved ML-DSA-65 identity: %+v, %v", key, err)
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
	other, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	pub := other.RootID().String()
	f.call(t, 0, "net root add", pub, "--dir", d)
	f.call(t, 0, "net root remove", "--dir", d, keys.RootFingerprint(other.RootID()))
	otherNode, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "other", "--key", otherNode.IDHex())
	f.call(t, 0, "net remove-node", "--dir", d, "--name", "other")
	b, err = os.ReadFile(source)
	if err != nil || !bytes.Contains(b, []byte("Network operators' notes")) {
		t.Fatal("lost comments", err)
	}
	pass := passFile(t, "invite passphrase")
	f.call(t, 0, "net invite", "--dir", d, "--name", "a1", "--passphrase-file", pass)
	inviteFile := filepath.Join(d, "a1.invite")
	f.call(t, 0, "join", inviteFile, "--key-file", nodeFile, "--passphrase-file", pass)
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
	f.call(t, 3, "join", inviteFile, "--key-file", nodeFile, "--passphrase-file", pass)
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
	// A rollback floor far ahead is cleared by trust reset (section 15 item 50).
	high, err := json.Marshal(trust.State{V: trust.Version, ID: "a1b2c3", RootKeys: []keys.RootID{other.RootID()}, Serial: 1 << 40, PayloadHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "trust.json"), high, 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 0, "trust reset", "--root", pub)
	// A version 4 trust.json (floor keyed on the envelope) does not open,
	// and trust reset replaces it.
	v4 := []byte(`{"v":4,"id":"a1b2c3","root_keys":["` + other.RootID().String() + `"],"serial":9,"manifest_sha256":"00"}`)
	if err = os.WriteFile(filepath.Join(dir, "trust.json"), v4, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = trust.Open(dir); err == nil || !strings.Contains(err.Error(), "trust reset") {
		t.Fatalf("version 4 trust.json: %v", err)
	}
	f.call(t, 0, "trust reset", "--root", pub)
	s, err = trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, m, _ := s.Snapshot()
	if m != nil || st.RootKeys[0] != other.RootID() || st.Serial != 0 || st.PayloadHash != "" {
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
	f.call(t, 3, "trust reset", "--manifest-file", forgedFile)
	if s, err = trust.Open(dir); err != nil {
		t.Fatal(err)
	}
	if st, m, _ = s.Snapshot(); m != nil || st.RootKeys[0] != other.RootID() {
		t.Fatal("forged manifest changed trust")
	}
	f.call(t, 0, "trust reset", "--manifest-file", signed)
	s, err = trust.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, m, raw := s.Snapshot()
	if m == nil {
		t.Fatal("manifest missing after reset")
	}
	if hash, _ := trust.PayloadHash(raw); st.Serial != m.Network.Serial || st.PayloadHash != hash {
		t.Fatalf("rollback floor after reset: %+v", st)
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
	if out := g.call(t, 0, "join", inviteFile, "--key-file", nodeFile, "--passphrase-file", pass, "--json"); !strings.Contains(out, key.Key) {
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
	var cache struct {
		Version int `json:"v"`
	}
	if err := json.Unmarshal(b, &cache); err != nil || cache.Version != node.PeerCacheVersion {
		t.Fatalf("join wrote incompatible peer cache: %+v, %v", cache, err)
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
	var self atomic.Value
	self.Store(`{"build_version":"1.2.3-4-gabcdef0"}`)
	const raw = `{"state":"active","self":{"key":"` + testKey + `","name":"a"},"endpoints":[{"uri":"quic://203.0.113.5:23235?key=ab","source":"observed","scope":"public"}]}`
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req admin.AdminSocketRequest
			_ = json.NewDecoder(c).Decode(&req)
			res := raw
			if req.Name == "getSelf" {
				res = self.Load().(string)
			}
			_ = json.NewEncoder(c).Encode(admin.AdminSocketResponse{Status: "success", Response: json.RawMessage(res)})
			c.Close()
		}
	}()
	out := f.call(t, 0, "status", "--id", "a1b2c3")
	if !strings.HasPrefix(out, "state: active\nname: a\nversion: 1.2.3-4-gabcdef0\nendpoints: [\n  {\n    uri: quic://203.0.113.5:23235?key=ab\n") {
		t.Fatalf("unexpected status output:\n%s", out)
	}
	// --json is the admin response, plus the version of the running node.
	out = f.call(t, 0, "status", "--id", "a1b2c3", "--json")
	var got, want map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), &want); err != nil {
		t.Fatal(err)
	}
	want["version"] = "1.2.3-4-gabcdef0"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("--json output:\n%s", out)
	}
	// A node without getSelf: the status as it came.
	self.Store(`{}`)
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

func TestRootKeyCommands(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	rootPath := filepath.Join(d, "root.key")
	otherPath := filepath.Join(d, "other-root.key")

	o, err := parseOptions("keygen", []string{"--for-root"})
	if err != nil || !o.root || o.out != "root.key" {
		t.Fatalf("root key defaults: %+v, %v", o, err)
	}
	o, err = parseOptions("keygen", []string{"--for-root", "--out", "node.key"})
	if err != nil || o.out != "node.key" {
		t.Fatalf("explicit root key path: %+v, %v", o, err)
	}

	generate := func(path string) *keys.MLDSA65Identity {
		t.Helper()
		var output struct{ Key, Fp string }
		raw := f.call(t, 0, "keygen", "--for-root", "--out", path, "--json")
		if err := json.Unmarshal([]byte(raw), &output); err != nil {
			t.Fatal(err)
		}
		root, err := keys.LoadMLDSA65(path)
		if err != nil || output.Key != root.RootID().String() || output.Fp != keys.RootFingerprint(root.RootID()) {
			t.Fatalf("root keygen output: %+v, %v", output, err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("root key permissions: %v, %v", st, err)
		}
		if _, err := legacyLoad(path); err == nil {
			t.Fatal("ML-DSA-65 key accepted by legacy Ed25519 loader")
		}
		return root
	}
	root, other := generate(rootPath), generate(otherPath)
	f.call(t, 3, "keygen", "--for-root", "--out", rootPath)
	var initOutput struct {
		ID     string `json:"id"`
		RootFP string `json:"root_fp"`
	}
	raw := f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3", "--json")
	if err := json.Unmarshal([]byte(raw), &initOutput); err != nil || initOutput.RootFP != keys.RootFingerprint(root.RootID()) {
		t.Fatalf("network init loaded wrong root: %+v, %v", initOutput, err)
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	f.call(t, 0, "net root add", "--dir", d, other.RootID().String())
	f.call(t, 3, "net root add", "--dir", d, other.RootID().String())
	raw = f.call(t, 0, "net sign", "--dir", d, "--root-key-file", rootPath, "--root-key-file", otherPath, "--json")
	var summary struct{ Signers []string }
	if err := json.Unmarshal([]byte(raw), &summary); err != nil || len(summary.Signers) != 2 ||
		!slices.Contains(summary.Signers, keys.RootFingerprint(root.RootID())) ||
		!slices.Contains(summary.Signers, keys.RootFingerprint(other.RootID())) {
		t.Fatalf("multi-root signature summary: %+v, %v", summary, err)
	}
	signed := filepath.Join(d, "network.signed")
	m, _, err := localManifest(signed)
	if err != nil || m.V != manifest.Version || len(m.RootKeys) != 2 {
		t.Fatalf("signed v2 manifest: %+v, %v", m, err)
	}
	f.call(t, 0, "net root remove", "--dir", d, keys.RootFingerprint(root.RootID()))
	f.call(t, 0, "net sign", "--dir", d, "--root-key-file", rootPath, "--root-key-file", otherPath)
	raw = f.call(t, 0, "net verify", "--dir", d, "--json")
	summary.Signers = nil
	if err := json.Unmarshal([]byte(raw), &summary); err != nil ||
		!slices.Equal(summary.Signers, []string{keys.RootFingerprint(other.RootID())}) {
		t.Fatalf("unknown signer displayed as trusted: %+v, %v", summary, err)
	}
	m, _, err = localManifest(signed)
	if err != nil || len(m.RootKeys) != 1 || m.RootKeys[0] != other.RootID() {
		t.Fatalf("root rotation: %+v, %v", m, err)
	}

	// Root key files and editable sources from the Ed25519 format must
	// never be reinterpreted as ML-DSA identities.
	legacyDir := t.TempDir()
	legacy, err := legacyGenerate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacy)
	legacyPath := filepath.Join(legacyDir, "root.key")
	if err := legacySave(legacyPath, legacy); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "net init", "--dir", legacyDir, "--base-domain", "test.lab")
	before, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "net sign", "--dir", d, "--root-key-file", legacyPath)
	if after, err := os.ReadFile(signed); err != nil || !bytes.Equal(after, before) {
		t.Fatal("legacy signer changed the accepted manifest")
	}
	source := filepath.Join(d, "network.hjson")
	for _, version := range []string{"1", "2"} {
		legacySource := []byte(`{"v":` + version + `,"root_keys":["` + legacyPublicHex(legacy) + `"]}`)
		if err := os.WriteFile(source, legacySource, 0600); err != nil {
			t.Fatal(err)
		}
		f.call(t, 3, "net root add", "--dir", d, other.RootID().String())
		if after, err := os.ReadFile(source); err != nil || !bytes.Equal(after, legacySource) {
			t.Fatal("legacy source edited as an ML-DSA source")
		}
	}
}

func TestTrustResetRejectsLegacyNodeCredential(t *testing.T) {
	f := testCLI(t)
	dir := filepath.Join(f.state, "a1b2c3")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	legacy, err := legacyGenerate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacy)
	if err := legacySave(filepath.Join(dir, "node.key"), legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "trust.json"), []byte("existing state"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "trust reset", "--id", "a1b2c3", "--root", root.RootID().String())
	if raw, err := os.ReadFile(filepath.Join(dir, "trust.json")); err != nil || string(raw) != "existing state" {
		t.Fatalf("legacy node key caused destructive trust reset: %v", err)
	}
}

// A key outside root_keys must not overwrite the last valid manifest or
// spend a serial (audit P-04), also through add-node and remove-node.
func TestSignRefusesForeignKey(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	foreign := filepath.Join(t.TempDir(), "foreign.key")
	f.call(t, 0, "keygen", "--for-root", "--out", foreign)
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n2", "--generate-key")
	signed, source := filepath.Join(d, "network.signed"), filepath.Join(d, "network.hjson")
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before, beforeSource := read(signed), read(source)
	m, _, err := localManifest(signed)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(what string) {
		t.Helper()
		if !bytes.Equal(read(signed), before) || !bytes.Equal(read(source), beforeSource) {
			t.Fatal(what, "changed network.signed or network.hjson")
		}
		if !strings.Contains(f.err.String(), "Warning: signer") || !strings.Contains(f.err.String(), "not in root_keys") {
			t.Fatal(what, "printed no warning:", f.err.String())
		}
	}
	f.call(t, 1, "net sign", "--dir", d, "--root-key-file", foreign)
	unchanged("net sign")
	f.call(t, 1, "net add-node", "--dir", d, "--name", "n3", "--generate-key", "--root-key-file", foreign)
	unchanged("net add-node")
	if exists(nodeKeyPath(d, "n3")) {
		t.Fatal("failed add-node left its generated key")
	}
	f.call(t, 1, "net remove-node", "--dir", d, "--name", "n1", "--root-key-file", foreign)
	unchanged("net remove-node")
	if !exists(nodeKeyPath(d, "n1")) {
		t.Fatal("failed remove-node deleted the node key")
	}

	// A foreign key next to a listed root signs with a warning.
	f.call(t, 0, "net sign", "--dir", d, "--root-key-file", filepath.Join(d, "root.key"), "--root-key-file", foreign)
	if !strings.Contains(f.err.String(), "not in root_keys") {
		t.Fatal("no warning for the foreign co-signer:", f.err.String())
	}
	next, _, err := localManifest(signed)
	if err != nil || next.Network.Serial <= m.Network.Serial {
		t.Fatalf("signature with a listed root: %+v, %v", next, err)
	}
}
