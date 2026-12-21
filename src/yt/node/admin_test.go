package node

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/admin"
)

// adminCall sends one request over the admin socket at path.
func adminCall(t *testing.T, path, name string, args any) admin.AdminSocketResponse {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	raw, _ := json.Marshal(args)
	if err := json.NewEncoder(c).Encode(admin.AdminSocketRequest{Name: name, Arguments: raw}); err != nil {
		t.Fatal(err)
	}
	var resp admin.AdminSocketResponse
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// Invariant 30: the admin API is a unix socket only root and the yggtail
// group reach (0660, or 0600 without the group, in a directory closed to
// others); it offers the instance requests and the read-only upstream ones,
// never addPeer or removePeer, and does not show private keys (invariant 3).
func TestAdminSocket(t *testing.T) {
	t.Parallel()
	f := newLinkedFixture(t, 1)
	n := f.n
	path := filepath.Join(t.TempDir(), "run", "a1b2c3.sock")
	n.cfg.Admin = "unix://" + path
	a, err := n.startAdmin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Stop() })
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode, gid := os.FileMode(0600), os.Getegid()
	if g, err := user.LookupGroup("yggtail"); err == nil {
		mode = 0660
		gid, _ = strconv.Atoi(g.Gid)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != mode || int(sys.Uid) != os.Geteuid() || int(sys.Gid) != gid {
		t.Fatalf("socket %v uid %d gid %d, want %v gid %d", st.Mode(), sys.Uid, sys.Gid, mode, gid)
	}
	if dir, err := os.Stat(filepath.Dir(path)); err != nil || dir.Mode().Perm()&0007 != 0 {
		t.Fatalf("socket directory open to others: %v", dir.Mode())
	}

	list := adminCall(t, path, "list", nil)
	var names struct{ List []struct{ Command string } }
	if err := json.Unmarshal(list.Response, &names); err != nil {
		t.Fatal(err)
	}
	var commands []string
	for _, c := range names.List {
		commands = append(commands, c.Command)
	}
	for _, want := range []string{"getstatus", "getnodes", "getlinks", "getmanifest", "getmanifestpropagation", "publishmanifest", "connect", "aclshow", "getendpoints", "getpeers", "getself"} {
		if !slices.Contains(commands, want) {
			t.Errorf("%s not offered", want)
		}
	}
	for _, name := range []string{"addPeer", "removePeer"} {
		if slices.Contains(commands, strings.ToLower(name)) {
			t.Errorf("%s offered", name)
		}
		if resp := adminCall(t, path, name, map[string]string{"uri": "tls://203.0.113.1:443"}); resp.Status != "error" {
			t.Errorf("%s answered: %+v", name, resp)
		}
	}

	status := adminCall(t, path, "getStatus", nil)
	var s map[string]any
	if err := json.Unmarshal(status.Response, &s); err != nil || s["state"] != "active" || s["self"].(map[string]any)["key"] != n.self || s["acl"] != "none" {
		t.Fatalf("getStatus %s %v", status.Response, err)
	}
	checkStatusDocumented(t, s)
	seed := f.self.Seed()
	for _, name := range []string{"getStatus", "getNodes", "getLinks", "getManifest", "getEndpoints", "getSelf", "getPeers"} {
		raw := string(adminCall(t, path, name, nil).Response)
		if strings.Contains(raw, hex.EncodeToString(seed)) || strings.Contains(raw, base64.StdEncoding.EncodeToString(seed)) {
			t.Fatalf("%s shows the private key", name)
		}
	}

	// A second instance on the same live socket, or a path that is not a
	// socket, is refused; a socket left by a dead process is replaced.
	if _, err := n.startAdmin(); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("live socket replaced: %v", err)
	}
	other := filepath.Join(filepath.Dir(path), "file.sock")
	if err := os.WriteFile(other, nil, 0600); err != nil {
		t.Fatal(err)
	}
	n.cfg.Admin = "unix://" + other
	if _, err := n.startAdmin(); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("file replaced: %v", err)
	}
	stale := filepath.Join(filepath.Dir(path), "stale.sock")
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	n.cfg.Admin = "unix://" + stale
	b, err := n.startAdmin()
	if err != nil {
		t.Fatal("stale socket not replaced:", err)
	}
	_ = b.Stop()
	n.cfg.Admin = "tcp://127.0.0.1:9001"
	if _, err := n.startAdmin(); err == nil {
		t.Fatal("TCP admin address accepted")
	}
}

// The admin handlers change only what invariant 30 allows: bootstrap hints
// under the instance policy and manifests a trusted root signed.
func TestAdminRequests(t *testing.T) {
	t.Parallel()
	f := newLinkedFixture(t, 1)
	n := f.n
	peer := f.peers[0]
	call := func(name string, args any) (any, error) {
		raw, _ := json.Marshal(args)
		return n.request(name, raw)
	}

	hint := "tls://203.0.113.9:443"
	for _, bad := range []string{"tcp://203.0.113.9:443", "ws://203.0.113.9:443", "socks://203.0.113.9:1080/x", "not a uri"} {
		if _, err := call("connect", map[string]any{"uri": bad}); err == nil {
			t.Errorf("connect %s accepted", bad)
		}
	}
	if res, err := call("connect", map[string]any{"uri": hint}); err != nil || !res.(map[string]bool)["ok"] || !slices.Contains(n.cache.Bootstrap, hint) {
		t.Fatalf("connect: %v %v", res, err)
	}
	if _, err := call("connect", map[string]any{"uri": hint, "forget": true}); err != nil || slices.Contains(n.cache.Bootstrap, hint) {
		t.Fatalf("forget: %v", err)
	}
	if _, err := n.request("connect", json.RawMessage(`{"uri":`)); err == nil {
		t.Fatal("malformed arguments accepted")
	}

	// publishManifest: only a newer manifest a trusted root signed.
	stranger := generateRoot(t)
	forged := (&linkedFixture{root: stranger}).sign(t, 5, f.self)
	for name, envelope := range map[string][]byte{"unknown signer": forged, "same serial": f.sign(t, 1, f.self, peer.id), "garbage": []byte(`"x"`)} {
		res, err := call("publishManifest", map[string]any{"envelope": json.RawMessage(envelope)})
		if err != nil || res.(map[string]any)["accepted"] != false || res.(map[string]any)["reason"] == "" {
			t.Fatalf("%s: %v %v", name, res, err)
		}
	}
	if n.view.Load().serial != 1 {
		t.Fatal("rejected manifest applied")
	}
	next := f.sign(t, 2, f.self, peer.id)
	if res, err := call("publishManifest", map[string]any{"envelope": json.RawMessage(next)}); err != nil || res.(map[string]any)["accepted"] != true {
		t.Fatalf("publish: %v %v", res, err)
	}
	if got, err := call("getManifest", nil); err != nil || string(got.(json.RawMessage)) != string(next) {
		t.Fatalf("getManifest: %v", err)
	}

	nodes, err := call("getNodes", nil)
	if err != nil || len(nodes.([]map[string]any)) != 2 {
		t.Fatalf("getNodes %v %v", nodes, err)
	}
	links, err := call("getLinks", nil)
	if err != nil || len(links.([]map[string]any)) == 0 || links.([]map[string]any)[0]["key"] != peer.key() {
		t.Fatalf("getLinks %v %v", links, err)
	}
	if _, err := call("getManifestPropagation", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := call("getEndpoints", nil); err != nil {
		t.Fatal(err)
	}
	if res, err := call("aclShow", nil); err != nil || res != "firewall disabled" {
		t.Fatalf("aclShow %v %v", res, err)
	}
	if _, err := call("addPeer", nil); err == nil {
		t.Fatal("unknown request answered")
	}
	n.mu.Lock()
	n.stopped = true
	n.mu.Unlock()
	for _, name := range []string{"getStatus", "aclShow", "connect"} {
		if _, err := call(name, nil); err == nil || !strings.Contains(err.Error(), "stopping") {
			t.Fatalf("%s while stopping: %v", name, err)
		}
	}
}

// A node without a manifest has none to show.
func TestAdminWithoutManifest(t *testing.T) {
	n := testNode(t)
	n.setView(nil, nil)
	if _, err := n.request("getManifest", nil); err == nil {
		t.Fatal("manifest shown without one")
	}
}
