package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func wantError(t *testing.T, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %q", parts)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("error %q does not contain %q", err, p)
		}
	}
}

func TestInstanceErrors(t *testing.T) {
	d := t.TempDir()
	state, sockets := filepath.Join(d, "state"), filepath.Join(d, "run")
	_, err := instanceID(state, sockets)
	wantError(t, err, "no network is joined", "yggtail join <invite>")
	if err := os.MkdirAll(filepath.Join(state, "a1b2c3"), 0700); err != nil {
		t.Fatal(err)
	}
	if id, err := instanceID(state, sockets); err != nil || id != "a1b2c3" {
		t.Fatal(id, err)
	}
	if err := os.MkdirAll(filepath.Join(state, "d4e5f6"), 0700); err != nil {
		t.Fatal(err)
	}
	_, err = instanceID(state, sockets)
	wantError(t, err, "several networks", "a1b2c3, d4e5f6", "--id")

	// A member of the yggtail group: the state is root's, the sockets are not.
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	if err := os.Chmod(state, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state, 0700) })
	_, err = instanceID(state, sockets)
	wantError(t, err, "no node is running", sockets, "--id")
	if err := os.MkdirAll(sockets, 0750); err != nil {
		t.Fatal(err)
	}
	listen(t, filepath.Join(sockets, "a1b2c3.sock"))
	if err := os.WriteFile(filepath.Join(sockets, "a1b2c3.pid"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if id, err := instanceID(state, sockets); err != nil || id != "a1b2c3" {
		t.Fatal(id, err)
	}
	listen(t, filepath.Join(sockets, "d4e5f6.sock"))
	_, err = instanceID(state, sockets)
	wantError(t, err, "several nodes are running", "a1b2c3, d4e5f6", "--id")
	if err := os.Chmod(sockets, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sockets, 0750) })
	_, err = instanceID(state, sockets)
	wantError(t, err, "not readable", "yggtail group")
}

func TestNodeNotRunning(t *testing.T) {
	f := testCLI(t)
	if err := os.MkdirAll(filepath.Join(f.state, "a1b2c3"), 0700); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "status")
	if !strings.Contains(f.err.String(), "the node of network a1b2c3 is not running") || !strings.Contains(f.err.String(), "start it with: yggtail run --id a1b2c3") {
		t.Fatalf("no socket: %s", f.err.String())
	}
	// A socket left behind by a crashed node refuses connections.
	sock := filepath.Join(f.run, "yggtail", "a1b2c3.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0750); err != nil {
		t.Fatal(err)
	}
	l := listen(t, sock)
	l.SetUnlinkOnClose(false)
	l.Close()
	f.call(t, 3, "peers")
	if !strings.Contains(f.err.String(), "is not running") {
		t.Fatalf("stale socket: %s", f.err.String())
	}
	if os.Geteuid() == 0 {
		return
	}
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	listen(t, sock)
	if err := os.Chmod(sock, 0); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "nodes")
	if !strings.Contains(f.err.String(), "permission denied on "+sock+": run as root, or as a member of the yggtail group") {
		t.Fatalf("socket permission: %s", f.err.String())
	}
}

func TestAdminDirectoryErrors(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 3, "net init", "--dir", d, "--base-domain", "test.lab")
	if !strings.Contains(f.err.String(), d+" already holds a network") || !strings.Contains(f.err.String(), "use another --dir") {
		t.Fatalf("net init twice: %s", f.err.String())
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "a", "--generate-key")
	m, _, err := localManifest(filepath.Join(d, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, 1, "net add-node", "--dir", d, "--name", "A", "--key", m.Nodes[0].Key)
	if !strings.Contains(f.err.String(), "node a is already in network.hjson") || !strings.Contains(f.err.String(), "net remove-node --name a") {
		t.Fatalf("duplicate name: %s", f.err.String())
	}
	f.call(t, 1, "net add-node", "--dir", d, "--name", "b", "--key", strings.ToUpper(m.Nodes[0].Key))
	if !strings.Contains(f.err.String(), "the key is already in network.hjson as node a") {
		t.Fatalf("duplicate key: %s", f.err.String())
	}
	// A key file left from an earlier node is never replaced.
	if err := os.WriteFile(filepath.Join(d, "keys", "c.key"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	f.call(t, 3, "net add-node", "--dir", d, "--name", "c", "--generate-key")
	if !strings.Contains(f.err.String(), filepath.Join(d, "keys", "c.key")+" already exists") {
		t.Fatalf("leftover key file: %s", f.err.String())
	}
}

// A step after network.signed was written fails: stdout keeps the one JSON
// summary and the error goes to stderr.
func TestJSONOneValueAfterSigned(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root removes files from a read-only directory")
	}
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "a", "--generate-key")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "b", "--generate-key")
	keysDir := filepath.Join(d, "keys")
	if err := os.Chmod(keysDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keysDir, 0700) })
	out := f.call(t, 3, "net remove-node", "--dir", d, "--name", "b", "--json")
	dec := json.NewDecoder(strings.NewReader(out))
	var summary map[string]any
	if err := dec.Decode(&summary); err != nil {
		t.Fatalf("stdout %q: %v", out, err)
	}
	if summary["removed"] != "b" || dec.More() {
		t.Fatalf("stdout must hold exactly the summary: %q", out)
	}
	if !strings.Contains(f.err.String(), "b.key") {
		t.Fatalf("stderr %q does not name the key file", f.err.String())
	}
}
