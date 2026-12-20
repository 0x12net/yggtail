package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

func TestInviteFiles(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	if out := f.call(t, 0, "net add-node", "--dir", d, "--name", "Worker", "--generate-key"); strings.Contains(out, "yggtail://") {
		t.Fatal("add-node printed an invite")
	}
	keyFile := filepath.Join(d, "keys", "worker.key")
	for path, mode := range map[string]os.FileMode{keyFile: 0600, filepath.Dir(keyFile): 0700} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != mode {
			t.Fatal(path, err)
		}
	}
	// A duplicate name is refused before a key is generated.
	f.call(t, 1, "net add-node", "--dir", d, "--name", "worker", "--generate-key")
	if !strings.Contains(f.err.String(), "node worker is already in network.hjson") {
		t.Fatal("duplicate add-node:", f.err.String())
	}
	f.call(t, 3, "net invite", "--dir", d, "--name", "phone", "--passphrase-file", passFile(t, "long enough"))
	f.call(t, 3, "net invite", "--dir", d, "--name", "worker", "--passphrase-file", passFile(t, "short"))
	f.tty = []string{"first passphrase", "other passphrase"}
	f.call(t, 3, "net invite", "--dir", d, "--name", "worker")
	f.tty = []string{"terminal passphrase", "terminal passphrase"}
	f.call(t, 0, "net invite", "--dir", d, "--name", "worker")
	if !strings.Contains(f.err.String(), "different channel") {
		t.Fatal("missing passphrase reminder:", f.err.String())
	}
	file := filepath.Join(d, "worker.invite")
	data, err := os.ReadFile(file)
	if st, _ := os.Stat(file); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("invite file", err)
	}

	j := testCLI(t)
	j.tty = []string{"terminal passphrase"}
	j.call(t, 2, "join", file, "--key-file", keyFile)
	j.tty = []string{"wrong passphrase"}
	j.call(t, 3, "join", file)
	big := filepath.Join(t.TempDir(), "big.invite")
	if err := os.WriteFile(big, append(bytes.Repeat([]byte(" "), invite.MaxFile), data...), 0600); err != nil {
		t.Fatal(err)
	}
	j.tty = []string{"terminal passphrase"}
	j.call(t, 3, "join", big)
	// join - reads the file from stdin and the passphrase from the terminal.
	j.in.Write(data)
	j.tty = []string{"terminal passphrase"}
	j.out.Reset()
	j.call(t, 0, "join", "-")
	stored, err := keys.LoadMLDSA65(filepath.Join(j.state, "a1b2c3", "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	generated, err := keys.LoadMLDSA65(keyFile)
	if err != nil || stored.ID() != generated.ID() || !bytes.Equal(stored.Seed(), generated.Seed()) {
		t.Fatal("joined with another key", err)
	}
	s, err := trust.Open(filepath.Join(j.state, "a1b2c3"))
	if err != nil {
		t.Fatal(err)
	}
	if _, m, _ := s.Snapshot(); m == nil || m.Nodes[0].Name != "worker" {
		t.Fatal("joined without the manifest")
	}

	// A node that keeps its key: the invite has none and join needs --key.
	own, other := filepath.Join(t.TempDir(), "own.key"), filepath.Join(t.TempDir(), "other.key")
	pub := strings.Fields(f.call(t, 0, "keygen", "--out", own))[0]
	f.call(t, 0, "keygen", "--out", other)
	f.call(t, 0, "net add-node", "--dir", d, "--name", "nas", "--key", pub)
	pass := passFile(t, "nas passphrase")
	f.call(t, 0, "net invite", "--dir", d, "--name", "nas", "--passphrase-file", pass)
	k := testCLI(t)
	nas := filepath.Join(d, "nas.invite")
	k.call(t, 2, "join", nas, "--passphrase-file", pass)
	k.call(t, 3, "join", nas, "--passphrase-file", pass, "--key-file", other)
	if !strings.Contains(k.err.String(), "nas") {
		t.Fatal("the key error does not name the node:", k.err.String())
	}
	legacyNode, err := legacyGenerate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacyNode)
	legacyPath := filepath.Join(t.TempDir(), "legacy-node.key")
	if err := legacySave(legacyPath, legacyNode); err != nil {
		t.Fatal(err)
	}
	k.call(t, 3, "join", nas, "--passphrase-file", pass, "--key-file", legacyPath)
	if _, err := os.Stat(filepath.Join(k.state, "a1b2c3")); !os.IsNotExist(err) {
		t.Fatal("legacy node credential created state", err)
	}
	k.call(t, 0, "join", nas, "--passphrase-file", pass, "--key-file", own)

	// Names are case-insensitive on the command line, as in add-node.
	f.call(t, 0, "net remove-node", "--dir", d, "--name", "Worker")
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("remove-node kept the node key", err)
	}
	f.call(t, 2, "join", "--manifest", filepath.Join(d, "network.signed"))
}

func TestJoinMaximumEnvelope(t *testing.T) {
	// The envelope must be in compact form, so the maximum comes from eight
	// signatures over a payload padded inside the signature.
	var rootKeys []*keys.MLDSA65Identity
	var roots []keys.RootID
	for range 8 {
		root, err := keys.GenerateMLDSA65()
		if err != nil {
			t.Fatal(err)
		}
		rootKeys, roots = append(rootKeys, root), append(roots, root.RootID())
	}
	node, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	m := &manifest.Manifest{
		V:        manifest.Version,
		Network:  manifest.Network{ID: "a1b2c3", BaseDomain: "test.lab", Serial: 1},
		RootKeys: roots,
		Nodes:    []manifest.Node{{Name: "worker", Key: node.IDHex()}},
		ACL:      []manifest.Rule{},
	}
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, bytes.Repeat([]byte(" "), manifest.MaxPayload-len(body))...)
	raw, err := manifest.SignRootEnvelope(body, rootKeys...)
	if err != nil || len(raw) != manifest.MaxEnvelope {
		t.Fatal(len(raw), err)
	}
	i := invite.Invite{V: invite.Version, ID: m.Network.ID, Name: "worker", RootKeys: roots, Manifest: raw, Key: hex.EncodeToString(node.Seed())}
	pass := "maximum invite passphrase"
	file, err := i.Seal([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if len(file) <= 128*1024 || len(file) > invite.MaxFile {
		t.Fatalf("test invite length %d does not exercise the expanded limit", len(file))
	}
	j := testCLI(t)
	j.in.Write(file)
	j.call(t, 0, "join", "-", "--passphrase-file", passFile(t, pass))
	store, err := trust.Open(filepath.Join(j.state, m.Network.ID))
	if err != nil {
		t.Fatal(err)
	}
	_, got, stored := store.Snapshot()
	if got == nil || got.Nodes[0].Name != "worker" || !bytes.Equal(stored, raw) {
		t.Fatal("join did not persist maximum envelope")
	}
}
