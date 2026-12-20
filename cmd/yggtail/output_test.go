package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

func newKey(t *testing.T) *keys.MLDSA65Identity {
	t.Helper()
	k, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRemoveNodeOutput(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	node := newKey(t)
	fp := keys.NodeFingerprint(node.ID())
	f.call(t, 0, "net add-node", "--dir", d, "--name", "gone", "--key", node.IDHex())
	f.call(t, 0, "net add-node", "--dir", d, "--name", "kept", "--key", newKey(t).IDHex())
	out := f.call(t, 0, "net remove-node", "--dir", d, "--name", "Gone")
	if !strings.HasPrefix(out, "Removed node gone ("+fp+")\nSerial ") {
		t.Fatalf("remove-node output:\n%s", out)
	}
	if !strings.Contains(f.err.String(), "Run yggtail net publish so the members drop gone") {
		t.Fatalf("no publish hint: %s", f.err.String())
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "gone", "--key", node.IDHex())
	var got struct {
		Removed, Key, Fp string
		Serial           uint64
		Signers          []string
	}
	out = f.call(t, 0, "net remove-node", "--dir", d, "--name", "gone", "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Removed != "gone" || got.Key != node.IDHex() || got.Fp != fp || got.Serial == 0 || len(got.Signers) != 1 {
		t.Fatalf("remove-node --json: %s, %v", out, err)
	}
}

func TestRootSetOutput(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3", "--json")
	var init struct {
		RootFp string `json:"root_fp"`
	}
	if err := json.Unmarshal(f.out.Bytes(), &init); err != nil {
		t.Fatal(err)
	}
	other := newKey(t).RootID()
	otherFp := keys.RootFingerprint(other)
	out := f.call(t, 0, "net root add", other.String(), "--dir", d)
	if out != "Root keys in network.hjson: "+init.RootFp+", "+otherFp+"\nNot signed yet: sign with yggtail net sign and the root key you choose" {
		t.Fatalf("root add output:\n%s", out)
	}
	var got struct {
		RootFps []string `json:"root_fps"`
	}
	out = f.call(t, 0, "net root remove", init.RootFp, "--dir", d, "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || !slices.Equal(got.RootFps, []string{otherFp}) {
		t.Fatalf("root remove --json: %s, %v", out, err)
	}
}

func TestTrustResetOutput(t *testing.T) {
	f := testCLI(t)
	dir := filepath.Join(f.state, "a1b2c3")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := keys.SaveMLDSA65(filepath.Join(dir, "node.key"), newKey(t)); err != nil {
		t.Fatal(err)
	}
	oldRoot, newRoot := newKey(t).RootID(), newKey(t).RootID()
	if err := trust.Initialize(dir, "a1b2c3", []keys.RootID{oldRoot}); err != nil {
		t.Fatal(err)
	}
	oldFp, newFp := keys.RootFingerprint(oldRoot), keys.RootFingerprint(newRoot)
	out := f.call(t, 0, "trust reset", "--root", newRoot.String())
	if out != "Trust reset for network a1b2c3\nRoot keys before: "+oldFp+"\nRoot keys now:    "+newFp {
		t.Fatalf("trust reset output:\n%s", out)
	}
	var got struct {
		ID      string   `json:"id"`
		Old     []string `json:"old_root_fps"`
		RootFps []string `json:"root_fps"`
	}
	out = f.call(t, 0, "trust reset", "--root", oldRoot.String(), "--json")
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.ID != "a1b2c3" || !slices.Equal(got.Old, []string{newFp}) || !slices.Equal(got.RootFps, []string{oldFp}) {
		t.Fatalf("trust reset --json: %s, %v", out, err)
	}
	// A damaged trust.json is what trust reset repairs.
	if err := os.WriteFile(filepath.Join(dir, "trust.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if out = f.call(t, 0, "trust reset", "--root", newRoot.String()); !strings.Contains(out, "Root keys before: unreadable\n") {
		t.Fatalf("damaged trust.json:\n%s", out)
	}
}

func TestFirstInviteHint(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	pass := passFile(t, "invite passphrase")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "first", "--generate-key")
	f.call(t, 0, "net invite", "--dir", d, "--name", "first", "--passphrase-file", pass)
	if strings.Contains(f.err.String(), "net publish") {
		t.Fatalf("first invite shows the publish hint: %s", f.err.String())
	}
	f.call(t, 0, "net add-node", "--dir", d, "--name", "second", "--generate-key")
	f.call(t, 0, "net invite", "--dir", d, "--name", "second", "--passphrase-file", pass)
	if !strings.Contains(f.err.String(), "net publish --to") {
		t.Fatalf("second invite lacks the publish hint: %s", f.err.String())
	}
}
