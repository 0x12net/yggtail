package main

import (
	"bytes"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	upstream "github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// fakeMember answers manifest pushes on scheme with verdict and records the envelopes.
func fakeMember(t *testing.T, scheme string, verdict byte) (uri, key string, got chan []byte) {
	t.Helper()
	priv, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := upstream.NewIdentityCertificate(priv.PrivateKey(), priv.ID())
	if err != nil {
		t.Fatal(err)
	}
	c, err := core.New(cert, nil, core.Identity{NodeIdentity: priv}, core.AuthenticatedHandshake(true),
		core.SessionPolicy(func(types.NodeID, bool, *byte, bool, bool, bool) bool { return true }), core.ManifestPush(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	got = make(chan []byte, 4)
	c.SetManifestPushHandler(func(conn net.Conn, _ net.Addr) {
		if envelope, ok, err := core.ReadManifestPush(conn); ok && err == nil {
			got <- envelope
			_, _ = conn.Write([]byte{verdict})
		}
	})
	l, err := c.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	return scheme + "://" + l.Addr().String(), priv.IDHex(), got
}

func fakeLegacyMember(t *testing.T) (uri, key string, got chan []byte) {
	t.Helper()
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &upstream.NodeConfig{PrivateKey: upstream.KeyBytes(priv)}
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	c, err := core.New(cfg.Certificate, nil, core.ManifestPush(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	got = make(chan []byte, 1)
	c.SetManifestPushHandler(func(conn net.Conn, _ net.Addr) {
		if envelope, ok, err := core.ReadManifestPush(conn); ok && err == nil {
			got <- envelope
			_, _ = conn.Write([]byte{0})
		}
	})
	l, err := c.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
	if err != nil {
		t.Fatal(err)
	}
	return "tls://" + l.Addr().String(), keys.PublicHex(priv), got
}

func TestPublishFromAdmin(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
	signed, err := os.ReadFile(filepath.Join(d, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	accepting, acceptingKey, accepted := fakeMember(t, "tls", 0)
	current, currentKey, _ := fakeMember(t, "quic", 1)
	rejecting, rejectingKey, _ := fakeMember(t, "tls", 2)
	impostor, _, impostorGot := fakeMember(t, "tls", 0)
	unpinned := "tls://127.0.0.1:1"
	admin := `{bootstrap:["` + accepting + `?key=` + acceptingKey + `", "` + impostor + `?key=` + acceptingKey + `", "` + unpinned + `"]}`
	if err := os.WriteFile(filepath.Join(d, "admin.hjson"), []byte(admin), 0600); err != nil {
		t.Fatal(err)
	}

	out := f.call(t, 0, "net publish", "--dir", d)
	if !strings.Contains(out, accepting+"?key="+acceptingKey+": accepted") || !strings.Contains(out, impostor+"?key="+acceptingKey+": ") {
		t.Fatal(out)
	}
	if !bytes.Equal(<-accepted, signed) {
		t.Fatal("the pinned member received another envelope")
	}
	if len(impostorGot) != 0 {
		t.Fatal("a server proving another key received the manifest")
	}
	if !strings.Contains(f.err.String(), "Warning: skipping "+unpinned) {
		t.Fatal("unpinned URI not skipped with a warning:", f.err.String())
	}

	if out := f.call(t, 0, "net publish", "--dir", d, "--to", current+"?key="+currentKey); !strings.Contains(out, ": already newer or equal") {
		t.Fatal(out)
	}
	// Exit code 3 when nobody accepted: a rejection, a wrong key, or no pinned destination at all.
	if out := f.call(t, 3, "net publish", "--dir", d, "--to", rejecting+"?key="+rejectingKey, "--to", impostor+"?key="+acceptingKey); !strings.Contains(out, ": rejected: ") {
		t.Fatal(out)
	}
	if len(impostorGot) != 0 {
		t.Fatal("a server proving another key received the manifest")
	}
	legacy, legacyKey, legacyGot := fakeLegacyMember(t)
	f.call(t, 3, "net publish", "--dir", d, "--to", legacy+"?key="+legacyKey)
	if len(legacyGot) != 0 {
		t.Fatal("legacy Ed25519 server received an ML-DSA manifest")
	}
	f.call(t, 3, "net publish", "--dir", d, "--to", unpinned)
	f.call(t, 2, "net publish", "--dir", d, "--wait")
	f.call(t, 2, "net publish", "--dir", d, "--local", "--to", accepting+"?key="+acceptingKey)
}
