package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	priv, err := legacyGenerate()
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
	return "tls://" + l.Addr().String(), legacyPublicHex(priv), got
}

func TestPublishFromAdmin(t *testing.T) {
	f := testCLI(t)
	d := t.TempDir()
	accepting, acceptingKey, accepted := fakeMember(t, "tls", 0)
	current, currentKey, _ := fakeMember(t, "quic", 1)
	rejecting, rejectingKey, _ := fakeMember(t, "tls", 2)
	impostor, impostorKey, impostorGot := fakeMember(t, "tls", 0)
	legacy, legacyKey, legacyGot := fakeLegacyMember(t)
	f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
	for name, key := range map[string]string{"accepting": acceptingKey, "current": currentKey, "rejecting": rejectingKey, "legacy": legacyKey} {
		f.call(t, 0, "net add-node", "--dir", d, "--name", name, "--key", key)
	}
	signed, err := os.ReadFile(filepath.Join(d, "network.signed"))
	if err != nil {
		t.Fatal(err)
	}
	pin := func(uri, key string) string { return uri + "?key=" + key }
	unpinned := "tls://127.0.0.1:1"
	// One member on two addresses: the server proving another key fails, the
	// next address of the same member delivers, and the member counts once.
	admin := `{bootstrap:["` + pin(impostor, acceptingKey) + `", "` + pin(accepting, acceptingKey) + `", "` + unpinned + `"]}`
	if err := os.WriteFile(filepath.Join(d, "admin.hjson"), []byte(admin), 0600); err != nil {
		t.Fatal(err)
	}
	out := f.call(t, 0, "net publish", "--dir", d)
	if !strings.Contains(out, pin(accepting, acceptingKey)+": accepted") || !strings.Contains(out, pin(impostor, acceptingKey)+": ") || !strings.Contains(out, "\ndelivered to 1 of 1 members") {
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

	// After an answer the other addresses of that member are not tried.
	if out := f.call(t, 0, "net publish", "--dir", d, "--to", pin(accepting, acceptingKey), "--to", pin(impostor, acceptingKey)); !strings.Contains(out, pin(impostor, acceptingKey)+": skipped") {
		t.Fatal(out)
	}
	<-accepted
	// Every member took it: an equal serial counts as delivered.
	if out := f.call(t, 0, "net publish", "--dir", d, "--to", pin(accepting, acceptingKey), "--to", pin(current, currentKey)); !strings.Contains(out, ": already newer or equal") || !strings.Contains(out, "\ndelivered to 2 of 2 members") {
		t.Fatal(out)
	}
	<-accepted
	// A rejection next to a delivery is a partial delivery unless --require allows it.
	partial := []string{"--dir", d, "--to", pin(accepting, acceptingKey), "--to", pin(rejecting, rejectingKey)}
	if out := f.call(t, exitPartial, "net publish", partial...); !strings.Contains(out, ": rejected: ") || !strings.Contains(out, "\ndelivered to 1 of 2 members") {
		t.Fatal(out)
	}
	<-accepted
	out = f.call(t, 0, "net publish", append(partial, "--require", "1", "--json")...)
	var summary publishSummary
	if err := json.Unmarshal([]byte(out), &summary); err != nil || summary.Delivered != 1 || summary.Members != 2 || summary.Required != 1 || len(summary.Results) != 2 {
		t.Fatal(out, err)
	}
	<-accepted
	// With --json a failed verdict is part of the one summary object.
	out = f.call(t, exitPartial, "net publish", append(partial, "--json")...)
	summary = publishSummary{}
	if err := json.Unmarshal([]byte(out), &summary); err != nil || summary.Code != exitPartial || !strings.Contains(summary.Error, "delivered to 1 of 2 members") || f.err.Len() != 0 {
		t.Fatal(out, f.err.String(), err)
	}
	<-accepted

	// Exit code 3 when nobody accepted: a rejection, a wrong key, an Ed25519
	// server, or no pinned destination at all.
	f.call(t, 3, "net publish", "--dir", d, "--to", pin(rejecting, rejectingKey), "--to", pin(impostor, acceptingKey))
	f.call(t, 3, "net publish", "--dir", d, "--to", pin(legacy, legacyKey))
	f.call(t, 3, "net publish", "--dir", d, "--to", unpinned)
	if len(impostorGot) != 0 || len(legacyGot) != 0 {
		t.Fatal("a server proving another key or suite received the manifest")
	}

	// A key outside the manifest stops the command before anything is sent.
	f.call(t, 2, "net publish", "--dir", d, "--to", pin(accepting, acceptingKey), "--to", pin(impostor, impostorKey))
	if len(accepted) != 0 || len(impostorGot) != 0 {
		t.Fatal("a destination received the manifest although one destination is not a member")
	}

	f.call(t, 2, "net publish", "--dir", d, "--require", "2")
	f.call(t, 2, "net publish", "--dir", d, "--require", "-1")
	f.call(t, 2, "net publish", "--dir", d, "--wait")
	f.call(t, 2, "net publish", "--dir", d, "--local", "--to", pin(accepting, acceptingKey))
	f.call(t, 2, "net publish", "--dir", d, "--local", "--require", "1")
}

func TestPublishLocalWait(t *testing.T) {
	old := publishWait
	publishWait = 100 * time.Millisecond
	t.Cleanup(func() { publishWait = old })
	for _, c := range []struct {
		propagation string
		code        int
	}{
		{`[]`, exitWaitTimeout},
		{`[{"Public":false,"Serial":18446744073709551615}]`, exitWaitTimeout},
		{`[{"Public":true,"Serial":18446744073709551615}]`, 0},
	} {
		f := testCLI(t)
		fakeNodeWith(t, f, c.propagation)
		d := t.TempDir()
		f.call(t, 0, "net init", "--dir", d, "--base-domain", "test.lab", "--id", "a1b2c3")
		f.call(t, 0, "net add-node", "--dir", d, "--name", "n1", "--generate-key")
		f.call(t, c.code, "net publish", "--local", "--wait", "--dir", d, "--id", "a1b2c3")
	}
}
