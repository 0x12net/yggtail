package endpoints

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestComposition(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("203.0.113.4")}
	got := Collect([]string{"vpn.example.net", "wss://proxy.test/path", "tls://proxy.test:443"}, []string{"quic://[::]:22", "tls://[::]:23"}, []string{"quic://198.51.100.1:1234"}, []string{"tls://198.51.100.1:23"}, local, 23100)
	want := []string{"quic://vpn.example.net:22", "tls://vpn.example.net:23", "tls://proxy.test:443", "quic://198.51.100.1:1234", "tls://198.51.100.1:23", "quic://203.0.113.4:22", "tls://203.0.113.4:23", "quic://192.168.1.5:22", "tls://192.168.1.5:23"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	for _, bad := range []string{"quic://[fe80::2]:12", "tls://169.254.1.1:12", "quic://[fd5a::1]:12", "tls://[301::1]:12", "ws://127.0.0.1:12", "wss://vpn.example.net:443", "tls://[::ffff:127.0.0.1]:22", "quic://bad_host:12"} {
		if Valid(bad) {
			t.Error(bad)
		}
	}
}
func TestSignedRecord(t *testing.T) {
	dir := t.TempDir()
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "seq"), []byte("6000000000000"), 0600); err != nil {
		t.Fatal(err)
	}
	r, raw, err := Issue(dir, "3c", priv, []string{"quic://192.168.0.2:10"}, "cone", true)
	if err != nil || r.Seq != 6000000000001 {
		t.Fatal(r.Seq, err)
	}
	isMember := func(k string) bool { return k == r.Key }
	valid, err := Verify(raw, "3c", isMember)
	if err != nil || !reflect.DeepEqual(valid, r) {
		t.Fatal(valid, err)
	}
	if _, err = Verify(raw, "3e", isMember); err == nil {
		t.Fatal("foreign id accepted")
	}
	if _, err = Verify(raw, "3c", func(string) bool { return false }); err == nil {
		t.Fatal("foreign key accepted")
	}
	r.Endpoints = append(r.Endpoints, "quic://127.0.0.1:12", "wss://vpn.example.net:443", "wss://vpn.example.net/mesh")
	b, _ := json.Marshal(r)
	raw, _ = manifest.SignEnvelope(Context, b, priv)
	valid, err = Verify(raw, "3c", isMember)
	if err != nil || !reflect.DeepEqual(valid.Endpoints, []string{"quic://192.168.0.2:10"}) {
		t.Fatal(valid, err)
	}
	wrong, _ := keys.Generate()
	raw, _ = manifest.SignEnvelope(Context, b, wrong)
	if _, err = Verify(raw, "3c", isMember); err == nil {
		t.Fatal("forged signature accepted")
	}
	raw, _ = manifest.SignEnvelope(manifest.ManifestContext, b, priv)
	if _, err = Verify(raw, "3c", isMember); err == nil {
		t.Fatal("wrong context accepted")
	}
}
