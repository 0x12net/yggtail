package endpoints

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
)

func TestComposition(t *testing.T) {
	// This instance and another instance on the same machine.
	overlay.Set(overlay.Scan(t.TempDir(), "a1b2c3", "d4e5f6"))
	t.Cleanup(func() { overlay.Set(nil) })
	local := []netip.Addr{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("203.0.113.4")}
	got := Collect([]string{"vpn.example.net", "wss://proxy.test/path", "tls://proxy.test:443"}, []string{"quic://[::]:22", "tls://[::]:23"}, []string{"quic://198.51.100.1:1234"}, []string{"tls://198.51.100.1:23"}, local, 23235)
	want := []string{"quic://vpn.example.net:22", "tls://vpn.example.net:23", "tls://proxy.test:443", "quic://198.51.100.1:1234", "tls://198.51.100.1:23", "quic://203.0.113.4:22", "tls://203.0.113.4:23", "quic://192.168.1.5:22", "tls://192.168.1.5:23"}
	if !reflect.DeepEqual(URIs(got), want) {
		t.Fatalf("got %q", URIs(got))
	}
	sources := []string{"advertise", "advertise", "advertise", "upnp", "observed", "local", "local", "local", "local"}
	for i, e := range got {
		if e.Source != sources[i] {
			t.Errorf("%s: source %s, want %s", e.URI, e.Source, sources[i])
		}
	}
	for _, bad := range []string{"quic://[fe80::2]:12", "tls://169.254.1.1:12", "quic://[fda1:b2c3::1]:12", "tls://[fdd4:e5f6:1234::1]:12", "tls://[301::1]:12", "ws://127.0.0.1:12", "wss://vpn.example.net:443", "tls://[::ffff:127.0.0.1]:22", "quic://bad_host:12", "quic://203.0.113.5:12?key=" + strings.Repeat("ab", 32)} {
		if Valid(bad) {
			t.Error(bad)
		}
	}
}
func TestScope(t *testing.T) {
	for uri, want := range map[string]string{"quic://203.0.113.5:1": "public", "tls://[2001:db8::1]:1": "public", "tls://vpn.example.com:443": "public", "quic://192.168.1.10:1": "lan", "quic://10.1.2.3:1": "lan", "quic://172.16.0.1:1": "lan", "tls://[fd00::1]:1": "lan"} {
		if got := Scope(uri); got != want {
			t.Errorf("%s: %s, want %s", uri, got, want)
		}
	}
}
func TestForeignULAIsNotOverlay(t *testing.T) {
	overlay.Set(overlay.Scan(t.TempDir(), "a1b2c3"))
	t.Cleanup(func() { overlay.Set(nil) })
	if !Valid("quic://[fda1:b2c4::1]:12") || !Valid("quic://[fd00::1]:12") || Valid("quic://[fda1:b2c3::1]:12") {
		t.Fatal("overlay filter does not follow the local networks")
	}
}
func TestSignedRecord(t *testing.T) {
	dir := t.TempDir()
	priv, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "seq"), []byte("6000000000000"), 0600); err != nil {
		t.Fatal(err)
	}
	r, raw, err := Issue(dir, "a1b2c3", priv, []string{"quic://192.168.0.2:10"}, "cone", true)
	if err != nil || r.Seq != 6000000000001 {
		t.Fatal(r.Seq, err)
	}
	isMember := func(k string) bool { return k == r.Key }
	valid, err := Verify(raw, "a1b2c3", isMember)
	if err != nil || !reflect.DeepEqual(valid, r) {
		t.Fatal(valid, err)
	}
	if _, err = Verify(raw, "d4e5f6", isMember); err == nil {
		t.Fatal("foreign id accepted")
	}
	if _, err = Verify(raw, "a1b2c3", func(string) bool { return false }); err == nil {
		t.Fatal("foreign key accepted")
	}
	// VerifyIf shows the claimed key and seq to the caller before the signature.
	var seenKey string
	var seenSeq uint64
	if _, err = VerifyIf(raw, "a1b2c3", func(k string, seq uint64) bool { seenKey, seenSeq = k, seq; return false }); err == nil || seenKey != r.Key || seenSeq != r.Seq {
		t.Fatal("refused record accepted or wrong claim", seenKey, seenSeq, err)
	}
	r.Endpoints = append(r.Endpoints, "quic://127.0.0.1:12", "wss://vpn.example.net:443", "wss://vpn.example.net/mesh")
	b, _ := json.Marshal(r)
	raw, _ = manifest.SignEnvelope(Context, b, priv)
	valid, err = Verify(raw, "a1b2c3", isMember)
	if err != nil || !reflect.DeepEqual(valid.Endpoints, []string{"quic://192.168.0.2:10"}) {
		t.Fatal(valid, err)
	}
	wrong, _ := keys.GenerateMLDSA65()
	raw, _ = manifest.SignEnvelope(Context, b, wrong)
	if _, err = Verify(raw, "a1b2c3", isMember); err == nil {
		t.Fatal("forged signature accepted")
	}
	raw, _ = manifest.SignEnvelope(manifest.ManifestContext, b, priv)
	if _, err = Verify(raw, "a1b2c3", isMember); err == nil {
		t.Fatal("wrong context accepted")
	}
}

func TestEndpointRecordSerializedLimit(t *testing.T) {
	key, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	r := Record{V: Version, ID: "a1b2c3", Key: key.IDHex(), Seq: ^uint64(0), NAT: "symmetric", Punch: true}
	// The conservative raw URI bound is 270 ASCII bytes. The shape fixture
	// reaches the full serialized cap even though real host names are shorter.
	for range 16 {
		r.Endpoints = append(r.Endpoints, strings.Repeat("a", 270))
	}
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := manifest.SignEnvelope(Context, body, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != MaxRecord || MaxRecord != 13186 {
		t.Fatalf("record bytes %d, cap %d", len(raw), MaxRecord)
	}
	if _, err := Verify(append(raw, ' '), r.ID, func(string) bool { return true }); err == nil {
		t.Fatal("oversize accepted")
	}

	// A full list of longest valid DNS endpoints still fits the cap.
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for i := range r.Endpoints {
		r.Endpoints[i] = "quic://" + host + ":65535"
	}
	body, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = manifest.SignEnvelope(Context, body, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(raw, r.ID, func(id string) bool { return id == key.IDHex() })
	if err != nil || len(got.Endpoints) != 16 {
		t.Fatalf("maximum valid record %d: %v", len(got.Endpoints), err)
	}

	// An old record payload cannot be interpreted as a digest node ID,
	// even when signed with the current envelope and signature context.
	r.V = 1
	body, err = json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = manifest.SignEnvelope(Context, body, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(raw, r.ID, func(string) bool { return true }); err == nil {
		t.Fatal("legacy record payload accepted")
	}
}
