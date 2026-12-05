package node

import (
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
)

func TestPeerPolicy(t *testing.T) {
	// This instance and another instance on the same machine.
	overlay.Set(overlay.Scan(t.TempDir(), "a1b2c3", "d4e5f6"))
	t.Cleanup(func() { overlay.Set(nil) })
	for _, s := range []string{"fda1:b2c3::1", "fda1:b2c3:1234::1", "fdd4:e5f6::1", "2fe::1", "300::1", "::1", "::", "ff02::1", "127.0.0.1", "0.0.0.0", "::ffff:127.2.3.4", "fe80::1", "febf::1", "169.254.1.1", "::ffff:169.254.0.1"} {
		if peerAllowed(net.ParseIP(s)) {
			t.Errorf("allowed %s", s)
		}
	}
	for _, s := range []string{"192.168.1.12", "203.0.113.2", "100.64.0.1", "fda1:b2c4::1", "fd00::1"} {
		if !peerAllowed(net.ParseIP(s)) {
			t.Errorf("rejected %s", s)
		}
	}
}
func TestPunchTargets(t *testing.T) {
	local := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("100.64.0.0/16"), netip.MustParsePrefix("fd12:3456::/64")}
	var offered []netip.AddrPort
	for _, s := range []string{
		"203.0.113.5:4000", "[2001:db8::5]:4000", // public: kept
		"192.168.1.20:4000", "100.64.3.4:4000", "[fd12:3456::9]:4000", "[::ffff:192.168.1.21]:4000", // inside our prefixes: kept
		"192.168.2.20:4000", "10.0.0.1:4000", "100.65.0.1:4000", "[fd99::1]:4000", // private or CGNAT elsewhere: dropped
		"[fe80::1]:4000", "169.254.1.1:4000", "127.0.0.1:4000", "203.0.113.5:4000", // filtered or duplicate
	} {
		offered = append(offered, netip.MustParseAddrPort(s))
	}
	got := punchTargets(offered, local)
	want := []netip.AddrPort{}
	for _, s := range []string{"203.0.113.5:4000", "[2001:db8::5]:4000", "192.168.1.20:4000", "100.64.3.4:4000", "[fd12:3456::9]:4000", "192.168.1.21:4000"} {
		want = append(want, netip.MustParseAddrPort(s))
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
func TestListenExpansion(t *testing.T) {
	want := []string{"quic://[::]:23235", "tls://[::]:23235"}
	if got := listenerURIs(nil, manifest.DefaultPort("a1b2c3")); !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	got := listenerURIs([]string{"[::1]:80", "tls://192.168.0.1:89"}, 0)
	if !reflect.DeepEqual(got, []string{"quic://[::1]:80", "tls://[::1]:80", "tls://192.168.0.1:89"}) {
		t.Fatal(got)
	}
}
func TestBootstrapCache(t *testing.T) {
	dir := t.TempDir()
	n := runtimeNode{dir: dir}
	hints := []string{}
	for i := range 10 {
		hints = append(hints, "tls://example.org:"+strconv.Itoa(i+1))
	}
	if err := n.loadCache(hints); err != nil {
		t.Fatal(err)
	}
	if err := n.saveCache(); err != nil {
		t.Fatal(err)
	}
	m := runtimeNode{dir: filepath.Clean(dir)}
	if err := m.loadCache(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.cache.Bootstrap, hints[2:]) {
		t.Fatal(m.cache)
	}
	if err := m.hint(hints[5], true); err != nil || len(m.cache.Bootstrap) != 7 {
		t.Fatal(err, m.cache)
	}
	for _, bad := range []string{"tcp://10.0.0.1:1", "quic://10.0.0.1:1?key=whatever", "ws://127.0.0.1:80", "wss://example.org:443", "wss://example.org/mesh", "no-uri"} {
		if err := m.hint(bad, false); err == nil {
			t.Fatal(bad)
		}
	}
}
