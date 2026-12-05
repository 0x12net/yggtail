package node

import (
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

func TestPeerPolicy(t *testing.T) {
	for _, s := range []string{"fd5a:3c00::1", "2fe::1", "300::1", "::1", "::", "ff02::1", "127.0.0.1", "0.0.0.0", "::ffff:127.2.3.4"} {
		if peerAllowed(net.ParseIP(s)) {
			t.Errorf("allowed %s", s)
		}
	}
	for _, s := range []string{"192.168.1.12", "203.0.113.2", "fe80::1"} {
		if !peerAllowed(net.ParseIP(s)) {
			t.Errorf("rejected %s", s)
		}
	}
}
func TestListenExpansion(t *testing.T) {
	want := []string{"quic://[::]:23100", "tls://[::]:23100"}
	if got := listenerURIs(nil, 0x3c); !reflect.DeepEqual(got, want) {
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
