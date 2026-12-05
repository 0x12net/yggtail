package overlay

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestScanAndContains(t *testing.T) {
	t.Cleanup(func() { Set(nil) })
	root := t.TempDir()
	write := func(dir, body string) {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "trust.json"), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("a1b2c3", `{"v":1,"id":"a1b2c3","root_keys":[]}`)
	write("0f0e0d", `{"v":1,"id":"0f0e0d"}`)
	write("bad", `{"v":1,"id":"bad"}`)
	write("123456", `{"v":1,"id":"654321"}`)
	got := Scan(root, "a1b2c3", "777777")
	want := []netip.Prefix{netip.MustParsePrefix("fd0f:e0d::/32"), netip.MustParsePrefix("fd77:7777::/32"), netip.MustParsePrefix("fda1:b2c3::/32")}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatal(got)
		}
	}
	if Contains(netip.MustParseAddr("fd0f:e0d::1")) {
		t.Fatal("prefix active before Set")
	}
	Set(got)
	for _, s := range []string{"fd0f:e0d::1", "fda1:b2c3:1234::1", "200::1", "3ff:ffff::1"} {
		a := netip.MustParseAddr(s)
		if !Contains(a) {
			t.Error("missed", s)
		}
	}
	for _, s := range []string{"fda1:b2c4::1", "fd5a:3c00::1", "2001:db8::1", "192.168.1.1"} {
		if Contains(netip.MustParseAddr(s)) {
			t.Error("rejected", s)
		}
	}
}
