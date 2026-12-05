package invite

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestKeylessInvite(t *testing.T) {
	root := strings.Repeat("42", 32)
	i := Invite{V: 1, ID: "a1b2c3", RootKeys: []string{root}, Bootstrap: []string{"quic://203.0.113.7:23235", "tls://vpn.example.org:443"}}
	encoded, err := i.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(encoded)
	if err != nil || got.ID != i.ID || got.Bootstrap[1] != i.Bootstrap[1] || got.RootKeys[0] != root {
		t.Fatal(got, err)
	}
	for _, bad := range []Invite{{V: 2, ID: "a1b2c3", RootKeys: i.RootKeys}, {V: 1, ID: "3d", RootKeys: i.RootKeys}, {V: 1, ID: "a1b2c3", RootKeys: []string{root, root}}, {V: 1, ID: "a1b2c3", RootKeys: i.RootKeys, Bootstrap: make([]string, 9)}} {
		if _, err := bad.Encode(); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	badJSON := `{"v":1,"id":"a1b2c3","root_keys":["` + root + `"],"key":"not-a-stage-1-invite"}`
	if _, err := Decode(prefix + base64.RawURLEncoding.EncodeToString([]byte(badJSON))); err == nil {
		t.Fatal("accepted an unsupported key-bearing invite")
	}
	for _, uri := range []string{"wss://vpn.example.org:443", "wss://vpn.example.org/mesh", "ws://192.0.2.1:80"} {
		wsJSON := `{"v":1,"id":"a1b2c3","root_keys":["` + root + `"],"bootstrap":["` + uri + `"]}`
		if _, err := Decode(prefix + base64.RawURLEncoding.EncodeToString([]byte(wsJSON))); err == nil {
			t.Fatal("accepted an invite with bootstrap", uri)
		}
	}
	for _, s := range []string{"tcp://foo:6", "192.0.2.1", "tls://user:pass@a:1", "tls://a:1?key=x", "wss://a:", "wss://vpn.example.org/mesh", "wss://vpn.example.org:443", "ws://192.0.2.1:80", "tls://a:1/path", "quic://a:99999"} {
		if ValidateURI(s) == nil {
			t.Fatal(s)
		}
	}
}
func TestPinnedBootstrapURI(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for _, s := range []string{"quic://203.0.113.5:23235?key=" + key, "tls://[2001:db8::1]:443?key=" + key, "tls://" + strings.Repeat("a", 190) + ":443?key=" + key} {
		if err := ValidateURI(s); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, s := range []string{"tls://a:1?", "tls://a:1?key=", "tls://a:1?key=" + key[2:], "tls://a:1?key=" + key + "00", "tls://a:1?key=" + strings.ToUpper(key),
		"tls://a:1?key=" + strings.Repeat("zz", 32), "tls://a:1?key=" + key + "&key=" + key, "tls://a:1?priority=1&key=" + key, "tls://a:1?key=" + key + "&sni=x",
		"tls://a:1?Key=" + key, "tls://a:1?password=x", "tls://a:1/p?key=" + key, "tls://a:1?key=" + key + "#f", "tcp://a:1?key=" + key} {
		if ValidateURI(s) == nil {
			t.Fatal(s)
		}
	}
	i := Invite{V: 1, ID: "a1b2c3", RootKeys: []string{key}, Bootstrap: []string{"quic://203.0.113.5:23235?key=" + key}}
	encoded, err := i.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(encoded); err != nil || got.Bootstrap[0] != i.Bootstrap[0] {
		t.Fatal(got, err)
	}
}
