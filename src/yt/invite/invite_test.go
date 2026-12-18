package invite

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func signed(t *testing.T, id string, root *keys.MLDSA65Identity, node *keys.MLDSA65Identity) []byte {
	t.Helper()
	all := []string{"*"}
	m := &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: id, BaseDomain: "test.lab", Serial: 1}, RootKeys: []keys.RootID{root.RootID()},
		Nodes: []manifest.Node{{Name: "laptop", Key: node.IDHex()}}, ACL: []manifest.Rule{{From: all, To: all, Ports: all}}}
	raw, err := manifest.Sign(m, root)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func generate(t *testing.T) *keys.MLDSA65Identity {
	t.Helper()
	k, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func generateRoot(t *testing.T) *keys.MLDSA65Identity {
	t.Helper()
	k, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestInviteFile(t *testing.T) {
	root, otherRoot := generateRoot(t), generateRoot(t)
	node, other := generate(t), generate(t)
	pass := []byte("correct horse")
	i := Invite{V: Version, ID: "a1b2c3", Name: "laptop", RootKeys: []keys.RootID{root.RootID()}, Bootstrap: []string{"quic://203.0.113.7:23235", "tls://vpn.example.org:443"},
		Manifest: signed(t, "a1b2c3", root, node), Key: hex.EncodeToString(node.Seed())}
	raw, err := i.Seal(pass)
	if err != nil {
		t.Fatal(err)
	}
	var head file
	if err := json.Unmarshal(raw, &head); err != nil || head.V != Version || head.KDF != (kdf{"scrypt", 16, 8, 1}) || len(head.Salt) != 16 || len(head.Nonce) != 24 {
		t.Fatal("header", head.KDF, err)
	}
	if bytes.Contains(raw, []byte("laptop")) || bytes.Contains(raw, []byte(i.Key)) {
		t.Fatal("plaintext leaked into the file")
	}
	got, m, err := Open(raw, pass)
	if err != nil || got.Key != i.Key || got.Name != "laptop" || got.Bootstrap[1] != i.Bootstrap[1] || !bytes.Equal(got.Manifest, i.Manifest) || m.Nodes[0].Key != node.IDHex() {
		t.Fatal("round trip", err)
	}
	if again, _ := i.Seal(pass); bytes.Equal(again, raw) {
		t.Fatal("salt or nonce reused")
	}
	if _, _, err := Open(raw, []byte("wrong passphrase")); err == nil {
		t.Fatal("accepted a wrong passphrase")
	}
	for _, short := range []string{"", "1234567", "пароль7"} {
		if _, err := i.Seal([]byte(short)); err == nil {
			t.Fatalf("accepted passphrase %q", short)
		}
	}
	if _, err := i.Seal([]byte("пароль78")); err != nil {
		t.Fatal("8 characters refused:", err)
	}
	// KDF bounds are checked before the key derivation; changing accepted
	// parameters breaks the authentication.
	for _, k := range []kdf{{"scrypt", 14, 8, 1}, {"scrypt", 19, 8, 1}, {"scrypt", 16, 16, 1}, {"scrypt", 16, 8, 2}, {"argon2", 16, 8, 1}, {"scrypt", 15, 8, 1}} {
		f := head
		f.KDF = k
		b, _ := json.Marshal(f)
		if _, _, err := Open(b, pass); err == nil {
			t.Fatal("accepted", k)
		}
	}
	// Audit finding S-14: log2n above 16 (128 MiB and more) is refused
	// before the key derivation.
	for _, n := range []int{17, 18} {
		f := head
		f.KDF = kdf{"scrypt", n, 8, 1}
		b, _ := json.Marshal(f)
		if _, _, err := Open(b, pass); err == nil || !strings.Contains(err.Error(), "KDF parameters") {
			t.Fatal("log2n", n, err)
		}
	}
	for _, edit := range []func(*file){func(f *file) { f.Salt[0] ^= 1 }, func(f *file) { f.Nonce[0] ^= 1 }, func(f *file) { f.CT[0] ^= 1 }, func(f *file) { f.Salt = f.Salt[1:] }, func(f *file) { f.V = 1 }, func(f *file) { f.V = 2 }} {
		var f file
		_ = json.Unmarshal(raw, &f)
		edit(&f)
		b, _ := json.Marshal(f)
		if _, _, err := Open(b, pass); err == nil {
			t.Fatal("accepted a tampered file")
		}
	}
	if _, _, err := Open(append(bytes.Repeat([]byte(" "), MaxFile), raw...), pass); err == nil || !strings.Contains(err.Error(), strconv.Itoa(MaxFile)) {
		t.Fatal("accepted a file over the serialized size limit", err)
	}
	if _, _, err := Open([]byte(`{"v":1,"extra":1}`), pass); err == nil {
		t.Fatal("accepted unknown header fields")
	}
	bad := map[string]Invite{
		"signed outside root_keys": {V: Version, ID: "a1b2c3", Name: "laptop", RootKeys: []keys.RootID{otherRoot.RootID()}, Manifest: i.Manifest},
		"invite id differs":        {V: Version, ID: "d4e5f6", Name: "laptop", RootKeys: i.RootKeys, Manifest: i.Manifest},
		"name missing":             {V: Version, ID: "a1b2c3", Name: "phone", RootKeys: i.RootKeys, Manifest: i.Manifest},
		"key of another node":      {V: Version, ID: "a1b2c3", Name: "laptop", RootKeys: i.RootKeys, Manifest: i.Manifest, Key: hex.EncodeToString(other.Seed())},
		"too many bootstrap":       {V: Version, ID: "a1b2c3", Name: "laptop", RootKeys: i.RootKeys, Manifest: i.Manifest, Bootstrap: make([]string, 9)},
		"version":                  {V: 1, ID: "a1b2c3", Name: "laptop", RootKeys: i.RootKeys, Manifest: i.Manifest},
		"transitional version":     {V: 2, ID: "a1b2c3", Name: "laptop", RootKeys: i.RootKeys, Manifest: i.Manifest},
	}
	for name, b := range bad {
		if _, err := b.Seal(pass); err == nil {
			t.Fatal("sealed an invite with", name)
		}
	}
	keyless := i
	keyless.Key = ""
	if _, err := keyless.Seal(pass); err != nil {
		t.Fatal("keyless invite", err)
	}
}

func TestValidateURI(t *testing.T) {
	key := strings.Repeat("4a", 32)
	for _, s := range []string{"quic://203.0.113.7:23235", "tls://vpn.example.org:443", "tls://[2001:db8::1]:443", "quic://203.0.113.7:23235?key=" + key} {
		if err := ValidateURI(s); err != nil {
			t.Fatal(s, err)
		}
	}
	if PinnedKey("tls://a.example:1?key="+key) != key || PinnedKey("tls://a.example:1") != "" {
		t.Fatal("PinnedKey")
	}
	for _, s := range []string{"tls://a:1?key=" + strings.ToUpper(key), "tls://a:1?key=" + key + "&x=1", "tls://a:1?x=1&key=" + key, "tls://a:1?key=" + key[:62], "tls://a:1?key=", "tls://a:1?Key=" + key, "tcp://foo:6", "192.0.2.1", "tls://user:pass@a:1", "tls://a:1?key=x", "wss://a:", "wss://vpn.example.org/mesh", "wss://vpn.example.org:443", "ws://192.0.2.1:80", "tls://a:1/path", "quic://a:99999", "tls://a:1#f"} {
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
}
