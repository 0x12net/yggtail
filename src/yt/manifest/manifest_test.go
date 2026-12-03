package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func priv(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
func sample() *Manifest {
	return &Manifest{Network: Network{ID: "3c", BaseDomain: "home.test", Serial: 1, Nameservers: []string{"1.1.1.1", "[::1]:53"}}, RootKeys: []string{keys.PublicHex(priv(0))}, Nodes: []Node{{Name: "nas", Key: keys.PublicHex(priv(1)), Tags: []string{"storage"}}, {Name: "pc", Key: keys.PublicHex(priv(2))}}, ACL: []Rule{{From: []string{"tag:storage"}, To: []string{"subnet:pc", "subnet:tag:storage", "subnet:*", "*"}, Ports: []string{"tcp/22", "udp/1-65535", "udp/*", "icmp", "*"}}}}
}
func TestValidation(t *testing.T) {
	tests := map[string]func(*Manifest){
		"odd ID": func(m *Manifest) { m.Network.ID = "3d" }, "uppercase ID": func(m *Manifest) { m.Network.ID = "3C" }, "invalid id range": func(m *Manifest) { m.Network.ID = "100" },
		"too many labels": func(m *Manifest) { m.Network.BaseDomain = strings.Repeat("a.", 10) + "a" }, "empty dns label": func(m *Manifest) { m.Network.BaseDomain = "x..y" }, "trailing dot": func(m *Manifest) { m.Network.BaseDomain = "x." },
		"bad nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"example.test"} }, "many nameservers": func(m *Manifest) { m.Network.Nameservers = make([]string, 5) },
		"zero serial": func(m *Manifest) { m.Network.Serial = 0 }, "no roots": func(m *Manifest) { m.RootKeys = nil }, "many roots": func(m *Manifest) { m.RootKeys = make([]string, 9) },
		"invalid root": func(m *Manifest) { m.RootKeys[0] = "x" }, "repeated root": func(m *Manifest) { m.RootKeys = append(m.RootKeys, m.RootKeys[0]) },
		"no nodes": func(m *Manifest) { m.Nodes = nil }, "many nodes": func(m *Manifest) { m.Nodes = make([]Node, 251) }, "bad name": func(m *Manifest) { m.Nodes[0].Name = "foo-" },
		"repeated name": func(m *Manifest) { m.Nodes[0].Name = m.Nodes[1].Name }, "repeated key": func(m *Manifest) { m.Nodes[0].Key = m.Nodes[1].Key },
		"root as node": func(m *Manifest) { m.Nodes[0].Key = m.RootKeys[0] }, "bad key": func(m *Manifest) { m.Nodes[0].Key = "?" }, "many tags": func(m *Manifest) { m.Nodes[0].Tags = make([]string, 33) }, "bad tag": func(m *Manifest) { m.Nodes[0].Tags = []string{"bad!"} },
		"many domains": func(m *Manifest) { m.Nodes[0].Domains = make([]string, 65) }, "bad domain": func(m *Manifest) { m.Nodes[0].Domains = []string{"-name"} },
		"bad wildcard": func(m *Manifest) { m.Nodes[0].Domains = []string{"*."} }, "bad regex": func(m *Manifest) { m.Nodes[0].Domains = []string{"re:["} },
		"long regex":      func(m *Manifest) { m.Nodes[0].Domains = []string{"re:" + strings.Repeat("a", 257)} },
		"duplicate exact": func(m *Manifest) { m.Nodes[0].Domains = []string{"x.y"}; m.Nodes[1].Domains = []string{"x.y"} },
		"implicit exact":  func(m *Manifest) { m.Nodes[0].Domains = []string{"pc.home.test"} }, "missing acl": func(m *Manifest) { m.ACL = nil }, "many rules": func(m *Manifest) { m.ACL = make([]Rule, 251) },
		"empty from": func(m *Manifest) { m.ACL[0].From = nil }, "many to": func(m *Manifest) { m.ACL[0].To = make([]string, 65) }, "unknown name": func(m *Manifest) { m.ACL[0].From = []string{"ghost"} },
		"unknown tag": func(m *Manifest) { m.ACL[0].To = []string{"subnet:tag:ghost"} }, "invalid port": func(m *Manifest) { m.ACL[0].Ports = []string{"tcp/65536"} },
	}
	for n, f := range tests {
		t.Run(n, func(t *testing.T) {
			m := sample()
			f(m)
			if _, err := m.Validate(); err == nil {
				t.Fatal("accepted invalid manifest")
			}
		})
	}
	for _, port := range []string{"tcp/0", "udp/10-3", "tcp/1-2-3", "http/1", "icmp/*", "udp/", "tcp/-1", "udp/1-65536", "tcp/+1"} {
		if ValidPort(port) {
			t.Errorf("accepted %q", port)
		}
	}
}
func TestSignAndVerify(t *testing.T) {
	m := sample()
	data, err := Sign(m, priv(4), priv(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = VerifyLocal(data); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(data, []string{keys.PublicHex(priv(3))}); !errors.Is(err, ErrUnknownSigner) {
		t.Fatal(err)
	}
	e, _ := ParseEnvelope(data)
	e.Payload = bytes.Replace(e.Payload, []byte("nas"), []byte("web"), 1)
	b, _ := json.Marshal(e)
	if _, _, err = Verify(b, m.RootKeys); !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
	e, _ = ParseEnvelope(data)
	e.Sigs[1].Sig[0] ^= 1
	b, _ = json.Marshal(e)
	if _, _, err = Verify(b, m.RootKeys); !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
	e, _ = ParseEnvelope(data)
	e.Sigs = nil
	b, _ = json.Marshal(e)
	if _, _, err = Decode(b); err == nil {
		t.Fatal("missing signatures")
	}
	e, _ = ParseEnvelope(data)
	if _, err = e.Signers("yggtail-endpoint-v1", m.RootKeys); err == nil {
		t.Fatal("accepted wrong context")
	}
	m.Nodes[0].Domains = make([]string, 64)
	for i := range m.Nodes[0].Domains {
		m.Nodes[0].Domains[i] = "re:" + strings.Repeat("ä", 256)
	}
	m.Nodes[1].Domains = m.Nodes[0].Domains
	if _, err := Sign(m, priv(0)); err == nil {
		t.Fatal("signed oversized payload")
	}
}
func TestSourceAndUnknownFields(t *testing.T) {
	m := sample()
	m.Nodes[0].Name = "NAS"
	m.Nodes[0].Tags = []string{"STORAGE"}
	m.ACL = []Rule{}
	raw, _ := json.Marshal(m)
	got, w, err := ParseSource(raw)
	if err != nil || got.Nodes[0].Name != "nas" || len(w) == 0 {
		t.Fatal(got, w, err)
	}
	raw, _ = json.Marshal(got)
	raw = bytes.Replace(raw, []byte(`"id":`), []byte(`"future":4,"id":`), 1)
	if _, _, err := ParseSource(raw); err == nil {
		t.Fatal("source accepted unknown field")
	}
	env, err := SignEnvelope(ManifestContext, raw, priv(0))
	if err != nil {
		t.Fatal(err)
	}
	_, w, err = VerifyLocal(env)
	if err != nil || !strings.Contains(strings.Join(w, " "), "network.future") {
		t.Fatal(w, err)
	}
}
