package manifest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func priv(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
func node(b byte) *keys.MLDSA65Identity {
	seed := bytes.Repeat([]byte{b}, 32)
	seed[31] ^= 0x80
	key, err := keys.NewMLDSA65Identity(seed)
	if err != nil {
		panic(err)
	}
	return key
}
func root(b byte) *keys.MLDSA65Identity {
	key, err := keys.NewMLDSA65Identity(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		panic(err)
	}
	return key
}

// sign signs with key, panicking on an error, for fixtures built in closures without t.
func sign(key *keys.MLDSA65Identity, context string, msg []byte) []byte {
	sig, err := key.Sign(context, msg)
	if err != nil {
		panic(err)
	}
	return sig
}

// legacyHex is the hexadecimal Ed25519 public key of priv, the root key format before ML-DSA-65.
func legacyHex(priv ed25519.PrivateKey) string {
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}
func sample() *Manifest {
	return &Manifest{V: Version, Network: Network{ID: "a1b2c3", BaseDomain: "home.test", Serial: 1, Nameservers: []string{"1.1.1.1", "[::1]:53"}}, RootKeys: []keys.RootID{root(0).RootID()}, Nodes: []Node{{Name: "nas", Key: node(1).IDHex(), Tags: []string{"storage"}}, {Name: "pc", Key: node(2).IDHex()}}, ACL: []Rule{{From: []string{"tag:storage"}, To: []string{"subnet:pc", "subnet:tag:storage", "subnet:*", "*"}, Ports: []string{"tcp/22", "udp/1-65535", "udp/*", "icmp", "*"}}}}
}
func TestValidation(t *testing.T) {
	tests := map[string]func(*Manifest){
		"short ID": func(m *Manifest) { m.Network.ID = "3c" }, "uppercase ID": func(m *Manifest) { m.Network.ID = "A1B2C3" }, "long ID": func(m *Manifest) { m.Network.ID = "a1b2c3d4" }, "five-character ID": func(m *Manifest) { m.Network.ID = "a1b2c" }, "non-hex ID": func(m *Manifest) { m.Network.ID = "a1b2cg" },
		"mesh nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"fda1:b2c3::53"} }, "mesh nameserver with port": func(m *Manifest) { m.Network.Nameservers = []string{"[fda1:b2c3:1abc::1]:5353"} },
		"too many labels": func(m *Manifest) { m.Network.BaseDomain = strings.Repeat("a.", 10) + "a" }, "empty dns label": func(m *Manifest) { m.Network.BaseDomain = "x..y" }, "trailing dot": func(m *Manifest) { m.Network.BaseDomain = "x." },
		"bad nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"example.test"} }, "many nameservers": func(m *Manifest) { m.Network.Nameservers = make([]string, 5) },
		"zoned mesh nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"fda1:b2c3::53%eth0"} }, "zoned nameserver with port": func(m *Manifest) { m.Network.Nameservers = []string{"[fe80::1%eth0]:53"} },
		"unspecified nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"0.0.0.0"} }, "unspecified ipv6 nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"[::]:53"} }, "mapped unspecified nameserver": func(m *Manifest) { m.Network.Nameservers = []string{"::ffff:0.0.0.0"} },
		"zero serial": func(m *Manifest) { m.Network.Serial = 0 }, "no roots": func(m *Manifest) { m.RootKeys = nil }, "many roots": func(m *Manifest) { m.RootKeys = make([]keys.RootID, 9) },
		"invalid root": func(m *Manifest) { m.RootKeys[0] = "x" }, "repeated root": func(m *Manifest) { m.RootKeys = append(m.RootKeys, m.RootKeys[0]) },
		"no nodes": func(m *Manifest) { m.Nodes = nil }, "many nodes": func(m *Manifest) { m.Nodes = make([]Node, 251) }, "bad name": func(m *Manifest) { m.Nodes[0].Name = "foo-" },
		"repeated name": func(m *Manifest) { m.Nodes[0].Name = m.Nodes[1].Name }, "repeated key": func(m *Manifest) { m.Nodes[0].Key = m.Nodes[1].Key },
		"root as node": func(m *Manifest) { m.Nodes[0].Key = m.RootKeys[0].String() }, "bad key": func(m *Manifest) { m.Nodes[0].Key = "?" }, "many tags": func(m *Manifest) { m.Nodes[0].Tags = make([]string, 33) }, "bad tag": func(m *Manifest) { m.Nodes[0].Tags = []string{"bad!"} },
		"many domains": func(m *Manifest) { m.Nodes[0].Domains = make([]string, 65) }, "bad domain": func(m *Manifest) { m.Nodes[0].Domains = []string{"-name"} },
		"bad wildcard": func(m *Manifest) { m.Nodes[0].Domains = []string{"*."} }, "regex": func(m *Manifest) { m.Nodes[0].Domains = []string{`re:^(wiki|docs)\.corp\.local$`} },
		"duplicate exact": func(m *Manifest) { m.Nodes[0].Domains = []string{"x.y"}; m.Nodes[1].Domains = []string{"x.y"} },
		"duplicate wildcard": func(m *Manifest) {
			m.Nodes[0].Domains = []string{"*.media.home"}
			m.Nodes[1].Domains = []string{"*.media.home"}
		},
		"implicit exact": func(m *Manifest) { m.Nodes[0].Domains = []string{"pc.home.test"} }, "name in base domain": func(m *Manifest) { m.Nodes[0].Domains = []string{"git.home.test"} },
		"base domain": func(m *Manifest) { m.Nodes[0].Domains = []string{"home.test"} }, "wildcard base domain": func(m *Manifest) { m.Nodes[0].Domains = []string{"*.home.test"} },
		"reverse ipv6": func(m *Manifest) { m.Nodes[0].Domains = []string{"*.ip6.arpa"} }, "reverse ipv4": func(m *Manifest) { m.Nodes[0].Domains = []string{"x.in-addr.arpa"} },
		"reverse zone": func(m *Manifest) { m.Nodes[0].Domains = []string{"ip6.arpa"} }, "missing acl": func(m *Manifest) { m.ACL = nil }, "many rules": func(m *Manifest) { m.ACL = make([]Rule, 251) },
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
	data, err := Sign(m, root(4), root(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = VerifyLocal(data); err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(data, []keys.RootID{root(3).RootID()}); !errors.Is(err, ErrUnknownSigner) {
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
	e.Sigs[1].Sig = sign(root(0), "yggtail-endpoint-v2", e.Payload)
	if _, err = e.RootSigners(m.RootKeys); err == nil {
		t.Fatal("accepted wrong context")
	}
	m.Nodes = append(m.Nodes, Node{Name: "big", Key: node(5).IDHex()}, Node{Name: "huge", Key: node(6).IDHex()})
	long := strings.Repeat(strings.Repeat("a", 63)+".", 3)
	for i := range m.Nodes {
		m.Nodes[i].Domains = make([]string, 64)
		for j := range m.Nodes[i].Domains {
			m.Nodes[i].Domains[j] = fmt.Sprintf("%s%d.%s", long, j, m.Nodes[i].Name)
		}
	}
	if _, err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(m, root(0)); err == nil {
		t.Fatal("signed oversized payload")
	}
}
func TestNumericIDOnlyInEditableSource(t *testing.T) {
	m := sample()
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(body, []byte(`"a1b2c3"`), []byte("31e450"), 1)
	got, _, err := ParseSource(body)
	if err != nil || got.Network.ID != "31e450" {
		t.Fatalf("editable ID: %v, %v", got, err)
	}
	signed, err := SignRootEnvelope(body, root(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyLocal(signed); err == nil {
		t.Fatal("accepted a numeric network ID in a signed payload")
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
	env, err := SignRootEnvelope(raw, root(0))
	if err != nil {
		t.Fatal(err)
	}
	_, w, err = VerifyLocal(env)
	if err != nil || !strings.Contains(strings.Join(w, " "), "network.future") {
		t.Fatal(w, err)
	}
}

func TestNetworkID(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		id, err := NewID()
		if err != nil || !ValidID(id) {
			t.Fatal(id, err)
		}
		seen[id] = true
	}
	if len(seen) < 60 {
		t.Fatal("random ids repeat", len(seen))
	}
	for _, id := range []string{"000000", "ffffff", "a1b2c3", "0a0b0d"} {
		if !ValidID(id) {
			t.Error("rejected", id)
		}
	}
	if raw, ok := RawID("a1b2c3"); !ok || raw != [3]byte{0xa1, 0xb2, 0xc3} {
		t.Fatal(raw)
	}
	if p, _ := NetworkPrefix("a1b2c3"); p.String() != "fda1:b2c3::/32" {
		t.Fatal(p)
	}
	if DefaultPort("a1b2c3") != 23235 || DefaultPort("0000ff") != 0x5aff {
		t.Fatal("default port")
	}
	// A key in another network has the same hash bits under another prefix.
	pub := node(1).NodeBytes()
	a, _ := NodeAddr("a1b2c3", pub)
	b, _ := NodeAddr("d4e5f6", pub)
	s, _ := NodeSubnet("a1b2c3", pub)
	if a.String()[:9] != "fda1:b2c3" || b.String()[:9] != "fdd4:e5f6" || a.As16()[4] != b.As16()[4] || s.Bits() != 64 || s.Addr().As16()[4]>>4 != 1 {
		t.Fatal(a, b, s)
	}
}

func TestAddressCollisions(t *testing.T) {
	realAddr, realSubnet := nodeAddr, nodeSubnet
	t.Cleanup(func() { nodeAddr, nodeSubnet = realAddr, realSubnet })
	// Every key maps to one address: the second node collides.
	nodeAddr = func(id [3]byte, _ types.NodeID) *address.Address {
		return realAddr(id, node(9).ID())
	}
	if _, err := sample().Validate(); err == nil || !strings.Contains(err.Error(), "same address") {
		t.Fatal(err)
	}
	nodeAddr = realAddr
	nodeSubnet = func(id [3]byte, _ types.NodeID) *address.Subnet {
		return realSubnet(id, node(9).ID())
	}
	if _, err := sample().Validate(); err == nil || !strings.Contains(err.Error(), "same subnet") {
		t.Fatal(err)
	}
	nodeSubnet = realSubnet
	if _, err := sample().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDomains(t *testing.T) {
	m := sample()
	m.Nodes[0].Domains = []string{"git.example.com", "*.media.home", "x.media.home", "*.lan"}
	m.Nodes[1].Domains = []string{"*.x.media.home", "media.home", "git.example.com.mirror"}
	w, err := m.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(w, "\n"), `single-label wildcard "*.lan"`) || len(w) != 1 {
		t.Fatal(w)
	}
	m.Network.BaseDomain = "lan2"
	m.Network.Nameservers = nil
	if w, err = m.Validate(); err != nil || len(w) != 3 || !strings.Contains(w[0], "base_domain") || !strings.Contains(w[1], "nameservers is empty") {
		t.Fatal(w, err)
	}
	// The same entry twice on one node is harmless.
	m.Nodes[0].Domains = []string{"*.media.home", "*.media.home", "a.b", "a.b"}
	if _, err = m.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Audit finding I1: a payload is validated only after a trusted signature.
func TestSignatureBeforePayload(t *testing.T) {
	bad := []byte(`{"v":3,"network":{"id":"a1b2c3","serial":9},"root_keys":["` + root(0).RootID().String() + `"],"nodes":"not a list"}`)
	raw, err := SignRootEnvelope(bad, root(3))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = Verify(raw, []keys.RootID{root(0).RootID()}); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("Verify: %v, want the signature error", err)
	}
	// VerifyLocal reads root_keys only; the file's own key list decides.
	if _, _, err = VerifyLocal(raw); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("VerifyLocal: %v, want the signature error", err)
	}
	good, err := SignRootEnvelope(bad, root(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = VerifyLocal(good); err == nil || errors.Is(err, ErrUnknownSigner) || errors.Is(err, ErrBadSignature) {
		t.Fatalf("VerifyLocal of a signed invalid payload: %v, want a validation error", err)
	}
	e, _ := ParseEnvelope(raw)
	h, err := e.Header()
	if err != nil || h.ID != "a1b2c3" || h.Serial != 9 || len(h.RootKeys) != 1 {
		t.Fatalf("header %+v, %v", h, err)
	}
}

// Header takes exact key names only, as parsePayload does, so a
// case-insensitive alias cannot supply the roots VerifyLocal checks against.
func TestHeaderExactKeys(t *testing.T) {
	m := sample()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Replace(b, []byte(`{"network":`), []byte(`{"Root_Keys":["`+root(3).RootID().String()+`"],"NETWORK":{"id":"ffffff","serial":99},"network":`), 1)
	raw, err := SignRootEnvelope(payload, root(3))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := ParseEnvelope(raw)
	h, err := e.Header()
	if err != nil || h.ID != "a1b2c3" || h.Serial != 1 || len(h.RootKeys) != 1 || h.RootKeys[0] != root(0).RootID() {
		t.Fatalf("header %+v, %v", h, err)
	}
	if _, _, err = VerifyLocal(raw); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("VerifyLocal with aliased roots: %v", err)
	}
}

// VerifyLocal needs only root_keys before the signature check: a malformed
// network object reports the signature error.
func TestHeaderIgnoresNetwork(t *testing.T) {
	raw, err := SignRootEnvelope([]byte(`{"v":3,"network":"x","root_keys":["`+root(0).RootID().String()+`"]}`), root(3))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = VerifyLocal(raw); !errors.Is(err, ErrUnknownSigner) {
		t.Fatalf("VerifyLocal: %v", err)
	}
}

func TestMLDSANodeAddressVector(t *testing.T) {
	key := node(1)
	const wantID = "bc8a42220900343271a3bdfc0dc39bc0f9a9055fed025fdcb44e4ad4b9a41029"
	if key.IDHex() != wantID {
		t.Fatalf("node ID %s", key.IDHex())
	}
	addr, ok := NodeAddr("a1b2c3", key.NodeBytes())
	if !ok || addr.String() != "fda1:b2c3:555:9c70:dd13:76cf:5b18:b82f" {
		t.Fatalf("address %v", addr)
	}
	subnet, ok := NodeSubnet("a1b2c3", key.NodeBytes())
	if !ok || subnet.String() != "fda1:b2c3:1555:9c70::/64" {
		t.Fatalf("subnet %v", subnet)
	}
}
