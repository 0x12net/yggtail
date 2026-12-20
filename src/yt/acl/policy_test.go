package acl

import (
	"crypto/ed25519"
	"encoding/hex"
	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func example() *manifest.Manifest {
	key := func(v byte) string {
		seed := make([]byte, 32)
		seed[0] = v
		return hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	m := &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: "a1b2c3", BaseDomain: "home.test", Serial: 1}, RootKeys: []keys.RootID{keys.RootID(key(0))}, ACL: []manifest.Rule{}}
	for i, n := range []struct{ name, tags string }{{"nas", "server"}, {"laptop", "family"}, {"ops", "admin"}, {"monitor", ""}, {"kube-one", "k8s"}, {"kube-two", "k8s"}, {"phone", "guest"}, {"media", ""}, {"work", "dev"}, {"builder", "devbox"}, {"router", ""}} {
		tags := strings.Fields(n.tags)
		m.Nodes = append(m.Nodes, manifest.Node{Name: n.name, Tags: tags, Key: key(byte(i + 1))})
	}
	for _, r := range [][3]string{{"tag:admin", "*", "*"}, {"*", "*", "icmp"}, {"*", "tag:server", "tcp/80 tcp/443 tcp/22"}, {"laptop", "nas", "tcp/445"}, {"monitor", "*", "tcp/9100"}, {"tag:k8s", "tag:k8s", "*"}, {"tag:dev", "tag:devbox", "tcp/3000-3999 udp/5353"}, {"tag:guest", "media", "tcp/8096"}, {"tag:admin tag:family", "subnet:router", "*"}, {"subnet:router", "nas", "tcp/22"}} {
		m.ACL = append(m.ACL, manifest.Rule{From: strings.Fields(r[0]), To: strings.Fields(r[1]), Ports: strings.Fields(r[2])})
	}
	return m
}
func TestExamples(t *testing.T) {
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src, dst, port string
		rule           int
	}{{"ops", "nas", "udp/25", 0}, {"phone", "nas", "icmp", 1}, {"phone", "nas", "tcp/443", 2}, {"laptop", "nas", "tcp/445", 3}, {"monitor", "router", "tcp/9100", 4}, {"kube-one", "kube-two", "udp/123", 5}, {"work", "builder", "tcp/3999", 6}, {"work", "builder", "udp/5353", 6}, {"phone", "media", "tcp/8096", 7}, {"laptop", "subnet:router", "udp/53", 8}, {"subnet:router", "nas", "tcp/22", 9}, {"phone", "nas", "udp/443", -1}, {"work", "builder", "tcp/4000", -1}, {"ops", "subnet:laptop", "udp/123", -1}, {"subnet:router", "nas", "udp/22", -1}} {
		i, ok, err := p.Check(tc.src, tc.dst, tc.port)
		if err != nil || i != tc.rule || ok != (tc.rule >= 0) {
			t.Errorf("%v: %d %v %v", tc, i, ok, err)
		}
	}
	m.ACL = nil
	if _, err := Compile(m); err == nil {
		t.Fatal("missing ACL accepted")
	}
	m.ACL = []manifest.Rule{}
	p, err = Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := p.Check("ops", "nas", "tcp/22"); ok {
		t.Fatal("empty ACL allowed traffic")
	}
	m.ACL = []manifest.Rule{{From: []string{"subnet:*"}, To: []string{"subnet:*"}, Ports: []string{"tcp/*"}}}
	p, err = Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := p.Check("subnet:nas", "subnet:router", "tcp/65535"); !ok {
		t.Fatal("all subnets selector rejected")
	}
	if _, ok, _ := p.Check("nas", "subnet:router", "tcp/65535"); ok {
		t.Fatal("subnet selector matched host")
	}
}
func TestNftGolden(t *testing.T) {
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	fw := Firewall{ID: m.Network.ID, Interface: "yggtail-a1b2c3", Self: m.Nodes[0].Key, DNSPort: 5353, SubnetInterfaces: []string{"lan0"}}
	for _, v := range []struct {
		name string
		p    *Policy
	}{{"active", p}, {"pending", nil}} {
		s, err := fw.Script(v.p)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join("testdata", v.name+".nft")
		if os.Getenv("UPDATE_GOLDEN") != "" {
			if err := os.WriteFile(name, []byte(s), 0644); err != nil {
				t.Fatal(err)
			}
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if s != string(data) {
			t.Fatalf("%s differs from %s", v.name, name)
		}
	}
	fw.DNSPort = 0
	s, _ := fw.Script(p)
	if strings.Contains(s, "th dport") {
		t.Fatal("DNS drop with DNS disabled")
	}
}
func TestConntrackScope(t *testing.T) {
	m := example()
	p, _ := Compile(m)
	nas := p.members["nas"]
	mesh, _ := manifest.NetworkPrefix(m.Network.ID)
	r := revoke{mesh, nas, p, 53}
	for _, tc := range []struct {
		src, dst string
		port     uint16
		revoke   bool
	}{{"phone", "nas", 22, false}, {"phone", "nas", 445, true}, {"ops", "nas", 53, true}, {"nas", "phone", 445, false}, {"phone", "router", 445, false}, {"::1", "nas", 445, false}, {"subnet:router", "nas", 22, false}} {
		src, _ := p.resolve(tc.src)
		dst, _ := p.resolve(tc.dst)
		matched := r.MatchConntrackFlow(&netlink.ConntrackFlow{Forward: netlink.IPTuple{SrcIP: net.IP(src.AsSlice()), DstIP: net.IP(dst.AsSlice()), Protocol: 6, DstPort: tc.port}})
		if matched != tc.revoke {
			t.Errorf("%+v got %v", tc, matched)
		}
	}
}

// Both tables pin the network prefix to tun and lo (D-17): input drops
// member sources from other interfaces, output and forward drop member
// destinations leaving through them, and only the node subnet, which may
// live on the LAN side of a subnet router, is exempt.
func TestMeshPrefixPinned(t *testing.T) {
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	fw := Firewall{ID: m.Network.ID, Interface: "yggtail-a1b2c3", Self: m.Nodes[0].Key, DNSPort: 5353}
	const (
		src = `iifname != { "lo", "yggtail-a1b2c3" } ip6 saddr fda1:b2c3::/32 ip6 saddr != fda1:b2c3:1402:a6d4::/64 drop;`
		dst = `oifname != { "lo", "yggtail-a1b2c3" } ip6 daddr fda1:b2c3::/32 ip6 daddr != fda1:b2c3:1402:a6d4::/64 drop;`
	)
	for _, policy := range []*Policy{p, nil} {
		s, err := fw.Script(policy)
		if err != nil {
			t.Fatal(err)
		}
		chains := map[string]string{}
		for _, line := range strings.Split(s, "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "chain" {
				chains[f[1]] = line
			}
		}
		for chain, want := range map[string][]string{"input": {src}, "forward": {dst, src}, "output": {dst}} {
			for _, w := range want {
				if !strings.Contains(chains[chain], w) {
					t.Errorf("policy %v: chain %s lacks %q", policy != nil, chain, w)
				}
			}
		}
		// The forward pins come before the jump to fwd_ygg, whose established
		// accept would otherwise pass a flow towards the LAN.
		if f := chains["forward"]; strings.Index(f, dst) > strings.Index(f, "jump fwd_ygg") {
			t.Error("forward pin after the jump")
		}
	}
}

// Forwarding into tun is accepted only from the subnet interfaces and only
// with a subnet source (D-26), forwarding out of tun only to them, before
// fwd_ygg; without any, nothing is forwarded in either direction.
// Invalid names, lo and tun itself are refused.
func TestSubnetInterfaces(t *testing.T) {
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	fw := Firewall{ID: m.Network.ID, Interface: "yggtail-a1b2c3", Self: m.Nodes[0].Key}
	const (
		none   = `iifname "yggtail-a1b2c3" drop; iifname "yggtail-a1b2c3" jump fwd_ygg; iifname != { "yggtail-a1b2c3" } oifname "yggtail-a1b2c3" drop; oifname "yggtail-a1b2c3" `
		listed = `iifname "yggtail-a1b2c3" oifname != { "lan0", "br-lan" } drop; iifname "yggtail-a1b2c3" jump fwd_ygg; iifname != { "yggtail-a1b2c3", "lan0", "br-lan" } oifname "yggtail-a1b2c3" drop; iifname != "yggtail-a1b2c3" oifname "yggtail-a1b2c3" ip6 saddr != fda1:b2c3:1402:a6d4::/64 drop; oifname "yggtail-a1b2c3" `
	)
	for _, policy := range []*Policy{p, nil} {
		fw.SubnetInterfaces = nil
		if s, err := fw.Script(policy); err != nil || !strings.Contains(s, none) {
			t.Errorf("policy %v without subnet interfaces: %v\n%s", policy != nil, err, s)
		}
		fw.SubnetInterfaces = []string{"lan0", "br-lan"}
		if s, err := fw.Script(policy); err != nil || !strings.Contains(s, listed) {
			t.Errorf("policy %v with subnet interfaces: %v\n%s", policy != nil, err, s)
		}
	}
	for _, bad := range []string{"", "lo", "yggtail-a1b2c3", `a"b`, "eth*", "sixteen-chars-xx"} {
		fw.SubnetInterfaces = []string{"lan0", bad}
		if _, err := fw.Script(p); err == nil {
			t.Errorf("accepted subnet interface %q", bad)
		}
	}
}
