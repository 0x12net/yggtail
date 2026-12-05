package dns

import (
	"encoding/hex"
	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fixture() *manifest.Manifest {
	return &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3", BaseDomain: "mesh.lab"}, Nodes: []manifest.Node{
		{Name: "nas", Key: "bbcd000000000000000000000000000000000000000000000000000000000000", Domains: []string{"test.site", "*.site", `re:^a.*\.regex\.lab$`}},
		{Name: "host", Key: "cccd000000000000000000000000000000000000000000000000000000000000", Domains: []string{"other.site", "*.x.site", `re:^a\.regex\.lab$`, `re:^w.*$`}},
	}}
}
func TestAnswers(t *testing.T) {
	m := fixture()
	z, err := newZone(m)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(m.Nodes[0].Key)
	sub, _ := manifest.NodeSubnet("a1b2c3", key)
	subptr, _ := wire.ReverseAddr(sub.Addr().String())
	ptr, _ := wire.ReverseAddr(z.exact["nas.mesh.lab"].String())
	absent, _ := wire.ReverseAddr("fda1:b2c3::a")
	foreign, _ := wire.ReverseAddr("fda1:b2c4::1")
	tests := []struct {
		name string
		typ  uint16
		want string
		code int
	}{
		{"NAS.MeSh.LAB", wire.TypeAAAA, "nas", 0}, {"x.nas.mesh.lab", wire.TypeAAAA, "nas", 0}, {"other.site", wire.TypeAAAA, "host", 0}, {"a.site", wire.TypeAAAA, "nas", 0}, {"a.x.site", wire.TypeAAAA, "host", 0}, {"a.regex.lab", wire.TypeAAAA, "nas", 0}, {"web.other", wire.TypeAAAA, "host", 0}, {"nas.mesh.lab", wire.TypeA, "", 0}, {"x.mesh.lab", wire.TypeAAAA, "", 3}, {"mesh.lab", wire.TypeAAAA, "", 3}, {"other.test", wire.TypeAAAA, "", -1}, {ptr, wire.TypePTR, "nas.mesh.lab.", 0}, {subptr, wire.TypePTR, "nas.mesh.lab.", 0}, {absent, wire.TypePTR, "", 3}, {foreign, wire.TypePTR, "", -1},
	}
	for _, tc := range tests {
		q := new(wire.Msg).SetQuestion(wire.Fqdn(tc.name), tc.typ)
		r := z.answer(q)
		if tc.code < 0 {
			if r != nil {
				t.Errorf("unexpected authoritative answer to %s", tc.name)
			}
			continue
		}
		if r == nil || !r.Authoritative || r.Rcode != tc.code {
			t.Fatalf("%s: %v", tc.name, r)
		}
		if tc.want == "" {
			if len(r.Answer) != 0 {
				t.Fatal(tc, r)
			}
			continue
		}
		if len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 60 {
			t.Fatal(tc, r)
		}
		switch a := r.Answer[0].(type) {
		case *wire.AAAA:
			if a.AAAA.String() != z.exact[tc.want+".mesh.lab"].String() {
				t.Fatal(tc, a)
			}
		case *wire.PTR:
			if a.Ptr != tc.want {
				t.Fatal(tc, a)
			}
		default:
			t.Fatal(tc, a)
		}
	}
}
func TestNameServers(t *testing.T) {
	overlay.Set([]netip.Prefix{netip.MustParsePrefix("fda1:b2c3::/32"), netip.MustParsePrefix("fdd4:e5f6::/32")})
	t.Cleanup(func() { overlay.Set(nil) })
	own := netip.MustParseAddrPort("[fda1:b2c3::1]:5353")
	got := expand([]string{"network", "system", "192.0.2.2", "[fda1:b2c3::1]:5353"}, []string{"192.0.2.1:5354", "fda1:b2c3:1::2"}, []string{"127.0.0.53", "fda1:b2c3::9", "fdd4:e5f6::9", "200::1", "127.0.0.54", "192.0.2.2"}, own)
	if !reflect.DeepEqual(got, []string{"192.0.2.1:5354", "[fda1:b2c3:1::2]:53", "192.0.2.2:53"}) {
		t.Fatal(got)
	}
}
func TestForwardAndLocalServer(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := tcp.Addr().String()
	udp, err := net.ListenPacket("udp", up)
	if err != nil {
		t.Fatal(err)
	}
	handler := wire.HandlerFunc(func(w wire.ResponseWriter, q *wire.Msg) {
		r := new(wire.Msg).SetReply(q)
		if q.IsEdns0() == nil {
			r.Rcode = wire.RcodeFormatError
		} else if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			r.Truncated = true
		} else {
			r.Answer = []wire.RR{&wire.A{Hdr: wire.RR_Header{Name: q.Question[0].Name, Rrtype: wire.TypeA, Class: wire.ClassINET, Ttl: 120}, A: net.IPv4(192, 0, 2, 1)}}
		}
		_ = w.WriteMsg(r)
	})
	for _, srv := range []*wire.Server{{Listener: tcp}, {PacketConn: udp}} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		srv.Handler = handler
		go func() { _ = srv.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	m := fixture()
	cfg := config.DNS{Enabled: true, Listen: "auto:" + port, SystemdResolved: "off", Nameservers: []string{up}}
	s, err := Start(cfg, "lo", netip.IPv6Loopback(), m)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, proto := range []string{"udp", "tcp"} {
		q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
		q.SetEdns0(1232, true)
		r, _, err := (&wire.Client{Net: proto, Timeout: 2 * time.Second}).Exchange(q, s.addr.String())
		if err != nil || r.Rcode != 0 || len(r.Answer) != 1 {
			t.Fatal(proto, r, err)
		}
	}
	if r := forward(new(wire.Msg).SetQuestion("internet.test.", wire.TypeA), nil); r.Rcode != wire.RcodeServerFailure {
		t.Fatal(r)
	}
	if localClient(&net.UDPAddr{IP: net.ParseIP("192.0.2.199"), Port: 5050}) {
		t.Fatal("remote query accepted")
	}
}
func TestReverseZones(t *testing.T) {
	for id, want := range map[string][]string{
		"a1b2c3": {"0.3.c.2.b.1.a.d.f.ip6.arpa", "1.3.c.2.b.1.a.d.f.ip6.arpa"},
		"000000": {"0.0.0.0.0.0.0.d.f.ip6.arpa", "1.0.0.0.0.0.0.d.f.ip6.arpa"},
		"d4e5f6": {"0.6.f.5.e.4.d.d.f.ip6.arpa", "1.6.f.5.e.4.d.d.f.ip6.arpa"},
	} {
		got := ReverseZones(id)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v", id, got)
		}
		// Every node address and subnet of the network lies in these zones.
		key := make([]byte, 32)
		key[0] = 7
		a, _ := manifest.NodeAddr(id, key)
		s, _ := manifest.NodeSubnet(id, key)
		for i, ip := range []netip.Addr{a, s.Addr()} {
			ptr, _ := wire.ReverseAddr(ip.String())
			if !strings.HasSuffix(ptr, "."+want[i]+".") {
				t.Errorf("%s not under %s", ptr, want[i])
			}
		}
	}
	if ReverseZones("3c") != nil {
		t.Fatal("invalid id accepted")
	}
}
