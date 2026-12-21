package dns

import (
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
)

func fixture() *manifest.Manifest {
	return &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3", BaseDomain: "mesh.lab", Serial: 1<<32 + 7}, Nodes: []manifest.Node{
		{Name: "nas", Key: "bbcd000000000000000000000000000000000000000000000000000000000000", Domains: []string{"git.example.com", "*.media.home", "*.site"}},
		{Name: "host", Key: "cccd000000000000000000000000000000000000000000000000000000000000", Domains: []string{"other.site", "*.x.site"}},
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
	subAbsent, _ := wire.ReverseAddr("fda1:b2c3:1000::a")
	other, _ := wire.ReverseAddr("fda1:b2c3:2000::1")
	foreign, _ := wire.ReverseAddr("fda1:b2c4::1")
	// The answer section holds the node for AAAA and PTR, "SOA" for the zone
	// apex; soa is the zone whose SOA the authority section carries.
	const fwd = -1
	tests := []struct {
		name string
		typ  uint16
		want string
		code int
		soa  string
	}{
		{"NAS.MeSh.LAB", wire.TypeAAAA, "nas", 0, ""}, {"x.nas.mesh.lab", wire.TypeAAAA, "nas", 0, ""},
		{"nas.mesh.lab", wire.TypeA, "", 0, "mesh.lab"}, {"x.mesh.lab", wire.TypeAAAA, "", 3, "mesh.lab"}, {"mesh.lab", wire.TypeAAAA, "", 0, "mesh.lab"},
		{"mesh.lab", wire.TypeSOA, "SOA", 0, ""},
		// Exact names match only themselves; wildcards not their suffix.
		{"git.example.com", wire.TypeAAAA, "nas", 0, ""}, {"git.example.com", wire.TypeMX, "", 0, ""},
		{"x.git.example.com", wire.TypeAAAA, "", fwd, ""}, {"example.com", wire.TypeAAAA, "", fwd, ""},
		{"tv.media.home", wire.TypeAAAA, "nas", 0, ""}, {"a.b.media.home", wire.TypeAAAA, "nas", 0, ""}, {"media.home", wire.TypeAAAA, "", fwd, ""},
		{"tv.media.home", wire.TypeTXT, "", 0, ""},
		// The longest wildcard suffix wins; an exact name beats wildcards.
		{"other.site", wire.TypeAAAA, "host", 0, ""}, {"a.site", wire.TypeAAAA, "nas", 0, ""}, {"a.x.site", wire.TypeAAAA, "host", 0, ""}, {"site", wire.TypeAAAA, "", fwd, ""},
		{"other.test", wire.TypeAAAA, "", fwd, ""},
		// Reverse zones.
		{ptr, wire.TypePTR, "nas.mesh.lab.", 0, ""}, {subptr, wire.TypePTR, "nas.mesh.lab.", 0, ""}, {ptr, wire.TypeTXT, "", 0, "0.3.c.2.b.1.a.d.f.ip6.arpa"},
		{absent, wire.TypePTR, "", 3, "0.3.c.2.b.1.a.d.f.ip6.arpa"}, {ptr[strings.LastIndex(ptr, "0.3.c.2")-6:], wire.TypePTR, "", 0, "0.3.c.2.b.1.a.d.f.ip6.arpa"},
		{"0.3.c.2.b.1.a.d.f.ip6.arpa", wire.TypeSOA, "SOA", 0, ""}, {"1.3.c.2.b.1.a.d.f.ip6.arpa", wire.TypeNS, "", 0, "1.3.c.2.b.1.a.d.f.ip6.arpa"},
		{subAbsent, wire.TypePTR, "", 3, "1.3.c.2.b.1.a.d.f.ip6.arpa"},
		{other, wire.TypePTR, "", 3, ""}, {"3.c.2.b.1.a.d.f.ip6.arpa", wire.TypePTR, "", 0, ""},
		{foreign, wire.TypePTR, "", fwd, ""}, {"1.0.0.127.in-addr.arpa", wire.TypePTR, "", fwd, ""},
	}
	for _, tc := range tests {
		q := new(wire.Msg).SetQuestion(wire.Fqdn(tc.name), tc.typ)
		r := z.answer(q)
		if tc.code == fwd {
			if r != nil {
				t.Errorf("%s: unexpected local answer %v", tc.name, r)
			}
			continue
		}
		if r == nil || !r.Authoritative || r.Rcode != tc.code {
			t.Errorf("%s %d: %v", tc.name, tc.typ, r)
			continue
		}
		if tc.soa == "" && len(r.Ns) != 0 {
			t.Errorf("%s %d: unexpected authority %v", tc.name, tc.typ, r.Ns)
		}
		if tc.soa != "" {
			soa, ok := r.Ns[0].(*wire.SOA)
			if len(r.Ns) != 1 || !ok || soa.Hdr.Name != tc.soa+"." || soa.Serial != 7 || soa.Minttl != 60 || soa.Mbox != "hostmaster."+tc.soa+"." {
				t.Errorf("%s %d: authority %v", tc.name, tc.typ, r.Ns)
			}
		}
		if tc.want == "" {
			if len(r.Answer) != 0 {
				t.Errorf("%s %d: %v", tc.name, tc.typ, r)
			}
			continue
		}
		if len(r.Answer) != 1 || r.Answer[0].Header().Ttl != 60 {
			t.Errorf("%s %d: %v", tc.name, tc.typ, r)
			continue
		}
		switch a := r.Answer[0].(type) {
		case *wire.AAAA:
			if a.AAAA.String() != z.exact[tc.want+".mesh.lab"].String() {
				t.Error(tc, a)
			}
		case *wire.PTR:
			if a.Ptr != tc.want {
				t.Error(tc, a)
			}
		case *wire.SOA:
			if tc.want != "SOA" || a.Hdr.Name != wire.Fqdn(tc.name) || a.Serial != 7 || a.Refresh != 3600 || a.Retry != 600 || a.Expire != 86400 {
				t.Error(tc, a)
			}
		default:
			t.Error(tc, a)
		}
	}
	want := []string{"0.3.c.2.b.1.a.d.f.ip6.arpa", "1.3.c.2.b.1.a.d.f.ip6.arpa", "git.example.com", "media.home", "mesh.lab", "other.site", "site", "x.site"}
	if !reflect.DeepEqual(z.domains, want) {
		t.Fatal(z.domains)
	}
}

func TestUpstreams(t *testing.T) {
	overlay.Set([]netip.Prefix{netip.MustParsePrefix("fda1:b2c3::/32"), netip.MustParsePrefix("fdd4:e5f6::/32")})
	t.Cleanup(func() { overlay.Set(nil) })
	own := netip.MustParseAddrPort("[fda1:b2c3::1]:5353")
	network := []string{"192.0.2.1:5354", "2001:db8::2", "192.0.2.1:5354"}
	got, skipped := upstreams(nil, network, own)
	if !reflect.DeepEqual(got, []string{"192.0.2.1:5354", "[2001:db8::2]:53"}) || len(skipped) != 0 {
		t.Fatal(got, skipped)
	}
	// A local list replaces the network list; it is not merged.
	got, skipped = upstreams([]string{"192.0.2.2", "[fda1:b2c3::1]:5353", "fdd4:e5f6::9", "[::ffff:192.0.2.3]:53"}, network, own)
	if !reflect.DeepEqual(got, []string{"192.0.2.2:53", "192.0.2.3:53"}) || len(skipped) != 2 {
		t.Fatal(got, skipped)
	}
	if got, _ := upstreams([]string{}, nil, own); len(got) != 0 {
		t.Fatal(got)
	}
}

// upstream runs a DNS server on loopback that answers A queries over TCP and
// sets TC over UDP.
func upstream(t *testing.T) string {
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
	return up
}

func freePort(t *testing.T) string {
	probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	return port
}

func TestForwardAndLocalServer(t *testing.T) {
	up := upstream(t)
	m := fixture()
	m.Network.Nameservers = []string{"192.0.2.9"}
	var warnings []string
	cfg := config.DNS{Enabled: true, Listen: "auto:" + freePort(t), System: "off", Nameservers: []string{up}}
	s, err := Start(cfg, "lo", t.TempDir(), netip.IPv6Loopback(), m, func(w string) { warnings = append(warnings, w) })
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
	if len(warnings) != 0 {
		t.Fatal(warnings)
	}
	// Without a local list and with an empty network list nothing is
	// forwarded: SERVFAIL, and a warning outside "resolved" mode.
	s.cfg.Nameservers = nil
	m.Network.Nameservers = nil
	if err := s.Update(m); err != nil {
		t.Fatal(err)
	}
	q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
	r, _, err := (&wire.Client{Net: "udp", Timeout: 2 * time.Second}).Exchange(q, s.addr.String())
	if err != nil || r.Rcode != wire.RcodeServerFailure {
		t.Fatal(r, err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "no upstream") || s.Status()["warnings"] == nil {
		t.Fatal(warnings, s.Status())
	}
	if err := s.Update(m); err != nil || len(warnings) != 1 {
		t.Fatal("repeated warning", warnings, err)
	}
	if r := forward(new(wire.Msg).SetQuestion("internet.test.", wire.TypeA), nil, &s.health); r.Rcode != wire.RcodeServerFailure {
		t.Fatal(r)
	}
	if s.localClient(&net.UDPAddr{IP: net.ParseIP("192.0.2.199"), Port: 5050}) {
		t.Fatal("remote query accepted")
	}
}

func TestReverseZones(t *testing.T) {
	for id, want := range map[string][]string{
		"a1b2c3": {"0.3.c.2.b.1.a.d.f.ip6.arpa", "1.3.c.2.b.1.a.d.f.ip6.arpa"},
		"000000": {"0.0.0.0.0.0.0.d.f.ip6.arpa", "1.0.0.0.0.0.0.d.f.ip6.arpa"},
		"d4e5f6": {"0.6.f.5.e.4.d.d.f.ip6.arpa", "1.6.f.5.e.4.d.d.f.ip6.arpa"},
		"ffffff": {"0.f.f.f.f.f.f.d.f.ip6.arpa", "1.f.f.f.f.f.f.d.f.ip6.arpa"},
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

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestResolvConfFile(t *testing.T) {
	dir := t.TempDir()
	path, orig := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "state", "resolv.conf.orig")
	if err := os.Mkdir(filepath.Dir(orig), 0700); err != nil {
		t.Fatal(err)
	}
	const original = "nameserver 192.168.1.1\n"
	if err := os.WriteFile(path, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	ino := func() uint64 { fi, _ := os.Stat(path); return fi.Sys().(*syscall.Stat_t).Ino }
	content := resolvContent("a1b2c3", orig, netip.MustParseAddr("fda1:b2c3::1"), "host.server")
	want := "# Generated by yggtail (network a1b2c3). Do not edit: restored when the node stops.\n# Original: " + orig + "\nnameserver fda1:b2c3::1\nsearch host.server\n"
	if string(content) != want {
		t.Fatal(string(content))
	}
	before := ino()
	if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || !replaced {
		t.Fatal(replaced, err)
	}
	if read(t, path) != want || read(t, orig) != original || ino() != before {
		t.Fatal("takeover")
	}
	// The node's own file (a restart after a crash) is not saved as the original.
	if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || replaced || read(t, orig) != original {
		t.Fatal(replaced, err)
	}
	// Another network's file is refused.
	if _, err := takeOver(path, orig, "d4e5f6", content); err == nil || !strings.Contains(err.Error(), "a1b2c3") {
		t.Fatal(err)
	}
	if err := Restore(path, orig, "d4e5f6"); err != ErrNotOwned || read(t, path) != want {
		t.Fatal(err)
	}
	// Reclaim: a foreign rewrite becomes the new original.
	const dhcp = "nameserver 10.0.0.1\n"
	if err := os.WriteFile(path, []byte(dhcp), 0644); err != nil {
		t.Fatal(err)
	}
	if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || !replaced || read(t, orig) != dhcp || read(t, path) != want {
		t.Fatal(replaced, err)
	}
	if err := Restore(path, orig, "a1b2c3"); err != nil || read(t, path) != dhcp || ino() != before {
		t.Fatal(err)
	}
	if _, err := os.Stat(orig); !os.IsNotExist(err) {
		t.Fatal("original kept", err)
	}
	// Nothing to restore: the file does not carry the marker.
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned || read(t, path) != dhcp {
		t.Fatal(err)
	}
	// A rewritten file is left alone on restore and the original is kept.
	if _, err := takeOver(path, orig, "a1b2c3", content); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(dhcp), 0644); err != nil {
		t.Fatal(err)
	}
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned || read(t, orig) != dhcp {
		t.Fatal(err)
	}
	// A symlink is never taken over or written through.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "stub-resolv.conf")
	if err := os.WriteFile(target, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := takeOver(path, orig, "a1b2c3", content); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatal(err)
	}
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned || read(t, target) != string(content) {
		t.Fatal(err)
	}
}

func TestResolvConfMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	saved, interval := ResolvConf, reclaimInterval
	ResolvConf, reclaimInterval = path, 50*time.Millisecond
	t.Cleanup(func() { ResolvConf, reclaimInterval = saved, interval })
	const original = "nameserver 192.168.1.1\n"
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(original)
	m := fixture()
	m.Network.Nameservers = []string{"192.0.2.53"}
	// A resolver on another port is never written into the file; the
	// periodic check does not repeat the warning.
	warnings := make(chan string, 16)
	s, err := Start(config.DNS{Enabled: true, Listen: "auto:" + freePort(t), System: "resolv.conf"}, "lo", dir, netip.IPv6Loopback(), m, func(w string) { warnings <- w })
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * reclaimInterval)
	if w := <-warnings; !strings.Contains(w, "not taking over") || !strings.Contains(w, "port 53") || len(warnings) != 0 {
		t.Fatal(w)
	}
	if s.Status()["resolv_conf"] != false {
		t.Fatal(s.Status())
	}
	if err := s.Close(); err != nil || read(t, path) != original {
		t.Fatal(err, read(t, path))
	}

	// The rest runs claim and release directly: binding port 53 needs root.
	z, err := newZone(m)
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	s = &Server{cfg: config.DNS{System: "resolv.conf"}, dir: dir, id: "a1b2c3", addr: netip.MustParseAddrPort("[fda1:b2c3::1]:53"), warn: func(w string) { logged = append(logged, w) }}
	s.current.Store(&settings{z, nil})
	s.claim()
	if read(t, path) != original || !strings.Contains(s.problem, "no upstream") {
		t.Fatal("taken over without upstream", s.problem)
	}
	s.current.Store(&settings{z, []string{"192.0.2.53:53"}})
	s.claim()
	if !s.owned || s.problem != "" || !strings.HasSuffix(read(t, path), "\nnameserver fda1:b2c3::1\nsearch mesh.lab\n") || read(t, OriginalPath(dir)) != original || len(logged) != 0 {
		t.Fatal(s.problem, read(t, path), logged)
	}
	// Reclaim after a DHCP client rewrote the file.
	write("nameserver 10.0.0.1\n")
	s.claim()
	if owner([]byte(read(t, path))) != "a1b2c3" || read(t, OriginalPath(dir)) != "nameserver 10.0.0.1\n" || len(logged) != 1 || !strings.Contains(logged[0], "rewritten") {
		t.Fatal(read(t, path), logged)
	}
	// A new manifest without upstream servers gives the file back.
	s.current.Store(&settings{z, nil})
	s.claim()
	if s.owned || read(t, path) != "nameserver 10.0.0.1\n" {
		t.Fatal(read(t, path))
	}
	s.current.Store(&settings{z, []string{"192.0.2.53:53"}})
	s.claim()
	if err := s.release(); err != nil || read(t, path) != "nameserver 10.0.0.1\n" {
		t.Fatal(err)
	}
	// Stopping leaves a file rewritten by someone else alone, keeps the
	// original and warns.
	s.claim()
	write("nameserver 10.0.0.2\n")
	if err := s.release(); err == nil || read(t, path) != "nameserver 10.0.0.2\n" || read(t, OriginalPath(dir)) != "nameserver 10.0.0.1\n" {
		t.Fatal(err)
	}
	// Another network's file and a symlink are refused.
	write(string(resolvContent("d4e5f6", "x", netip.MustParseAddr("fdd4:e5f6::1"), "other.lab")))
	s.claim()
	if s.owned || !strings.Contains(s.problem, "network d4e5f6") || owner([]byte(read(t, path))) != "d4e5f6" {
		t.Fatal(s.problem)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(OriginalPath(dir), path); err != nil {
		t.Fatal(err)
	}
	s.claim()
	if s.owned || !strings.Contains(s.problem, "symlink") || read(t, path) != "nameserver 10.0.0.1\n" {
		t.Fatal(s.problem)
	}
}

// fakeResolvectl puts a resolvectl on PATH that fails for the subcommands
// listed in the returned fail file, one per line, and appends each call to
// the returned log after deciding it: its arguments joined by "_" and ":ok"
// or ":fail".
func fakeResolvectl(t *testing.T) (log, fail string) {
	dir := t.TempDir()
	log, fail = filepath.Join(dir, "log"), filepath.Join(dir, "fail")
	script := "#!/bin/sh\nargs=$(echo \"$*\" | tr ' ' _)\n" +
		"if [ -f " + fail + " ] && grep -qx \"$1\" " + fail + "; then echo \"$args:fail\" >> " + log + "; echo \"$1 failed\"; exit 1; fi\n" +
		"echo \"$args:ok\" >> " + log + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log, fail
}

// TestResolvedRetry: a failed registration is retried by the ticker, not only
// on the next manifest, and a partial registration is reverted (R-02). The
// test waits for the calls and states it checks, never for a number of ticks
// (D-14); waitFor's deadline only bounds a broken build.
func TestResolvedRetry(t *testing.T) {
	log, fail := fakeResolvectl(t)
	saved := reclaimInterval
	reclaimInterval = 50 * time.Millisecond
	t.Cleanup(func() { reclaimInterval = saved })
	// setFail replaces the fail file in one step: a call that reads a
	// truncated file would succeed where the test expects a failure.
	setFail := func(steps string) {
		if err := os.WriteFile(fail+".new", []byte(steps), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(fail+".new", fail); err != nil {
			t.Fatal(err)
		}
	}
	// calls returns the calls logged since the last call of calls. The log
	// is only appended to, so a call that runs concurrently is never lost.
	seen := 0
	calls := func() []string {
		data, _ := os.ReadFile(log)
		end := strings.LastIndexByte(string(data), '\n') + 1
		if end <= seen {
			return nil
		}
		c := strings.Fields(string(data[seen:end]))
		seen = end
		return c
	}
	waitFor := func(what string, done func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !done() {
			if time.Now().After(deadline) {
				t.Fatal("timed out waiting for", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	status := func(s *Server) (bool, string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.registered, s.problem
	}
	registered := func(s *Server) func() bool {
		return func() bool { ok, problem := status(s); return ok && problem == "" }
	}
	// resolved is not reachable at start: nothing registered, one warning.
	setFail("default-route\n")
	warnings := make(chan string, 16)
	m := fixture()
	s, err := Start(config.DNS{Enabled: true, Listen: "auto:" + freePort(t), System: "resolved"}, "lo", t.TempDir(), netip.IPv6Loopback(), m, func(w string) { warnings <- w })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if ok, problem := status(s); ok || !strings.Contains(problem, "default-route failed") {
		t.Fatal(ok, problem)
	}
	// The ticker retries. Ticks run one at a time, so once the third
	// attempt is logged the second one has reported its warning.
	var failed []string
	waitFor("retries", func() bool { failed = append(failed, calls()...); return len(failed) >= 3 })
	for _, c := range failed {
		if c != "default-route_lo_no:fail" {
			t.Fatal("not retried", failed)
		}
	}
	if len(warnings) != 1 {
		t.Fatal("warning repeated or missing", len(warnings))
	}
	// Once resolved answers, the next tick registers. Attempts that read
	// the fail file before it was cleared fail first.
	setFail("")
	waitFor("registration", registered(s))
	c := calls()
	for len(c) > 0 && c[0] == "default-route_lo_no:fail" {
		c = c[1:]
	}
	if len(c) != 3 || c[0] != "default-route_lo_no:ok" || c[1] != "dns_lo_[::1]:"+strconv.Itoa(int(s.addr.Port()))+":ok" || !strings.HasPrefix(c[2], "domain_lo_~") || !strings.Contains(c[2], "_~mesh.lab_") || !strings.HasSuffix(c[2], ":ok") {
		t.Fatal(c)
	}
	if w := s.Status(); w["registered"] != true || w["warnings"] != nil {
		t.Fatal(w)
	}
	// A negative check: a slow host can only hide a regression here, not
	// fail a correct build.
	time.Sleep(3 * reclaimInterval)
	if c := calls(); len(c) != 0 {
		t.Fatal("registered server re-registers", c)
	}

	// A partial registration is reverted; the next tick completes it.
	// Update holds the lock through its calls, so they come first; a tick
	// may already retry after them.
	setFail("domain\n")
	if err := s.Update(m); err != nil {
		t.Fatal(err)
	}
	if ok, problem := status(s); ok || problem == "" {
		t.Fatal("partial registration kept", ok, problem)
	}
	if c := calls(); len(c) < 4 || c[0] != "default-route_lo_no:ok" || !strings.HasPrefix(c[2], "domain_lo_") || !strings.HasSuffix(c[2], ":fail") || c[3] != "revert_lo:ok" {
		t.Fatal(c)
	}
	// When the revert fails as well, the link stays marked registered with
	// the problem and the retry completes the registration.
	setFail("domain\nrevert\n")
	waitFor("failed revert", func() bool { ok, problem := status(s); return ok && problem != "" })
	setFail("")
	waitFor("registration", registered(s))
	_ = calls()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if c := calls(); len(c) != 1 || c[0] != "revert_lo:ok" {
		t.Fatal(c)
	}
}

// TestResolvConfInterrupted: a crash or ENOSPC inside writeInPlace leaves an
// empty or cut file. At every cut point, of the takeover and of the restore,
// Restore brings back the original and a new takeover keeps it (R-03).
func TestResolvConfInterrupted(t *testing.T) {
	dir := t.TempDir()
	path, orig := filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "resolv.conf.orig")
	const original = "nameserver 192.168.1.1\nsearch home.lan\n"
	content := resolvContent("a1b2c3", orig, netip.MustParseAddr("fda1:b2c3::1"), "mesh.lab")
	write := func(name, s string) {
		if err := os.WriteFile(name, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// An interrupted takeover leaves an empty file or a cut of the content.
	states := []string{""}
	for i := len(markerPrefix) + 1; i < len(content); i++ {
		states = append(states, string(content[:i]))
	}
	for _, state := range states {
		write(path, original)
		_ = os.Remove(orig)
		if _, err := takeOver(path, orig, "a1b2c3", content); err != nil {
			t.Fatal(err)
		}
		write(path, state)
		if err := Restore(path, orig, "a1b2c3"); err != nil || read(t, path) != original {
			t.Fatalf("restore from %q: %v %q", state, err, read(t, path))
		}
		if _, err := os.Stat(orig); !os.IsNotExist(err) {
			t.Fatal("original kept", err)
		}
		write(path, state)
		write(orig, original)
		if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || replaced || read(t, orig) != original || read(t, path) != string(content) {
			t.Fatalf("takeover from %q: %v %v %q", state, replaced, err, read(t, orig))
		}
	}
	// An interrupted restore leaves any cut of the original, the whole
	// original included, and the original parked aside.
	for i := range len(original) + 1 {
		for _, again := range []bool{true, false} {
			_ = os.Remove(orig)
			write(path, original[:i])
			write(restoring(orig), original)
			if again {
				if err := Restore(path, orig, "a1b2c3"); err != nil || read(t, path) != original {
					t.Fatalf("second restore from %q: %v", original[:i], err)
				}
			} else {
				if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || replaced || read(t, orig) != original || read(t, path) != string(content) {
					t.Fatalf("takeover after a cut restore %q: %v %v", original[:i], replaced, err)
				}
			}
			if _, err := os.Stat(restoring(orig)); !os.IsNotExist(err) {
				t.Fatal("parked original kept", err)
			}
		}
	}
	// A shorter rewrite by another program (a DHCP renewal that dropped a
	// line) is foreign: it becomes the new original.
	shorter := original[:strings.Index(original, "search")]
	write(orig, original)
	write(path, shorter)
	if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || !replaced || read(t, orig) != shorter {
		t.Fatalf("shorter foreign rewrite: %v %v %q", replaced, err, read(t, orig))
	}
	write(path, shorter)
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned {
		t.Fatal(err)
	}
	// Without a saved original an empty file is foreign: it is saved as is.
	_ = os.Remove(orig)
	write(path, "")
	if replaced, err := takeOver(path, orig, "a1b2c3", content); err != nil || !replaced || read(t, orig) != "" {
		t.Fatal(replaced, err)
	}
	if err := Restore(path, orig, "a1b2c3"); err != nil || read(t, path) != "" {
		t.Fatal(err)
	}
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned {
		t.Fatal(err)
	}
	// A cut file of another network is not ours to restore.
	write(orig, original)
	other := resolvContent("d4e5f6", "x", netip.MustParseAddr("fdd4:e5f6::1"), "other.lab")
	write(path, string(other[:len(markerPrefix)+3]))
	if err := Restore(path, orig, "a1b2c3"); err != ErrNotOwned || read(t, orig) != original {
		t.Fatal(err)
	}
}
