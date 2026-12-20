package dns

import (
	"net"
	"net/netip"
	"testing"

	wire "github.com/miekg/dns"
)

// benchWriter is a ResponseWriter that only records the reply.
type benchWriter struct {
	remote net.Addr
	reply  *wire.Msg
}

func (w *benchWriter) LocalAddr() net.Addr         { return &net.UDPAddr{IP: net.IPv6loopback, Port: 53} }
func (w *benchWriter) RemoteAddr() net.Addr        { return w.remote }
func (w *benchWriter) WriteMsg(m *wire.Msg) error  { w.reply = m; return nil }
func (w *benchWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *benchWriter) Close() error                { return nil }
func (w *benchWriter) TsigStatus() error           { return nil }
func (w *benchWriter) TsigTimersOnly(bool)         {}
func (w *benchWriter) Hijack()                     {}

func benchServer(b *testing.B, servers []string) *Server {
	b.Helper()
	z, err := newZone(fixture())
	if err != nil {
		b.Fatal(err)
	}
	s := &Server{addr: netip.MustParseAddrPort("[fda1:b2c3:1::1]:53")}
	s.current.Store(&settings{zone: z, servers: servers})
	return s
}

// interfaceAddr returns an address of a local non-loopback interface: a
// query from it passes the local-client check only through the listing.
func interfaceAddr(b *testing.B) net.IP {
	b.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		b.Fatal(err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			return net.IP(p.Addr().AsSlice())
		}
	}
	b.Skip("no non-loopback interface address")
	return nil
}

// BenchmarkServe answers a name of the network: from the resolver's own
// address (the usual source), from another address of this machine (the
// interface listing) and from a foreign address (dropped after the listing).
func BenchmarkServe(b *testing.B) {
	s := benchServer(b, nil)
	q := new(wire.Msg).SetQuestion("nas.mesh.lab.", wire.TypeAAAA)
	for _, tc := range []struct {
		name   string
		remote net.IP
		answer bool
	}{
		{"own", net.IP(s.addr.Addr().AsSlice()), true},
		{"interface", interfaceAddr(b), true},
		{"foreign", net.ParseIP("192.0.2.199"), false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			w := &benchWriter{remote: &net.UDPAddr{IP: tc.remote, Port: 5353}}
			b.ReportAllocs()
			for range b.N {
				w.reply = nil
				s.serve(w, q)
				if (w.reply != nil) != tc.answer {
					b.Fatalf("reply %v", w.reply)
				}
			}
		})
	}
}

// BenchmarkForward forwards a query to a live upstream on loopback over UDP.
func BenchmarkForward(b *testing.B) {
	up := benchUpstream(b)
	s := benchServer(b, []string{up})
	q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
	q.SetEdns0(1232, false)
	w := &benchWriter{remote: &net.UDPAddr{IP: net.IP(s.addr.Addr().AsSlice()), Port: 5353}}
	b.ReportAllocs()
	for range b.N {
		s.serve(w, q)
		if w.reply == nil || w.reply.Rcode != wire.RcodeSuccess {
			b.Fatalf("reply %v", w.reply)
		}
	}
}

// benchUpstream answers every query over UDP without truncation.
func benchUpstream(b testing.TB) string {
	b.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	srv := &wire.Server{PacketConn: udp, Handler: wire.HandlerFunc(func(w wire.ResponseWriter, q *wire.Msg) {
		r := new(wire.Msg).SetReply(q)
		r.Answer = []wire.RR{&wire.A{Hdr: wire.RR_Header{Name: q.Question[0].Name, Rrtype: wire.TypeA, Class: wire.ClassINET, Ttl: 120}, A: net.IPv4(192, 0, 2, 1)}}
		_ = w.WriteMsg(r)
	})}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	b.Cleanup(func() { _ = srv.Shutdown() })
	return udp.LocalAddr().String()
}
