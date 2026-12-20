package dns

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
)

// silentUpstream reads queries on loopback and never answers; it counts them.
func silentUpstream(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var n atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := c.ReadFrom(buf); err != nil {
				return
			}
			n.Add(1)
		}
	}()
	return c.LocalAddr().String(), &n
}

func setUpstreamTiming(t *testing.T, timeout, hold time.Duration) {
	t.Helper()
	oldTimeout, oldHold := upstreamTimeout, upstreamHold
	upstreamTimeout, upstreamHold = timeout, hold
	t.Cleanup(func() { upstreamTimeout, upstreamHold = oldTimeout, oldHold })
}

// A dead first upstream costs the timeout once, not on every query: it is
// held at the end of the list, tried again when the hold ends, and still
// tried when it is the only server left.
func TestDeadUpstreamHeld(t *testing.T) {
	setUpstreamTiming(t, 300*time.Millisecond, 600*time.Millisecond)
	dead, queries := silentUpstream(t)
	live := benchUpstream(t)
	var h upstreamHealth
	ask := func(servers []string) (*wire.Msg, time.Duration) {
		start := time.Now()
		r := forward(new(wire.Msg).SetQuestion("internet.test.", wire.TypeA), servers, &h)
		return r, time.Since(start)
	}
	servers := []string{dead, live}
	if r, took := ask(servers); r.Rcode != wire.RcodeSuccess || took < upstreamTimeout {
		t.Fatalf("first query: rcode %d after %v", r.Rcode, took)
	}
	waitCount(t, queries, 1)
	for range 3 {
		if r, took := ask(servers); r.Rcode != wire.RcodeSuccess || took >= upstreamTimeout {
			t.Fatalf("held upstream delayed the query: rcode %d after %v", r.Rcode, took)
		}
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("held upstream was asked %d times", got)
	}
	// Every server held: all are still tried, in order.
	if r, _ := ask([]string{dead}); r.Rcode != wire.RcodeServerFailure {
		t.Fatalf("rcode %d", r.Rcode)
	}
	waitCount(t, queries, 2)
	// The hold ends: the first server is asked first again.
	time.Sleep(upstreamHold)
	if r, took := ask(servers); r.Rcode != wire.RcodeSuccess || took < upstreamTimeout {
		t.Fatalf("after the hold: rcode %d after %v", r.Rcode, took)
	}
	waitCount(t, queries, 3)
}

func waitCount(t *testing.T, n *atomic.Int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for n.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("upstream asked %d times, want %d", n.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpstreamOrder(t *testing.T) {
	setUpstreamTiming(t, upstreamTimeout, time.Minute)
	var h upstreamHealth
	now := time.Unix(1000, 0)
	list := []string{"a", "b", "c", "d"}
	h.report("a", false, now)
	h.report("c", false, now)
	if got := h.order(list, now); !slices.Equal(got, []string{"b", "d", "a", "c"}) {
		t.Fatal(got)
	}
	for _, s := range []string{"b", "d"} {
		h.report(s, false, now)
	}
	if got := h.order(list, now); !slices.Equal(got, list) {
		t.Fatal("all held:", got)
	}
	h.report("a", true, now)
	if got := h.order(list, now); !slices.Equal(got, list) {
		t.Fatal("answer clears the hold:", got)
	}
	if got := h.order(list[1:], now.Add(time.Minute)); !slices.Equal(got, list[1:]) {
		t.Fatal("hold ended:", got)
	}
	h.keep([]string{"b"})
	if len(h.failed) != 1 {
		t.Fatal("removed servers kept:", h.failed)
	}
}

// The interface listing behind the local-client check is cached for
// localTTL; a failed listing is not cached and admits nobody.
func TestLocalAddressCache(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	var calls int
	var fail bool
	addrs := []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}
	interfaceAddrs = func() ([]net.Addr, error) {
		calls++
		if fail {
			return nil, errors.New("netlink")
		}
		return slices.Clone(addrs), nil
	}
	s := &Server{addr: netip.MustParseAddrPort("[fda1:b2c3:1::1]:53")}
	from := func(ip string) net.Addr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: 5353} }
	for _, own := range []string{"fda1:b2c3:1::1", "::1", "127.0.0.2"} {
		if !s.localClient(from(own)) {
			t.Fatal(own)
		}
	}
	if calls != 0 {
		t.Fatal("own and loopback sources listed the interfaces")
	}
	now := time.Unix(1000, 0)
	if !s.locals.contains(netip.MustParseAddr("192.0.2.10"), now) || s.locals.contains(netip.MustParseAddr("192.0.2.11"), now) {
		t.Fatal("listing")
	}
	for range 10 {
		s.locals.contains(netip.MustParseAddr("198.51.100.1"), now.Add(localTTL/2))
	}
	if calls != 1 {
		t.Fatalf("%d listings within one period", calls)
	}
	addrs = append(addrs, &net.IPNet{IP: net.ParseIP("192.0.2.11"), Mask: net.CIDRMask(24, 32)})
	if !s.locals.contains(netip.MustParseAddr("192.0.2.11"), now.Add(localTTL)) || calls != 2 {
		t.Fatal("new address not seen after the period")
	}
	// A removed address is refused at once, inside the period.
	addrs = addrs[1:]
	if s.locals.contains(netip.MustParseAddr("192.0.2.10"), now.Add(localTTL+1)) || calls != 3 {
		t.Fatal("removed address admitted from the cached listing")
	}
	fail = true
	if s.locals.contains(netip.MustParseAddr("192.0.2.11"), now.Add(2*localTTL)) {
		t.Fatal("failed listing admitted a client")
	}
	if s.locals.contains(netip.MustParseAddr("192.0.2.11"), now.Add(2*localTTL)) || calls != 5 {
		t.Fatal("failed listing was cached")
	}
	fail = false
	if !s.localClient(from("192.0.2.11")) {
		t.Fatal("listing after a failure")
	}
}

// A source inside an overlay prefix is never a local client, even when it is
// an address of another interface of this machine: a member may send from
// any address of its own /64 over tun (D-23). The own address still is.
func TestMeshSourceRefused(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	overlay.Set([]netip.Prefix{netip.MustParsePrefix("fdd4:e5f6::/32")})
	t.Cleanup(func() { overlay.Set(nil) })
	var calls int
	interfaceAddrs = func() ([]net.Addr, error) {
		calls++
		var list []net.Addr
		for _, a := range []string{"fda1:b2c3:1abc:def0::5/64", "fdd4:e5f6:1000::5/64", "300:1234::5/64", "2001:db8::10/64", "192.0.2.10/24"} {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return list, nil
	}
	mesh, _ := manifest.NetworkPrefix("a1b2c3")
	s := &Server{addr: netip.MustParseAddrPort("[fda1:b2c3:0123::1]:53"), mesh: mesh}
	from := func(ip string) net.Addr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: 5353} }
	for _, src := range []string{"fda1:b2c3:1abc:def0::5", "fdd4:e5f6:1000::5", "300:1234::5"} {
		if s.localClient(from(src)) {
			t.Fatalf("local interface address %s inside an overlay prefix admitted", src)
		}
	}
	if calls != 0 {
		t.Fatal("an overlay source listed the interfaces")
	}
	for _, src := range []string{"fda1:b2c3:0123::1", "2001:db8::10", "192.0.2.10"} {
		if !s.localClient(from(src)) {
			t.Fatalf("local source %s refused", src)
		}
	}
}

// scriptedUpstream answers each UDP query with the messages reply builds
// from it, in order; tcp, when set, does the same over TCP. It records the
// IDs it saw.
func scriptedUpstream(t *testing.T, udp, tcp func(q *wire.Msg) []*wire.Msg) (string, func() []uint16) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var mu sync.Mutex
	var ids []uint16
	seen := func(q *wire.Msg) {
		mu.Lock()
		ids = append(ids, q.Id)
		mu.Unlock()
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(wire.Msg)
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			seen(q)
			for _, r := range udp(q) {
				b, _ := r.Pack()
				_, _ = c.WriteTo(b, from)
			}
		}
	}()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			co := &wire.Conn{Conn: conn}
			if q, err := co.ReadMsg(); err == nil && tcp != nil {
				seen(q)
				for _, r := range tcp(q) {
					_ = co.WriteMsg(r)
				}
			}
			conn.Close()
		}
	}()
	return l.Addr().String(), func() []uint16 {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(ids)
	}
}

func answerA(q *wire.Msg, name string, ip net.IP) *wire.Msg {
	r := new(wire.Msg).SetReply(q)
	if name != q.Question[0].Name {
		r.Question[0].Name = name
	}
	r.Answer = []wire.RR{&wire.A{Hdr: wire.RR_Header{Name: name, Rrtype: wire.TypeA, Class: wire.ClassINET, Ttl: 60}, A: ip}}
	return r
}

// A forwarded query goes upstream under a fresh ID; an answer with another
// ID or another question is not relayed, and the reply carries the client's
// ID (D-24).
func TestForwardMatchesAnswer(t *testing.T) {
	setUpstreamTiming(t, 200*time.Millisecond, time.Millisecond)
	good, forged := net.IPv4(192, 0, 2, 1), net.IPv4(198, 51, 100, 66)
	wrongID := func(q *wire.Msg) *wire.Msg {
		r := answerA(q, q.Question[0].Name, forged)
		r.Id = q.Id + 1
		return r
	}
	wrongName := func(q *wire.Msg) *wire.Msg { return answerA(q, "victim.example.", forged) }
	wrongType := func(q *wire.Msg) *wire.Msg {
		r := answerA(q, q.Question[0].Name, forged)
		r.Question[0].Qtype = wire.TypeAAAA
		return r
	}
	right := func(q *wire.Msg) *wire.Msg {
		return answerA(q, strings.ToUpper(q.Question[0].Name), good) // case differs
	}
	truncated := func(q *wire.Msg) *wire.Msg {
		r := new(wire.Msg).SetReply(q)
		r.Truncated = true
		return r
	}
	for _, tc := range []struct {
		name     string
		udp, tcp func(q *wire.Msg) []*wire.Msg
		want     net.IP // nil: SERVFAIL
	}{
		{"wrong ID first", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongID(q), right(q)} }, nil, good},
		{"wrong name first", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongName(q), wrongType(q), right(q)} }, nil, good},
		{"wrong ID only", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongID(q)} }, nil, nil},
		{"wrong name only", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongName(q)} }, nil, nil},
		{"tcp right", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{truncated(q)} }, func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{right(q)} }, good},
		{"tcp wrong name", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{truncated(q)} }, func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongName(q), right(q)} }, nil},
		{"tcp wrong ID", func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{truncated(q)} }, func(q *wire.Msg) []*wire.Msg { return []*wire.Msg{wrongID(q)} }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up, ids := scriptedUpstream(t, tc.udp, tc.tcp)
			var h upstreamHealth
			var fresh bool
			for range 2 {
				q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
				q.Id = 0x1234
				r := forward(q, []string{up}, &h)
				if r.Id != q.Id {
					t.Fatalf("reply ID %#x, want the client's %#x", r.Id, q.Id)
				}
				if tc.want == nil {
					if r.Rcode != wire.RcodeServerFailure || len(r.Answer) != 0 {
						t.Fatalf("mismatched answer relayed: %v", r)
					}
				} else if r.Rcode != wire.RcodeSuccess || len(r.Answer) != 1 || !r.Answer[0].(*wire.A).A.Equal(tc.want) {
					t.Fatalf("answer %v", r)
				}
			}
			for _, id := range ids() {
				if id != 0x1234 {
					fresh = true
				}
			}
			if !fresh {
				t.Fatal("the upstream saw the client's ID")
			}
		})
	}
}

// An error answer without a question section (FORMERR from a server without
// EDNS, a bare REFUSED or NOTIMP) is that server's failure: the next server
// is asked at once. A question-less NOERROR, NXDOMAIN or answer is skipped.
func TestForwardQuestionlessError(t *testing.T) {
	setUpstreamTiming(t, time.Second, time.Millisecond)
	bare := func(rcode int, answer bool) func(q *wire.Msg) []*wire.Msg {
		return func(q *wire.Msg) []*wire.Msg {
			r := new(wire.Msg)
			r.Id, r.Response, r.Rcode = q.Id, true, rcode
			if answer {
				r.Answer = answerA(q, q.Question[0].Name, net.IPv4(198, 51, 100, 66)).Answer
			}
			return []*wire.Msg{r}
		}
	}
	good, _ := scriptedUpstream(t, func(q *wire.Msg) []*wire.Msg {
		return []*wire.Msg{answerA(q, q.Question[0].Name, net.IPv4(192, 0, 2, 1))}
	}, nil)
	for _, rcode := range []int{wire.RcodeFormatError, wire.RcodeRefused, wire.RcodeNotImplemented, wire.RcodeServerFailure} {
		first, _ := scriptedUpstream(t, bare(rcode, false), nil)
		var h upstreamHealth
		start := time.Now()
		q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
		r := forward(q, []string{first, good}, &h)
		if r.Rcode != wire.RcodeSuccess || len(r.Answer) != 1 || time.Since(start) > upstreamTimeout/2 {
			t.Fatalf("%s: %v after %v", wire.RcodeToString[rcode], r, time.Since(start))
		}
		if r = forward(q, []string{first}, &h); r.Rcode != wire.RcodeServerFailure || len(r.Answer) != 0 || r.Id != q.Id {
			t.Fatalf("%s alone: %v", wire.RcodeToString[rcode], r)
		}
		if h.failed[first].After(time.Now()) {
			t.Fatalf("%s: the answering server was held", wire.RcodeToString[rcode])
		}
	}
	setUpstreamTiming(t, 200*time.Millisecond, time.Millisecond)
	for _, tc := range []struct {
		rcode  int
		answer bool
	}{{wire.RcodeSuccess, false}, {wire.RcodeNameError, false}, {wire.RcodeFormatError, true}} {
		up, _ := scriptedUpstream(t, bare(tc.rcode, tc.answer), nil)
		var h upstreamHealth
		q := new(wire.Msg).SetQuestion("internet.test.", wire.TypeA)
		start := time.Now()
		if r := forward(q, []string{up}, &h); r.Rcode != wire.RcodeServerFailure || len(r.Answer) != 0 || time.Since(start) < upstreamTimeout {
			t.Fatalf("question-less %s (answer %v) taken: %v", wire.RcodeToString[tc.rcode], tc.answer, r)
		}
	}
}
