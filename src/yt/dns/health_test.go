package dns

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/miekg/dns"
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
