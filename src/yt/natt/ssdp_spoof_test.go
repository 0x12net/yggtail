package natt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func deadLocations(t *testing.T, n int) []string {
	t.Helper()
	var dead []string
	for range n {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dead = append(dead, "http://"+l.Addr().String()+"/desc.xml")
		_ = l.Close()
	}
	return dead
}

func gatewayStub(t *testing.T, gw netip.Addr) {
	route, client := defaultRoute, newPMP
	t.Cleanup(func() { defaultRoute, newPMP = route, client })
	defaultRoute = func() (netip.Addr, netip.Addr, bool) { return gw, gw, true }
	newPMP = func(netip.Addr, netip.Addr) pmpClient { return fakePMP{err: errors.New("no NAT-PMP")} }
}

// Spoofed answers from the gateway's IP with dead Locations, sent before the
// router's own answer, do not hide the router (D-19): the search listens for
// its whole budget and bounds fetches, not accepted Locations.
func TestSSDPSpoofedLocationsKeepRouter(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	for _, spoofed := range []int{4, 64} {
		t.Run(fmt.Sprint(spoofed), func(t *testing.T) {
			loc, state := fakeIGD(t, "93.184.216.34", "/ctl")
			dead := deadLocations(t, spoofed)
			ssdpResponder(t, 2*time.Second, func(_ string, reply func(string)) {
				for _, d := range dead {
					reply(d) // the LAN host answers first
				}
				go func() { time.Sleep(300 * time.Millisecond); reply(loc.String()) }() // the router
			})
			gatewayStub(t, gw)
			binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
			a := testMapper().create(context.Background(), binds)
			if adds, _ := state.snapshot(); adds == 0 || len(published(a)) == 0 {
				t.Fatalf("%d spoofed answers hid the router: adds=%d published=%v unsure=%v", spoofed, adds, published(a), a.unsure)
			}
		})
	}
}

// The Location that last gave a usable WAN service is tried first over
// unicast: a flood of spoofed answers no longer matters at a refresh, and a
// Location that stopped answering falls back to the search.
func TestKnownLocationTriedFirst(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	loc, state := fakeIGD(t, "93.184.216.34", "/ctl")
	gatewayStub(t, gw)
	ssdpResponder(t, 300*time.Millisecond, func(_ string, reply func(string)) { reply(loc.String()) })
	m := testMapper()
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	if a := m.create(context.Background(), binds); len(published(a)) == 0 || m.known == nil {
		t.Fatalf("first refresh: published=%v known=%v", published(a), m.known)
	}
	// Only spoofed answers arrive from now on; the router does not answer SSDP.
	dead := deadLocations(t, 200)
	ssdpResponder(t, 300*time.Millisecond, func(_ string, reply func(string)) {
		for _, d := range dead {
			reply(d)
		}
	})
	if a := m.create(context.Background(), binds); len(published(a)) == 0 {
		t.Fatal("the known Location was not used first")
	}
	if adds, _ := state.snapshot(); adds < 2 {
		t.Fatalf("%d adds", adds)
	}
	// A Location off the gateway is never fetched.
	m.known, _ = m.known.Parse("http://192.0.2.1:80/desc.xml")
	if _, ok := knownDevice(context.Background(), m.known, gw); ok {
		t.Fatal("a Location off the gateway was fetched")
	}
}

type downTransport struct{}

func (downTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("gateway down")
}

// A failed fetch of the remembered Location does not forget it: the router is
// down for one refresh while only spoofed answers arrive, comes back, and the
// next refresh maps through the remembered Location.
func TestKnownLocationSurvivesFailure(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	loc, state := fakeIGD(t, "93.184.216.34", "/ctl")
	gatewayStub(t, gw)
	dead := deadLocations(t, 8)
	ssdpResponder(t, 100*time.Millisecond, func(_ string, reply func(string)) {
		for _, d := range dead {
			reply(d)
		}
	})
	m := testMapper()
	m.known = loc
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	up := gatewayHTTP.Transport
	gatewayHTTP.Transport = downTransport{}
	a := m.create(context.Background(), binds)
	gatewayHTTP.Transport = up
	if len(published(a)) != 0 || m.known != loc {
		t.Fatalf("down refresh: published=%v known=%v", published(a), m.known)
	}
	if a := m.create(context.Background(), binds); len(published(a)) == 0 {
		t.Fatal("the remembered Location was not used after the router came back")
	}
	if adds, _ := state.snapshot(); adds == 0 {
		t.Fatal("no mapping was made")
	}
}

// Fetches inside a search are short, so spoofed Locations that point at
// filtered ports (the connection hangs) do not use the deadline before the
// router's own Location is tried.
func TestSSDPHangingSpoofedLocationsKeepRouter(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	loc, state := fakeIGD(t, "93.184.216.34", "/ctl")
	hang, _ := counting(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	gatewayStub(t, gw)
	ssdpResponder(t, 2*time.Second, func(_ string, reply func(string)) {
		reply(hang.URL + "/a")
		reply(hang.URL + "/b")
		go func() { time.Sleep(200 * time.Millisecond); reply(loc.String()) }()
	})
	oldFetch, oldDeadline := searchFetchTimeout, discoverTimeout
	searchFetchTimeout, discoverTimeout = 300*time.Millisecond, 2*time.Second
	t.Cleanup(func() { searchFetchTimeout, discoverTimeout = oldFetch, oldDeadline })
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	if a := testMapper().create(context.Background(), binds); len(published(a)) == 0 {
		t.Fatal("hanging spoofed Locations hid the router")
	}
	if adds, _ := state.snapshot(); adds == 0 {
		t.Fatal("no mapping was made")
	}
}
