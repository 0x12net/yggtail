package natt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	natpmp "github.com/jackpal/go-nat-pmp"
)

const igdDesc = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>%s</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL>
</service></serviceList></device></root>`

// igdState is the port mapping table of a fake IGD.
type igdState struct {
	mu       sync.Mutex
	added    int
	listings int
	entries  []igdEntry
}

func (s *igdState) snapshot() (int, []igdEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.added, slices.Clone(s.entries)
}

// soapArg extracts one argument of a SOAP request.
func soapArg(body, name string) string {
	_, rest, _ := strings.Cut(body, "<"+name+">")
	v, _, _ := strings.Cut(rest, "</"+name+">")
	return v
}

func soapFault(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(http.StatusInternalServerError)
	fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code)
}

// fakeIGD serves a WANIPConnection:1 device that reports external as its WAN
// address and keeps a port mapping table.
func fakeIGD(t *testing.T, external, control string, entries ...igdEntry) (*url.URL, *igdState) {
	state := &igdState{entries: entries}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			fmt.Fprintf(w, igdDesc, control)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		req := string(raw)
		action := r.Header.Get("SOAPAction")
		action = strings.Trim(action[strings.Index(action, "#")+1:], `"`)
		body := ""
		state.mu.Lock()
		defer state.mu.Unlock()
		port := func(name string) uint16 { p, _ := strconv.ParseUint(soapArg(req, name), 10, 16); return uint16(p) }
		switch action {
		case "GetExternalIPAddress":
			body = "<NewExternalIPAddress>" + external + "</NewExternalIPAddress>"
		case "AddPortMapping":
			state.added++
			e := igdEntry{port("NewExternalPort"), port("NewInternalPort"), soapArg(req, "NewProtocol"), soapArg(req, "NewInternalClient"), soapArg(req, "NewPortMappingDescription")}
			state.entries = slices.DeleteFunc(state.entries, func(o igdEntry) bool { return o.port == e.port && o.protocol == e.protocol })
			state.entries = append(state.entries, e)
		case "GetGenericPortMappingEntry":
			state.listings++
			i := int(port("NewPortMappingIndex"))
			if i >= len(state.entries) {
				soapFault(w, 713)
				return
			}
			e := state.entries[i]
			body = fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>", e.port, e.protocol, e.internal, e.client, e.desc)
		case "DeletePortMapping":
			n := len(state.entries)
			state.entries = slices.DeleteFunc(state.entries, func(o igdEntry) bool {
				return o.port == port("NewExternalPort") && o.protocol == soapArg(req, "NewProtocol")
			})
			if len(state.entries) == n {
				soapFault(w, 714)
				return
			}
		}
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%sResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">%s</u:%sResponse></s:Body></s:Envelope>`, action, body, action)
	}))
	t.Cleanup(srv.Close)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	return loc, state
}

type fakePMP struct {
	external [4]byte
	err      error
}

func (f fakePMP) GetExternalAddress() (*natpmp.GetExternalAddressResult, error) {
	return &natpmp.GetExternalAddressResult{ExternalIPAddress: f.external}, f.err
}
func (f fakePMP) AddPortMapping(_ string, internal, _ int, lease int) (*natpmp.AddPortMappingResult, error) {
	return &natpmp.AddPortMappingResult{InternalPort: uint16(internal), MappedExternalPort: uint16(internal), PortMappingLifetimeInSeconds: uint32(lease)}, nil
}

// fakeSSDP answers every M-SEARCH on loopback with one response per location
// and points the search at itself. It returns the number of searches seen.
func fakeSSDP(t *testing.T, locations ...string) *atomic.Int32 {
	return ssdpResponder(t, 150*time.Millisecond, func(_ string, reply func(string)) {
		for _, loc := range locations {
			reply(loc)
		}
	})
}

// ssdpResponder calls answer for every M-SEARCH on loopback, points the search
// at itself with the given wait and returns the number of searches seen.
func ssdpResponder(t *testing.T, wait time.Duration, answer func(st string, reply func(loc string))) *atomic.Int32 {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	searches := new(atomic.Int32)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(buf[:n])))
			if err != nil || req.Method != "M-SEARCH" {
				continue
			}
			searches.Add(1)
			st := req.Header.Get("ST")
			answer(st, func(loc string) {
				_, _ = conn.WriteTo([]byte(ssdpAnswer(st, loc)), from)
			})
		}
	}()
	group, oldWait := ssdpGroup, ssdpWait
	t.Cleanup(func() { _ = conn.Close(); ssdpGroup, ssdpWait = group, oldWait })
	ssdpGroup, ssdpWait = conn.LocalAddr().String(), wait
	return searches
}

func ssdpAnswer(st, loc string) string {
	return "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: " + st + "\r\nUSN: uuid:test\r\nLOCATION: " + loc + "\r\n\r\n"
}

// stubNetwork sets the default-route gateway, an SSDP responder announcing loc
// and the NAT-PMP client.
func stubNetwork(t *testing.T, gw string, loc *url.URL, pmp pmpClient) {
	route, client := defaultRoute, newPMP
	t.Cleanup(func() { defaultRoute, newPMP = route, client })
	defaultRoute = func() (netip.Addr, netip.Addr, bool) {
		return netip.MustParseAddr(gw), netip.MustParseAddr("127.0.0.1"), true
	}
	if loc != nil {
		fakeSSDP(t, loc.String())
	} else {
		fakeSSDP(t)
	}
	newPMP = func(netip.Addr, netip.Addr) pmpClient { return pmp }
}
func testMapper() *mapper { return &mapper{desc: Description("a1b2c3", "0123456789abcdef")} }

func published(a attempt) []string {
	var out []string
	for _, l := range a.leases {
		out = append(out, l.endpoint)
	}
	slices.Sort(out)
	return out
}

func TestMappingsOnlyFromDefaultGatewayWithPublicIP(t *testing.T) {
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	noPMP := fakePMP{err: errors.New("no NAT-PMP")}
	for _, c := range []struct {
		name, gw, external, control string
		want                        []string
	}{
		{"valid", "127.0.0.1", "93.184.216.34", "/ctl", []string{"quic://93.184.216.34:23235"}},
		{"foreign responder", "192.168.1.1", "93.184.216.34", "/ctl", nil},
		{"foreign control URL", "127.0.0.1", "93.184.216.34", "http://192.168.1.66:5000/ctl", nil},
		{"private IP", "127.0.0.1", "192.168.0.2", "/ctl", nil},
		{"CGNAT IP", "127.0.0.1", "100.64.1.2", "/ctl", nil},
		{"documentation IP", "127.0.0.1", "203.0.113.5", "/ctl", nil},
	} {
		loc, igd := fakeIGD(t, c.external, c.control)
		stubNetwork(t, c.gw, loc, noPMP)
		if got := published(testMapper().create(context.Background(), binds)); !slices.Equal(got, c.want) {
			t.Errorf("%s: published %v, want %v", c.name, got, c.want)
		}
		if added, _ := igd.snapshot(); c.want == nil && c.gw != "127.0.0.1" && added != 0 {
			t.Errorf("%s: mapping requested from a foreign IGD", c.name)
		}
	}
	for _, c := range []struct {
		external [4]byte
		want     []string
	}{
		{[4]byte{93, 184, 216, 34}, []string{"quic://93.184.216.34:23235"}},
		{[4]byte{10, 0, 0, 1}, nil},
		{[4]byte{127, 0, 0, 1}, nil},
		{[4]byte{169, 254, 1, 1}, nil},
		{[4]byte{240, 0, 0, 1}, nil},
	} {
		stubNetwork(t, "192.168.1.1", nil, fakePMP{external: c.external})
		if got := published(testMapper().create(context.Background(), binds)); !slices.Equal(got, c.want) {
			t.Errorf("NAT-PMP %v: published %v, want %v", c.external, got, c.want)
		}
	}
}

// counting serves on addr and counts requests per path.
func counting(t *testing.T, addr string, handler http.HandlerFunc) (*httptest.Server, *sync.Map) {
	hits := new(sync.Map)
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Skip("cannot listen on", addr, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := hits.LoadOrStore(r.URL.Path, new(atomic.Int32))
		v.(*atomic.Int32).Add(1)
		handler(w, r)
	}))
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, hits
}

func hitCount(hits *sync.Map, path string) int32 {
	if v, ok := hits.Load(path); ok {
		return v.(*atomic.Int32).Load()
	}
	return 0
}

// A LAN host answering SSDP with a Location elsewhere is never contacted; the
// gateway's own answer is still used (S-08).
func TestSSDPForeignLocationNeverFetched(t *testing.T) {
	foreign, foreignHits := counting(t, "127.0.0.2:0", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, igdDesc, "/ctl") })
	loc, _ := fakeIGD(t, "93.184.216.34", "/ctl")
	route := defaultRoute
	t.Cleanup(func() { defaultRoute = route })
	defaultRoute = func() (netip.Addr, netip.Addr, bool) {
		return netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), true
	}
	fakeSSDP(t, foreign.URL+"/desc.xml", "https://127.0.0.1:1/desc.xml", loc.String())
	devices := slices.Collect(discoverIGD(context.Background(), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")))
	if len(devices) != 1 || devices[0].location.String() != loc.String() {
		t.Fatalf("devices %v", devices)
	}
	if n := hitCount(foreignHits, "/desc.xml"); n != 0 {
		t.Fatalf("foreign Location fetched %d times", n)
	}
}

func TestGatewayHTTPRefusesRedirectAndBoundsBody(t *testing.T) {
	srv, hits := counting(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect.xml":
			http.Redirect(w, r, "/desc.xml", http.StatusFound)
		case "/desc.xml":
			fmt.Fprintf(w, igdDesc, "/ctl")
		case "/huge.xml":
			fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><!--`)
			chunk := bytes.Repeat([]byte("x"), 64<<10)
			for range 64 { // 4 MiB
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	})
	fetch := func(path string) error {
		loc, _ := url.Parse(srv.URL + path)
		_, err := fetchDescription(context.Background(), loc, soapTimeout)
		return err
	}
	if err := fetch("/redirect.xml"); !errors.Is(err, errRedirect) {
		t.Fatalf("redirect: %v", err)
	}
	if n := hitCount(hits, "/desc.xml"); n != 0 {
		t.Fatalf("redirect followed %d times", n)
	}
	if err := fetch("/huge.xml"); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("oversized body: %v", err)
	}
	if err := fetch("/desc.xml"); err != nil {
		t.Fatal(err)
	}
}

func TestMappedEndpointsNeedMemberObservedIP(t *testing.T) {
	now := time.Now()
	mapped := []string{"quic://93.184.216.34:23235", "tls://93.184.216.34:23235", "quic://198.51.100.7:23235"}
	obs := func(ip string, at time.Time) Observation {
		return Observation{Source: netip.MustParseAddr("192.0.2.9"), Address: netip.AddrPortFrom(netip.MustParseAddr(ip), 40000), Transport: "quic", At: at}
	}
	if got := Confirmed(mapped, nil, now); got != nil {
		t.Fatal("unconfirmed mapping published:", got)
	}
	if got := Confirmed(mapped, []Observation{obs("93.184.216.34", now.Add(-12*time.Minute))}, now); got != nil {
		t.Fatal("stale observation confirmed:", got)
	}
	// The observed port differs from the mapped one; only the IP must match.
	if got := Confirmed(mapped, []Observation{obs("::ffff:93.184.216.34", now), obs("192.0.2.1", now)}, now); !slices.Equal(got, mapped[:2]) {
		t.Fatal(got)
	}
}

func TestGatewayLocation(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	router := netip.MustParseAddrPort("192.168.1.1:1900")
	st := igdTargets[0]
	ok := "http://192.168.1.1:49152/rootDesc.xml"
	for _, c := range []struct {
		name   string
		from   netip.AddrPort
		packet string
		want   bool
	}{
		{"valid", router, ssdpAnswer(st, ok), true},
		{"any port on the gateway", router, ssdpAnswer(st, "http://192.168.1.1:5000/x"), true},
		{"mapped sender", netip.MustParseAddrPort("[::ffff:192.168.1.1]:1900"), ssdpAnswer(st, ok), true},
		{"gateway Location from another sender", netip.MustParseAddrPort("192.168.1.66:1900"), ssdpAnswer(st, ok), false},
		{"wrong ST", router, ssdpAnswer("upnp:rootdevice", ok), false},
		{"not 200", router, strings.Replace(ssdpAnswer(st, ok), "200 OK", "404 Not Found", 1), false},
		{"DNS name", router, ssdpAnswer(st, "http://router.lan:49152/rootDesc.xml"), false},
		{"IPv4-mapped IPv6", router, ssdpAnswer(st, "http://[::ffff:192.168.1.1]:49152/rootDesc.xml"), false},
		{"zoned IPv6", router, ssdpAnswer(st, "http://[fe80::1%25eth0]:49152/rootDesc.xml"), false},
		{"userinfo", router, ssdpAnswer(st, "http://user:pass@192.168.1.1:49152/rootDesc.xml"), false},
		{"https", router, ssdpAnswer(st, "https://192.168.1.1:49152/rootDesc.xml"), false},
		{"truncated", router, ssdpAnswer(st, ok)[:40], false},
		{"no Location", router, "HTTP/1.1 200 OK\r\nST: " + st + "\r\n\r\n", false},
	} {
		if got := gatewayLocation([]byte(c.packet), c.from, gw); (got != nil) != c.want {
			t.Errorf("%s: got %v, want accepted=%v", c.name, got, c.want)
		}
	}
}

// A LAN host spoofing the gateway's IP floods distinct Locations on the
// gateway: at most maxFetches are fetched, and discovery ends within its
// deadline even when every fetch hangs.
func TestSSDPLocationFloodBounded(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	for _, hang := range []bool{false, true} {
		srv, hits := counting(t, "127.0.0.1:0", func(w http.ResponseWriter, r *http.Request) {
			if hang {
				<-r.Context().Done()
				return
			}
			http.NotFound(w, r)
		})
		ssdpResponder(t, time.Second, func(_ string, reply func(string)) {
			for i := range 300 {
				reply(fmt.Sprintf("%s/x%d", srv.URL, i))
			}
		})
		old := discoverTimeout
		discoverTimeout = 700 * time.Millisecond
		start := time.Now()
		devices := slices.Collect(discoverIGD(context.Background(), gw, gw))
		took := time.Since(start)
		discoverTimeout = old
		total := int32(0)
		hits.Range(func(_, v any) bool { total += v.(*atomic.Int32).Load(); return true })
		if len(devices) != 0 || total > maxFetches || (!hang && total != maxFetches) {
			t.Fatalf("hang=%v: %d devices, %d fetches", hang, len(devices), total)
		}
		if took > 2*time.Second {
			t.Fatalf("hang=%v: discovery took %v", hang, took)
		}
	}
}

// A spoofed instant answer with a dead Location does not end the search before
// the router's own answer arrives.
func TestSSDPDeadLocationDoesNotEndSearch(t *testing.T) {
	gw := netip.MustParseAddr("127.0.0.1")
	dead, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + dead.Addr().String() + "/desc.xml"
	_ = dead.Close()
	loc, _ := fakeIGD(t, "93.184.216.34", "/ctl")
	ssdpResponder(t, 3*time.Second, func(_ string, reply func(string)) {
		reply(deadURL)
		go func() { time.Sleep(time.Second); reply(loc.String()) }()
	})
	route := defaultRoute
	t.Cleanup(func() { defaultRoute = route })
	defaultRoute = func() (netip.Addr, netip.Addr, bool) { return gw, gw, true }
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	if got := published(testMapper().create(context.Background(), binds)); !slices.Equal(got, []string{"quic://93.184.216.34:23235"}) {
		t.Fatalf("published %v", got)
	}
}

// Discovery stops at the first device with a usable WAN service: a second
// Location is never fetched.
func TestSSDPStopsAtFirstUsableDevice(t *testing.T) {
	first, _ := fakeIGD(t, "93.184.216.34", "/ctl")
	second, hits := counting(t, "127.0.0.1:0", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, igdDesc, "/ctl") })
	stubNetwork(t, "127.0.0.1", nil, fakePMP{err: errors.New("no NAT-PMP")})
	ssdpResponder(t, time.Second, func(_ string, reply func(string)) {
		reply(first.String())
		reply(second.URL + "/desc.xml")
	})
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	if got := published(testMapper().create(context.Background(), binds)); len(got) != 1 {
		t.Fatalf("published %v", got)
	}
	if n := hitCount(hits, "/desc.xml"); n != 0 {
		t.Fatalf("second Location fetched %d times", n)
	}
}

// At first contact the node removes its own mappings left by an earlier run
// at another LAN address, keeps entries of others, and lists only once.
func TestStartRemovesStaleMappingsOnFakeIGD(t *testing.T) {
	m := testMapper()
	stale := igdEntry{23299, 23235, "UDP", "192.168.1.7", m.desc}
	other := igdEntry{23300, 23235, "UDP", "192.168.1.9", "yggtail-a1b2c3-fedcba98"}
	loc, igd := fakeIGD(t, "93.184.216.34", "/ctl", stale, other)
	stubNetwork(t, "127.0.0.1", loc, fakePMP{err: errors.New("no NAT-PMP")})
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	if got := published(m.create(context.Background(), binds)); !slices.Equal(got, []string{"quic://93.184.216.34:23235"}) {
		t.Fatalf("published %v", got)
	}
	_, entries := igd.snapshot()
	want := []igdEntry{other, {23235, 23235, "UDP", "127.0.0.1", m.desc}}
	if !slices.Equal(entries, want) || !m.swept {
		t.Fatalf("entries %v swept %v, want %v", entries, m.swept, want)
	}
	igd.mu.Lock()
	listings := igd.listings
	igd.mu.Unlock()
	m.create(context.Background(), binds)
	igd.mu.Lock()
	defer igd.mu.Unlock()
	if igd.listings != listings {
		t.Fatalf("listed again: %d -> %d", listings, igd.listings)
	}
}
