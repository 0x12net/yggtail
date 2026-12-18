package natt

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/huin/goupnp/soap"
)

type busyRouter struct {
	igdService
	permanentOnly bool // answer UPnP error 725 to a non-zero lease
	before        uint16
	attempts      []uint16
	lease         uint32
	desc          string
	any           uint16
}

func (r *busyRouter) AddPortMappingCtx(_ context.Context, _ string, port uint16, _ string, _ uint16, _ string, _ bool, desc string, lease uint32) error {
	r.attempts = append(r.attempts, port)
	r.desc = desc
	r.lease = lease
	if r.permanentOnly && lease != 0 {
		return fault(725)
	}
	if port < r.before {
		return fault(718)
	}
	return nil
}
func (r *busyRouter) AddAnyPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) (uint16, error) {
	if r.any == 0 {
		return 0, errors.New("not available")
	}
	return r.any, nil
}
func TestIGDPortConflicts(t *testing.T) {
	b := binding{protocol: "UDP", port: 23235}
	local := netip.MustParseAddr("192.168.1.12")
	for _, r := range []*busyRouter{{before: 23235}, {before: 23237}, {before: 23245, any: 49000}} {
		got, permanent, err := addIGD(context.Background(), r, "yggtail-a1b2c3", b, local)
		if err != nil || permanent {
			t.Fatal(err)
		}
		want := r.before
		if r.any != 0 {
			want = r.any
		}
		if got != want || r.lease != 3600 || r.desc != "yggtail-a1b2c3" {
			t.Fatal(got, r)
		}
		for i, port := range r.attempts {
			if port != 23235+uint16(i) || i >= 10 {
				t.Fatal(r.attempts)
			}
		}
	}
}
func TestPublicMappingsUseOnlyIPv4CapableTransportListeners(t *testing.T) {
	entries := []string{"tls://[::]:23235", "tls://[::]:23235", "quic://192.168.1.10:29000", "tls://127.0.0.1:1234", "quic://[2001:db8::1]:5000", "ws://192.168.1.10:80"}
	want := []binding{{"TCP", netip.IPv6Unspecified(), 23235}, {"UDP", netip.MustParseAddr("192.168.1.10"), 29000}}
	if got := parseBindings(entries); !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestIGDPermanentLeaseFallback(t *testing.T) {
	r := &busyRouter{permanentOnly: true, before: 23236}
	got, permanent, err := addIGD(context.Background(), r, "a1b2c3", binding{protocol: "UDP", port: 23235}, netip.MustParseAddr("192.168.1.12"))
	if err != nil || got != 23236 || !permanent || r.lease != 0 {
		t.Fatal(got, permanent, err, r.attempts)
	}
	if !slices.Equal(r.attempts, []uint16{23235, 23235, 23236}) {
		t.Fatal(r.attempts)
	}
}

// flakyRouter answers GetExternalIPAddress and fails AddPortMapping with err.
type flakyRouter struct {
	igdService
	err error
}

func (r flakyRouter) GetExternalIPAddressCtx(context.Context) (string, error) {
	return "93.184.216.34", nil
}
func (r flakyRouter) AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error {
	return r.err
}
func (r flakyRouter) GetGenericPortMappingEntryCtx(context.Context, uint16) (string, uint16, string, uint16, string, bool, string, uint32, error) {
	return "", 0, "", 0, "", false, "", 0, fault(713)
}

func fault(code int) error {
	var f soap.SOAPFaultError
	f.Detail.UPnPError.Errorcode = code
	return &f
}

func TestIGDFailureTellsRefusalFromSilence(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	var fault soap.SOAPFaultError
	fault.Detail.UPnPError.Errorcode = 501
	for _, c := range []struct {
		name   string
		err    error
		unsure bool
	}{
		{"refused", &fault, false},
		{"no answer", context.DeadlineExceeded, true},
	} {
		a := newAttempt()
		(&mapper{desc: "yggtail-a1b2c3"}).mapIGD(context.Background(), flakyRouter{err: c.err}, "gw", netip.MustParseAddr("192.168.1.12"), []binding{b}, a)
		if len(a.leases) != 0 || a.unsure[b] != c.unsure {
			t.Errorf("%s: leases %v unsure %v", c.name, a.leases, a.unsure)
		}
	}
}

// fakeRefresh replays attempts and records removals.
type fakeRefresh struct {
	mu       sync.Mutex
	attempts []func() attempt
	calls    int
	removed  []string
	called   chan int
}

func (f *fakeRefresh) refresh(*mapper, context.Context, []binding) attempt {
	f.mu.Lock()
	i := f.calls
	f.calls++
	next := f.attempts[min(i, len(f.attempts)-1)]
	f.mu.Unlock()
	f.called <- i
	return next()
}

func (f *fakeRefresh) lease(b binding, port uint16, expires time.Time) map[leaseID]lease {
	ep := endpoint(netip.MustParseAddr("93.184.216.34"), port, b.protocol)
	return map[leaseID]lease{{"gw", b.protocol, port}: {b, ep, expires, false, func(context.Context) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.removed = append(f.removed, ep)
		return nil
	}}}
}

func startFake(t *testing.T, f *fakeRefresh, every, first, most time.Duration) (*Mappings, chan []string) {
	t.Helper()
	refresh, oldEvery, oldFirst, oldMax := refreshMappings, refreshEvery, retryFirst, retryMax
	t.Cleanup(func() { refreshMappings, refreshEvery, retryFirst, retryMax = refresh, oldEvery, oldFirst, oldMax })
	refreshMappings, refreshEvery, retryFirst, retryMax = f.refresh, every, first, most
	changes := make(chan []string, 64)
	m := StartMappings(context.Background(), "a1b2c3", "0123456789abcdef", []string{"quic://0.0.0.0:23235"}, func(a []string) { changes <- a })
	return m, changes
}

func next[T any](t *testing.T, c chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
		panic("unreachable")
	}
}

// A refresh the gateway did not answer keeps the live lease and its endpoint,
// and is retried soon instead of in 20 minutes (R-07).
func TestFailedRefreshKeepsLeases(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{called: make(chan int, 16)}
	live := time.Now().Add(time.Hour)
	missed := func() attempt { a := newAttempt(); a.failAll([]binding{b}); return a }
	f.attempts = []func() attempt{
		func() attempt { a := newAttempt(); a.leases = f.lease(b, 23235, live); return a },
		missed,
		missed,
		func() attempt { return newAttempt() }, // the gateway answered: the mapping is gone
	}
	m, changes := startFake(t, f, 20*time.Millisecond, 10*time.Millisecond, time.Minute)
	want := []string{"quic://93.184.216.34:23235"}
	for i := range 3 {
		next(t, f.called)
		if got := next(t, changes); !slices.Equal(got, want) {
			t.Fatalf("refresh %d: endpoints %v, want %v", i, got, want)
		}
	}
	next(t, f.called)
	if got := next(t, changes); len(got) != 0 {
		t.Fatalf("refused lease still advertised: %v", got)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.removed, want) {
		t.Fatalf("removed %v", f.removed)
	}
}

func TestStartFailureRetriedEarly(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{called: make(chan int, 16)}
	f.attempts = []func() attempt{
		func() attempt { a := newAttempt(); a.failAll([]binding{b}); return a },
		func() attempt { a := newAttempt(); a.leases = f.lease(b, 23235, time.Now().Add(time.Hour)); return a },
	}
	m, changes := startFake(t, f, time.Hour, 10*time.Millisecond, time.Minute)
	defer m.Close()
	next(t, f.called)
	if got := next(t, changes); len(got) != 0 {
		t.Fatal(got)
	}
	next(t, f.called) // well before refreshEvery (1 h)
	if got := next(t, changes); !slices.Equal(got, []string{"quic://93.184.216.34:23235"}) {
		t.Fatal(got)
	}
}

func TestMergeDropsExpiredLeases(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{}
	now := time.Now()
	active := f.lease(b, 23235, now.Add(-time.Second))
	missed := newAttempt()
	missed.failAll([]binding{b})
	if got := merge(context.Background(), active, missed, now); len(got) != 0 || len(f.removed) != 0 {
		t.Fatalf("expired lease kept: %v, removed %v", got, f.removed)
	}
	for k, l := range f.lease(b, 23235, now.Add(-time.Second)) {
		l.permanent = true
		active = map[leaseID]lease{k: l}
	}
	got := merge(context.Background(), active, missed, now)
	if len(got) != 1 {
		t.Fatalf("permanent lease forgotten before removal: %v", got)
	}
	for _, l := range got {
		if l.endpoint != "" {
			t.Fatal("expired permanent lease still advertised")
		}
	}
}

// A lease kept through refreshes the gateway did not answer stops being
// advertised when it expires, long before the next retry.
func TestKeptLeaseWithdrawnAtExpiry(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{called: make(chan int, 16)}
	expires := time.Now().Add(300 * time.Millisecond)
	f.attempts = []func() attempt{
		func() attempt { a := newAttempt(); a.leases = f.lease(b, 23235, expires); return a },
		func() attempt { a := newAttempt(); a.failAll([]binding{b}); return a },
	}
	m, changes := startFake(t, f, time.Hour, time.Hour, time.Hour)
	defer m.Close()
	next(t, f.called)
	if got := next(t, changes); len(got) != 1 {
		t.Fatalf("lease not advertised: %v", got)
	}
	got := next(t, changes)
	if len(got) != 0 {
		t.Fatalf("expired lease still advertised: %v", got)
	}
	if late := time.Since(expires); late > 2*time.Second {
		t.Fatalf("withdrawn %v after expiry", late)
	}
}

// Without UPnP or NAT-PMP on the gateway, and no lease held, the short retry
// ends once the backoff reaches its maximum; then the node searches only at
// the normal refresh interval.
func TestNoGatewayBacksOffToRefreshInterval(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{called: make(chan int, 64)}
	f.attempts = []func() attempt{func() attempt { a := newAttempt(); a.failAll([]binding{b}); return a }}
	m, _ := startFake(t, f, time.Hour, 10*time.Millisecond, 40*time.Millisecond)
	defer m.Close()
	// Attempts at 0, +10, +20 and +40 ms; then the next one is an hour away.
	for range 4 {
		next(t, f.called)
	}
	select {
	case i := <-f.called:
		t.Fatalf("attempt %d after the backoff reached its maximum", i)
	case <-time.After(500 * time.Millisecond):
	}
}

// While a lease that may still be live is held, the short retry continues at
// its maximum.
func TestHeldLeaseKeepsShortRetry(t *testing.T) {
	b := binding{"UDP", netip.IPv4Unspecified(), 23235}
	f := &fakeRefresh{called: make(chan int, 64)}
	missed := func() attempt { a := newAttempt(); a.failAll([]binding{b}); return a }
	f.attempts = []func() attempt{
		func() attempt { a := missed(); a.leases = f.lease(b, 23235, time.Now().Add(time.Hour)); return a },
		missed,
	}
	m, _ := startFake(t, f, time.Hour, 10*time.Millisecond, 40*time.Millisecond)
	defer m.Close()
	for range 8 {
		next(t, f.called)
	}
}

// tableRouter keeps IGD port mapping entries.
type tableRouter struct {
	igdService
	entries []igdEntry
	listed  int
	deleted []igdEntry
	endless bool // never answers 713
}

type igdEntry struct {
	port, internal   uint16
	protocol, client string
	desc             string
}

func (r *tableRouter) GetGenericPortMappingEntryCtx(_ context.Context, i uint16) (string, uint16, string, uint16, string, bool, string, uint32, error) {
	r.listed++
	if r.endless {
		return "", 40000 + i, "UDP", 23235, "192.168.1.12", true, "other", 0, nil
	}
	if int(i) >= len(r.entries) {
		return "", 0, "", 0, "", false, "", 0, fault(713)
	}
	e := r.entries[i]
	return "", e.port, e.protocol, e.internal, e.client, true, e.desc, 0, nil
}

func (r *tableRouter) DeletePortMappingCtx(_ context.Context, _ string, port uint16, protocol string) error {
	for i, e := range r.entries {
		if e.port == port && strings.EqualFold(e.protocol, protocol) {
			r.deleted = append(r.deleted, e)
			r.entries = slices.Delete(r.entries, i, i+1)
			return nil
		}
	}
	return fault(714)
}

// At first contact the node removes its own stale entries (an earlier LAN
// address, a dropped listener) and keeps the ones it just created as well as
// entries of other members and other programs.
func TestSweepRemovesOwnStaleEntries(t *testing.T) {
	m := &mapper{desc: Description("a1b2c3", "0123456789abcdef")}
	r := &tableRouter{entries: []igdEntry{
		{23235, 23235, "UDP", "192.168.1.12", m.desc},                   // just renewed
		{23236, 23235, "UDP", "192.168.1.7", m.desc},                    // old LAN address
		{23300, 23300, "tcp", "192.168.1.12", m.desc},                   // dropped listener
		{23237, 23235, "UDP", "192.168.1.9", "yggtail-a1b2c3-fedcba98"}, // another member
		{8080, 8080, "TCP", "192.168.1.3", "game console"},              // another program
		{23238, 23235, "UDP", "192.168.1.12", "yggtail-a1b2c3"},         // not our exact description
	}}
	a := newAttempt()
	a.leases[leaseID{"gw", "UDP", 23235}] = lease{}
	if !m.sweep(context.Background(), r, "gw", a) {
		t.Fatal("listing answered but not reported")
	}
	if len(r.deleted) != 2 || r.deleted[0].port != 23236 || r.deleted[1].port != 23300 {
		t.Fatalf("deleted %v", r.deleted)
	}
	if len(r.entries) != 4 {
		t.Fatalf("left %v", r.entries)
	}
}

func TestSweepIsBounded(t *testing.T) {
	m := &mapper{desc: Description("a1b2c3", "0123456789abcdef")}
	r := &tableRouter{endless: true}
	m.sweep(context.Background(), r, "gw", newAttempt())
	if r.listed != sweepLimit {
		t.Fatalf("listed %d entries, want %d", r.listed, sweepLimit)
	}
}

func TestDescriptionNamesTheNode(t *testing.T) {
	if got := Description("a1b2c3", "0123456789abcdef"); got != "yggtail-a1b2c3-01234567" {
		t.Fatal(got)
	}
}
