package natt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/huin/goupnp/soap"
	natpmp "github.com/jackpal/go-nat-pmp"
	"github.com/vishvananda/netlink"
)

const (
	mappingLease = time.Hour
	soapTimeout  = 6 * time.Second // per SOAP call and per description fetch
)

// Refresh timing; tests shorten it.
var (
	refreshEvery = 20 * time.Minute
	retryFirst   = 30 * time.Second // after a refresh the gateway did not answer
	retryMax     = 5 * time.Minute
	sweepTimeout = 10 * time.Second // listing and removing stale IGD entries
)

// sweepLimit caps the IGD port mapping entries read when looking for stale
// mappings of an earlier run.
const sweepLimit = 256

type Mappings struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}
type binding struct {
	protocol string
	host     netip.Addr
	port     uint16
}
type leaseID struct {
	gateway, protocol string
	port              uint16
}
type lease struct {
	bind      binding
	endpoint  string
	expires   time.Time // the router drops it by then unless renewed
	permanent bool      // lease time 0 (UPnP error 725): it must be removed
	remove    func(context.Context) error
}

// attempt is the outcome of one refresh. A binding in unsure got no answer
// (discovery missed the gateway, a timeout, a transport error): its old lease
// may still be live. A binding the gateway refused, or that maps to an
// unusable address, is not in unsure.
type attempt struct {
	leases map[leaseID]lease
	unsure map[binding]bool
}

func newAttempt() attempt {
	return attempt{map[leaseID]lease{}, map[binding]bool{}}
}
func (a attempt) failAll(binds []binding) {
	for _, b := range binds {
		a.unsure[b] = true
	}
}

// mapper is the state of one node's mappings across refreshes.
type mapper struct {
	desc  string   // the description of our IGD entries, from [Description]
	swept bool     // stale IGD entries of an earlier run have been looked for
	known *url.URL // the Location that last gave a usable WAN service, tried first
}

// refreshMappings is replaced by tests of the refresh loop.
var refreshMappings = (*mapper).create

// Description is the IGD port mapping description of one node in network id:
// it names the node (key prefix), so the node can find and remove its own
// stale entries without touching those of another member on the same LAN.
func Description(id, nodeKey string) string {
	return "yggtail-" + id + "-" + nodeKey[:min(8, len(nodeKey))]
}

// StartMappings maps the listeners on the router until ctx ends or Close.
// changed gets the external endpoints after every refresh and when a kept
// lease expires.
func StartMappings(ctx context.Context, id, nodeKey string, listeners []string, changed func([]string)) *Mappings {
	ctx, cancel := context.WithCancel(ctx)
	m := &Mappings{cancel: cancel, done: make(chan struct{})}
	binds := parseBindings(listeners)
	state := &mapper{desc: Description(id, nodeKey)}
	publish := func(active map[leaseID]lease) {
		var endpoints []string
		for _, l := range active {
			if l.endpoint != "" {
				endpoints = append(endpoints, l.endpoint)
			}
		}
		slices.Sort(endpoints)
		if ctx.Err() == nil && changed != nil {
			changed(slices.Compact(endpoints))
		}
	}
	go func() {
		defer close(m.done)
		active := map[leaseID]lease{}
		retry := time.Duration(0)
		for {
			got := refreshMappings(state, ctx, binds)
			active = merge(ctx, active, got, time.Now())
			publish(active)
			wait, held := refreshEvery, false
			for _, l := range active {
				held = held || got.unsure[l.bind]
			}
			switch {
			case len(got.unsure) == 0:
				retry = 0
			case held || retry < retryMax:
				// A missed answer is retried soon while a lease that may still
				// be live is held, and during the first attempts after start.
				retry = min(retryMax, max(retryFirst, 2*retry))
				wait = retry
			}
			// A kept lease stops being advertised when it runs out, not at
			// the next refresh.
			if e, ok := earliestExpiry(active); ok {
				wait = min(wait, time.Until(e))
			}
			timer := time.NewTimer(max(wait, 0))
			select {
			case <-ctx.Done():
				timer.Stop()
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				for _, l := range active {
					m.err = errors.Join(m.err, l.remove(cleanup))
				}
				stop()
				return
			case <-timer.C:
			}
			if withdrawExpired(active, time.Now()) {
				publish(active)
			}
		}
	}()
	return m
}

// earliestExpiry is the first expiry among the advertised leases.
func earliestExpiry(active map[leaseID]lease) (time.Time, bool) {
	var first time.Time
	for _, l := range active {
		if l.endpoint != "" && (first.IsZero() || l.expires.Before(first)) {
			first = l.expires
		}
	}
	return first, !first.IsZero()
}

// withdrawExpired stops advertising leases whose time has run out and reports
// whether any was withdrawn. merge drops or removes them at the next refresh.
func withdrawExpired(active map[leaseID]lease, now time.Time) bool {
	changed := false
	for k, l := range active {
		if l.endpoint != "" && !now.Before(l.expires) {
			l.endpoint = ""
			active[k] = l
			changed = true
		}
	}
	return changed
}
func (m *Mappings) Close() error { m.cancel(); <-m.done; return m.err }

// merge combines the leases of a refresh with the active ones. A lease that
// was not renewed is kept while the gateway did not answer for its binding and
// it has not expired, so a missed refresh does not withdraw a live mapping.
// Otherwise it is removed from the router; if that fails it stops being
// advertised and the removal is retried later.
func merge(ctx context.Context, active map[leaseID]lease, got attempt, now time.Time) map[leaseID]lease {
	next := got.leases
	for k, old := range active {
		if _, renewed := next[k]; renewed {
			continue
		}
		expired := !now.Before(old.expires)
		switch {
		case expired && !old.permanent:
			// The router has dropped it on its own.
		case got.unsure[old.bind]:
			if expired {
				old.endpoint = ""
			}
			next[k] = old
		default:
			cleanup, stop := context.WithTimeout(ctx, 3*time.Second)
			err := old.remove(cleanup)
			stop()
			if err != nil {
				old.endpoint = ""
				next[k] = old
			}
		}
	}
	return next
}

func parseBindings(listeners []string) []binding {
	var result []binding
	for _, raw := range listeners {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "quic" && u.Scheme != "tls") {
			continue
		}
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsUnspecified() && (!addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast()) {
			continue
		}
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			continue
		}
		protocol := "UDP"
		if u.Scheme == "tls" {
			protocol = "TCP"
		}
		b := binding{protocol, addr, uint16(port)}
		if !slices.Contains(result, b) {
			result = append(result, b)
		}
	}
	return result
}

type igdService interface {
	GetExternalIPAddressCtx(context.Context) (string, error)
	AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error
	DeletePortMappingCtx(context.Context, string, uint16, string) error
	GetSpecificPortMappingEntryCtx(context.Context, string, uint16, string) (uint16, string, bool, string, uint32, error)
	GetGenericPortMappingEntryCtx(context.Context, uint16) (string, uint16, string, uint16, string, bool, string, uint32, error)
}
type anyPort interface {
	AddAnyPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) (uint16, error)
}

var errPortsInUse = errors.New("external ports in use")

// upnpFault returns the UPnP error code of a SOAP fault, or 0.
func upnpFault(err error) int {
	var fault *soap.SOAPFaultError
	if errors.As(err, &fault) {
		return fault.Detail.UPnPError.Errorcode
	}
	return 0
}

// refused tells an answer of the gateway from a missing one.
func refused(err error) bool {
	var fault *soap.SOAPFaultError
	return errors.As(err, &fault) || errors.Is(err, errPortsInUse)
}

// addIGD maps one binding and reports the external port and whether the
// mapping is permanent (the router refused a lease time, UPnP error 725).
func addIGD(ctx context.Context, c igdService, desc string, b binding, local netip.Addr) (uint16, bool, error) {
	leaseTime := uint32(mappingLease.Seconds())
	call := func(f func(context.Context) error) error {
		op, cancel := context.WithTimeout(ctx, soapTimeout)
		defer cancel()
		return f(op)
	}
	for n := uint32(b.port); n <= 65535 && n < uint32(b.port)+10; {
		err := call(func(op context.Context) error {
			return c.AddPortMappingCtx(op, "", uint16(n), b.protocol, b.port, local.String(), true, desc, leaseTime)
		})
		switch code := upnpFault(err); {
		case err == nil:
			return uint16(n), leaseTime == 0, nil
		case code == 725 && leaseTime != 0:
			leaseTime = 0 // OnlyPermanentLeasesSupported: retry the same port
		case code == 718:
			n++
		default:
			return 0, false, err
		}
	}
	if v2, ok := c.(anyPort); ok {
		var port uint16
		err := call(func(op context.Context) (err error) {
			port, err = v2.AddAnyPortMappingCtx(op, "", b.port, b.protocol, b.port, local.String(), true, desc, leaseTime)
			return err
		})
		return port, leaseTime == 0, err
	}
	return 0, false, errPortsInUse
}
func endpoint(ip netip.Addr, port uint16, proto string) string {
	scheme := "tls"
	if proto == "UDP" {
		scheme = "quic"
	}
	return scheme + "://" + netip.AddrPortFrom(ip, port).String()
}

// defaultRoute returns the gateway and preferred source of the default IPv4
// route. A route lookup obtains them without transmitting traffic.
var defaultRoute = func() (gw, src netip.Addr, ok bool) {
	routes, err := netlink.RouteGet(net.IPv4(1, 1, 1, 1))
	if err != nil || len(routes) == 0 {
		return
	}
	gw, okGW := netip.AddrFromSlice(routes[0].Gw.To4())
	src, okSrc := netip.AddrFromSlice(routes[0].Src.To4())
	return gw, src, okGW && okSrc
}

type pmpClient interface {
	GetExternalAddress() (*natpmp.GetExternalAddressResult, error)
	AddPortMapping(string, int, int, int) (*natpmp.AddPortMappingResult, error)
}

var newPMP = func(gw, local netip.Addr) pmpClient {
	return natpmp.NewClientWithLocalAndTimeout(gw.AsSlice(), local.AsSlice(), time.Second)
}

// pmpRefused tells a NAT-PMP result code from a missing answer; go-nat-pmp
// does not export typed errors.
func pmpRefused(err error) bool {
	return strings.HasPrefix(err.Error(), "Non-zero result code")
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// public reports whether a router-reported external address is public unicast IPv4.
func public(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func (m *mapper) create(ctx context.Context, binds []binding) attempt {
	a := newAttempt()
	if len(binds) == 0 || ctx.Err() != nil {
		return a
	}
	// Only the default-route gateway may report our external address: any LAN
	// host can answer SSDP and would otherwise get its address published.
	gw, src, ok := defaultRoute()
	if !ok {
		a.failAll(binds)
		return a
	}
	// The Location that worked last time is fetched by unicast first, so
	// spoofed SSDP answers cannot hide a router that was found before. It is
	// kept across a failed fetch (the router may be rebooting) and replaced
	// only by a Location discovery finds usable, or dropped when the device
	// answered but has no usable WAN service.
	if d, ok := knownDevice(ctx, m.known, gw); ok {
		if service, control := igdClient(d); service != nil && atHost(control, gw) {
			m.mapIGD(ctx, service, d.location.Host, src, binds, a)
			return a
		}
		m.known = nil
	}
	for d := range discoverIGD(ctx, gw, src) {
		service, control := igdClient(d)
		if service != nil && atHost(control, gw) {
			m.known = d.location
			m.mapIGD(ctx, service, d.location.Host, src, binds, a)
			return a
		}
	}
	if ctx.Err() == nil {
		mapPMP(ctx, newPMP(gw, src), gw, src, binds, a)
	}
	return a
}
func (m *mapper) mapIGD(ctx context.Context, service igdService, router string, local netip.Addr, binds []binding, a attempt) {
	op, cancel := context.WithTimeout(ctx, soapTimeout)
	ip, err := service.GetExternalIPAddressCtx(op)
	cancel()
	if err != nil {
		if !refused(err) {
			a.failAll(binds)
		}
		return
	}
	external, err := netip.ParseAddr(ip)
	if external = external.Unmap(); err != nil || !public(external) {
		if !m.swept {
			m.swept = m.sweep(ctx, service, router, a)
		}
		return
	}
	for _, b := range binds {
		if !b.host.IsUnspecified() && b.host != local {
			continue
		}
		obtained := time.Now()
		port, permanent, err := addIGD(ctx, service, m.desc, b, local)
		if err != nil || port == 0 {
			if err != nil && !refused(err) {
				a.unsure[b] = true
			}
			continue
		}
		k := leaseID{router, b.protocol, port}
		a.leases[k] = lease{b, endpoint(external, port, b.protocol), obtained.Add(mappingLease), permanent, func(cleanup context.Context) error {
			// Do not delete another owner's mapping if the router reused its external port.
			inner, host, _, desc, _, err := service.GetSpecificPortMappingEntryCtx(cleanup, "", port, b.protocol)
			if err != nil {
				if upnpFault(err) == 714 {
					return nil
				}
				return err
			}
			if inner != b.port || host != local.String() || desc != m.desc {
				return nil
			}
			return service.DeletePortMappingCtx(cleanup, "", port, b.protocol)
		}}
	}
	if !m.swept && len(a.unsure) == 0 {
		m.swept = m.sweep(ctx, service, router, a)
	}
}

// sweep removes the IGD entries that carry this node's description but were
// not just created or renewed: mappings of an earlier run that a crash, a
// timed-out removal at shutdown, or a LAN address or port change left behind
// (a permanent lease never expires). Entries are matched on description and
// protocol, not on the internal client, which differs after an address
// change. It reports whether the gateway answered the listing, so a sweep cut
// short by silence is tried again at the next refresh.
func (m *mapper) sweep(ctx context.Context, service igdService, router string, a attempt) bool {
	ctx, cancel := context.WithTimeout(ctx, sweepTimeout)
	defer cancel()
	type entry struct {
		remote   string
		port     uint16
		protocol string
	}
	var stale []entry
	answered := false
	for i := range sweepLimit {
		op, stop := context.WithTimeout(ctx, soapTimeout)
		remote, port, protocol, _, _, _, desc, _, err := service.GetGenericPortMappingEntryCtx(op, uint16(i))
		stop()
		if err != nil {
			// SpecifiedArrayIndexInvalid (713) ends the list; any fault is an answer.
			answered = answered || refused(err)
			break
		}
		answered = true
		protocol = strings.ToUpper(protocol)
		if desc != m.desc || (protocol != "UDP" && protocol != "TCP") {
			continue
		}
		if _, current := a.leases[leaseID{router, protocol, port}]; !current {
			stale = append(stale, entry{remote, port, protocol})
		}
	}
	// Removal is best effort: indices shift as entries go, so list first.
	for _, e := range stale {
		op, stop := context.WithTimeout(ctx, soapTimeout)
		_ = service.DeletePortMappingCtx(op, e.remote, e.port, e.protocol)
		stop()
	}
	return answered
}

func mapPMP(ctx context.Context, client pmpClient, gw, local netip.Addr, binds []binding, a attempt) {
	ext, err := client.GetExternalAddress()
	if err != nil {
		if !pmpRefused(err) {
			a.failAll(binds)
		}
		return
	}
	external := netip.AddrFrom4(ext.ExternalIPAddress)
	if !public(external) {
		return
	}
	for _, b := range binds {
		if ctx.Err() != nil {
			return
		}
		if !b.host.IsUnspecified() && b.host != local {
			continue
		}
		proto := strings.ToLower(b.protocol)
		obtained := time.Now()
		res, err := client.AddPortMapping(proto, int(b.port), int(b.port), int(mappingLease.Seconds()))
		if err != nil {
			if !pmpRefused(err) {
				a.unsure[b] = true
			}
			continue
		}
		if res.MappedExternalPort == 0 || res.PortMappingLifetimeInSeconds == 0 {
			continue
		}
		k := leaseID{"pmp:" + gw.String(), b.protocol, res.MappedExternalPort}
		expires := obtained.Add(time.Duration(res.PortMappingLifetimeInSeconds) * time.Second)
		a.leases[k] = lease{b, endpoint(external, k.port, b.protocol), expires, false, func(ctx context.Context) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			_, err := client.AddPortMapping(proto, int(b.port), 0, 0)
			if err != nil {
				return fmt.Errorf("delete NAT-PMP mapping: %w", err)
			}
			return nil
		}}
	}
}
