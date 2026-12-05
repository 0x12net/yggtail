// Package natt manages NAT traversal for an instance's transport listeners.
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

	"github.com/huin/goupnp"
	igd "github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
	natpmp "github.com/jackpal/go-nat-pmp"
	"github.com/vishvananda/netlink"
)

const mappingLease = time.Hour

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
	endpoint string
	remove   func(context.Context) error
}

func StartMappings(ctx context.Context, id string, listeners []string, changed func([]string)) *Mappings {
	ctx, cancel := context.WithCancel(ctx)
	m := &Mappings{cancel: cancel, done: make(chan struct{})}
	binds := parseBindings(listeners)
	go func() {
		defer close(m.done)
		active := map[leaseID]lease{}
		tick := time.NewTicker(20 * time.Minute)
		defer tick.Stop()
		for {
			next := createMappings(ctx, id, binds)
			for k, old := range active {
				if _, renewed := next[k]; renewed {
					continue
				}
				cleanup, stop := context.WithTimeout(ctx, 3*time.Second)
				err := old.remove(cleanup)
				stop()
				if err != nil {
					// Retry cleanup on shutdown or next refresh, but stop advertising it.
					old.endpoint = ""
					next[k] = old
				}
			}
			active = next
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
			select {
			case <-ctx.Done():
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				for _, l := range active {
					m.err = errors.Join(m.err, l.remove(cleanup))
				}
				stop()
				return
			case <-tick.C:
			}
		}
	}()
	return m
}
func (m *Mappings) Close() error { m.cancel(); <-m.done; return m.err }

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
}
type anyPort interface {
	AddAnyPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) (uint16, error)
}

func addIGD(ctx context.Context, c igdService, id string, b binding, local netip.Addr) (uint16, error) {
	for n := uint32(b.port); n <= 65535 && n < uint32(b.port)+10; n++ {
		err := c.AddPortMappingCtx(ctx, "", uint16(n), b.protocol, b.port, local.String(), true, "yggtail-"+id, uint32(mappingLease.Seconds()))
		if err == nil {
			return uint16(n), nil
		}
		var fault *soap.SOAPFaultError
		if !errors.As(err, &fault) || fault.Detail.UPnPError.Errorcode != 718 {
			return 0, err
		}
	}
	if v2, ok := c.(anyPort); ok {
		return v2.AddAnyPortMappingCtx(ctx, "", b.port, b.protocol, b.port, local.String(), true, "yggtail-"+id, uint32(mappingLease.Seconds()))
	}
	return 0, errors.New("external ports in use")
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

var discoverIGD = func(ctx context.Context) []goupnp.MaybeRootDevice {
	devices, _ := goupnp.DiscoverDevicesCtx(ctx, "upnp:rootdevice")
	return devices
}

type pmpClient interface {
	GetExternalAddress() (*natpmp.GetExternalAddressResult, error)
	AddPortMapping(string, int, int, int) (*natpmp.AddPortMappingResult, error)
}

var newPMP = func(gw, local netip.Addr) pmpClient {
	return natpmp.NewClientWithLocalAndTimeout(gw.AsSlice(), local.AsSlice(), time.Second)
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
func atHost(u *url.URL, gw netip.Addr) bool {
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Unmap() == gw
}
func igdClient(d goupnp.MaybeRootDevice) (igdService, *url.URL) {
	if v, _ := igd.NewWANIPConnection2ClientsFromRootDevice(d.Root, d.Location); len(v) > 0 {
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	if v, _ := igd.NewWANIPConnection1ClientsFromRootDevice(d.Root, d.Location); len(v) > 0 {
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	if v, _ := igd.NewWANPPPConnection1ClientsFromRootDevice(d.Root, d.Location); len(v) > 0 {
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	return nil, nil
}

func createMappings(ctx context.Context, id string, binds []binding) map[leaseID]lease {
	leases := map[leaseID]lease{}
	if len(binds) == 0 || ctx.Err() != nil {
		return leases
	}
	// Only the default-route gateway may report our external address: any LAN
	// host can answer SSDP and would otherwise get its address published.
	gw, src, ok := defaultRoute()
	if !ok {
		return leases
	}
	discover, stop := context.WithTimeout(ctx, 3*time.Second)
	devices := discoverIGD(discover)
	stop()
	found := false
	for _, d := range devices {
		if d.Err != nil || d.Root == nil || d.Location == nil || !atHost(d.Location, gw) {
			continue
		}
		local, ok := netip.AddrFromSlice(d.LocalAddr)
		if !ok {
			continue
		}
		service, control := igdClient(d)
		if service == nil || !atHost(control, gw) {
			continue
		}
		found = true
		mapIGD(ctx, service, id, d.Location.Host, local.Unmap(), binds, leases)
	}
	if !found && ctx.Err() == nil {
		mapPMP(ctx, newPMP(gw, src), gw, src, binds, leases)
	}
	return leases
}
func mapIGD(ctx context.Context, service igdService, id, router string, local netip.Addr, binds []binding, leases map[leaseID]lease) {
	op, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ip, err := service.GetExternalIPAddressCtx(op)
	if err != nil {
		return
	}
	external, err := netip.ParseAddr(ip)
	if external = external.Unmap(); err != nil || !public(external) {
		return
	}
	for _, b := range binds {
		if !b.host.IsUnspecified() && b.host != local {
			continue
		}
		port, err := addIGD(op, service, id, b, local)
		if err != nil || port == 0 {
			continue
		}
		k := leaseID{router, b.protocol, port}
		leases[k] = lease{endpoint(external, port, b.protocol), func(cleanup context.Context) error {
			// Do not delete another owner's mapping if the router reused its external port.
			inner, host, _, desc, _, err := service.GetSpecificPortMappingEntryCtx(cleanup, "", port, b.protocol)
			if err != nil {
				var fault *soap.SOAPFaultError
				if errors.As(err, &fault) && fault.Detail.UPnPError.Errorcode == 714 {
					return nil
				}
				return err
			}
			if inner != b.port || host != local.String() || desc != "yggtail-"+id {
				return nil
			}
			return service.DeletePortMappingCtx(cleanup, "", port, b.protocol)
		}}
	}
}

func mapPMP(ctx context.Context, client pmpClient, gw, local netip.Addr, binds []binding, leases map[leaseID]lease) {
	ext, err := client.GetExternalAddress()
	if err != nil {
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
		res, err := client.AddPortMapping(proto, int(b.port), int(b.port), int(mappingLease.Seconds()))
		if err != nil || res.MappedExternalPort == 0 || res.PortMappingLifetimeInSeconds == 0 {
			continue
		}
		k := leaseID{"pmp:" + gw.String(), b.protocol, res.MappedExternalPort}
		leases[k] = lease{endpoint(external, k.port, b.protocol), func(ctx context.Context) error {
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
