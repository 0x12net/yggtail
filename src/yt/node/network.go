package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"golang.org/x/sys/unix"
)

func peerAllowed(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	// Link-local is forbidden: core lets only interface-bound dials (multicast
	// beacons) reach it.
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && !overlay.Contains(a)
}

func listenerURIs(entries []string, defaultPort int) []string {
	if len(entries) == 0 {
		entries = []string{"::"}
	}
	var result []string
	for _, entry := range entries {
		if strings.Contains(entry, "://") {
			result = append(result, entry)
			continue
		}
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			host = entry
			port = strconv.Itoa(defaultPort)
		}
		hp := net.JoinHostPort(host, port)
		result = append(result, "quic://"+hp, "tls://"+hp)
	}
	return result
}

func hintURI(raw string) (*url.URL, error) {
	if err := invite.ValidateURI(raw); err != nil {
		return nil, err
	}
	return url.Parse(raw)
}

// hostRouting is the netlink surface of the mesh route; tests replace it.
type hostRouting interface {
	RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error)
	RouteReplace(*netlink.Route) error
	RouteDel(*netlink.Route) error
	RuleListFiltered(family int, filter *netlink.Rule, mask uint64) ([]netlink.Rule, error)
	RuleAdd(*netlink.Rule) error
	RuleDel(*netlink.Rule) error
}

var routing hostRouting = &netlink.Handle{}

const (
	// meshRulePriority puts the rule `to fd<id>::/32` after the local table
	// (0) and ahead of every common policy rule and main (32766). Instances
	// share it: their prefixes are disjoint.
	meshRulePriority = 1000
	// meshTableBase is 'y' in the top byte; the network id fills the low
	// three bytes, so each instance has a table of its own and none falls on
	// a reserved one (0, 253-255).
	meshTableBase = 0x79 << 24
	// The tun route wins over the unreachable route that holds the prefix
	// while tun is down.
	meshTunMetric         = 1024
	meshUnreachableMetric = 0xffff
)

// meshTable is the routing table of network raw.
func meshTable(raw [3]byte) int {
	return meshTableBase | int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2])
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), 128)}
}

// meshPrefixes returns the network prefix and the node subnet.
func (n *runtimeNode) meshPrefixes() (mesh, subnet netip.Prefix) {
	mesh, _ = manifest.NetworkPrefix(n.id)
	key, _ := hex.DecodeString(n.self)
	subnet, _ = manifest.NodeSubnet(n.id, key)
	return mesh, subnet
}

// routedSubnet is the node subnet when the node routes it to a LAN
// (subnet.interfaces), else the zero prefix: then the instance table keeps
// the subnet on tun like the rest of the network prefix.
func (n *runtimeNode) routedSubnet() netip.Prefix {
	if len(n.cfg.Subnet.Interfaces) == 0 {
		return netip.Prefix{}
	}
	_, subnet := n.meshPrefixes()
	return subnet
}

// meshConflicts lists the routes of main inside the network prefix that do
// not belong to the node: not on tun (index tunIndex) and not inside the
// routed node subnet (zero when not routed), which on a subnet router lives
// on the LAN side. Broader routes such as fd00::/8 are not a conflict.
func meshConflicts(routes []netlink.Route, mesh, subnet netip.Prefix, tunIndex int) []string {
	var out []string
	for _, r := range routes {
		if r.Dst == nil || tunIndex != 0 && r.LinkIndex == tunIndex {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		a, ok := netip.AddrFromSlice(r.Dst.IP)
		if !ok || bits < mesh.Bits() || !mesh.Contains(a) || subnet.IsValid() && bits >= subnet.Bits() && subnet.Contains(a) {
			continue
		}
		out = append(out, fmt.Sprintf("%s on interface %d", netip.PrefixFrom(a, bits), r.LinkIndex))
	}
	return out
}

// routeConflicts lists the routes of main that would take a part of the
// network prefix off tun; inSubnet reports that one of them lies inside the
// node subnet, which the node does not route (subnet.interfaces is empty).
func (n *runtimeNode) routeConflicts(tunIndex int) (conflicts []string, inSubnet bool, err error) {
	routes, err := routing.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, false, err
	}
	mesh, subnet := n.meshPrefixes()
	routed := n.routedSubnet()
	conflicts = meshConflicts(routes, mesh, routed, tunIndex)
	inSubnet = !routed.IsValid() && len(meshConflicts(routes, subnet, netip.Prefix{}, tunIndex)) > 0
	return conflicts, inSubnet, nil
}

// Reject another interface's mesh route before changing host network state.
func (n *runtimeNode) checkRoute() error {
	conflicts, inSubnet, err := n.routeConflicts(0)
	if err != nil {
		return err
	}
	if len(conflicts) > 0 {
		mesh, _ := n.meshPrefixes()
		hint := ""
		if inSubnet {
			hint = "; set subnet.interfaces to route the node subnet to a LAN"
		}
		return fmt.Errorf("network route %s already exists: %s%s", mesh, strings.Join(conflicts, ", "), hint)
	}
	return nil
}

// routeCheckInterval spaces the repeated checkRoute of a running node.
const routeCheckInterval = 10 * time.Second

// watchRoutes restores the mesh routing and repeats checkRoute while the
// node runs: the mesh rule keeps a conflicting route from moving mesh
// traffic, so it is only logged, once per change of the conflicting set.
func (n *runtimeNode) watchRoutes(now time.Time) {
	if now.Before(n.nextRouteCheck) {
		return
	}
	n.nextRouteCheck = now.Add(routeCheckInterval)
	var errs []error
	if err := n.restoreMeshRouting(); err != nil {
		errs = append(errs, err)
	}
	index := 0
	if link, err := linkByName(n.tunName()); err == nil {
		index = link.Attrs().Index
	}
	if conflicts, _, err := n.routeConflicts(index); err != nil {
		errs = append(errs, fmt.Errorf("list main: %w", err))
	} else {
		text := strings.Join(conflicts, ", ")
		if text != n.routeWarning && text != "" {
			mesh, _ := n.meshPrefixes()
			n.log.Warnf("Routes inside the network prefix %s on another interface (ignored, mesh traffic stays on tun): %s", mesh, text)
		}
		n.routeWarning = text
	}
	n.reportRouteError(errors.Join(errs...))
}

// reportRouteError logs a failure of the running route check once per
// change of its text, and one line when the check works again, so a
// lasting failure does not repeat every 10 s.
func (n *runtimeNode) reportRouteError(err error) {
	text := ""
	if err != nil {
		text = strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	switch {
	case text != "" && text != n.routeError:
		n.log.Warnln("Checking mesh routing:", text)
	case text == "" && n.routeError != "":
		n.log.Infoln("Checking mesh routing works again")
	}
	n.routeError = text
}

// meshRule is the rule that selects the instance table for the network
// prefix.
func (n *runtimeNode) meshRule() *netlink.Rule {
	mesh, _ := n.meshPrefixes()
	rule := netlink.NewRule()
	rule.Family, rule.Dst, rule.Table, rule.Priority = netlink.FAMILY_V6, ipNet(mesh), meshTable(n.raw), meshRulePriority
	return rule
}

// meshStatic returns the routes the instance table holds whatever the state
// of tun: the prefix unreachable below the tun route, and, on a subnet
// router, the node subnet thrown back to main (its LAN side).
func (n *runtimeNode) meshStatic() []netlink.Route {
	mesh, _ := n.meshPrefixes()
	table := meshTable(n.raw)
	routes := []netlink.Route{{Dst: ipNet(mesh), Table: table, Type: unix.RTN_UNREACHABLE, Priority: meshUnreachableMetric}}
	if subnet := n.routedSubnet(); subnet.IsValid() {
		routes = append(routes, netlink.Route{Dst: ipNet(subnet), Table: table, Type: unix.RTN_THROW})
	}
	return routes
}

// installMeshRouting pins the network prefix to tun in a table of the
// instance behind an `ip -6 rule to fd<id>::/32` ahead of main: a more
// specific route in main (a Router Advertisement, a manual route) does not
// move mesh traffic. The table holds the routes of meshStatic and, while
// tun is up, the tun route. Rules and routes a crashed run left are
// replaced.
func (n *runtimeNode) installMeshRouting() error {
	if err := n.removeMeshRouting(); err != nil {
		return err
	}
	var steps []func() error
	for _, r := range n.meshStatic() {
		steps = append(steps, func() error { return routing.RouteReplace(&r) })
	}
	steps = append(steps, func() error { return routing.RuleAdd(n.meshRule()) })
	for _, step := range steps {
		if err := step(); err != nil {
			_ = n.removeMeshRouting()
			return fmt.Errorf("install mesh route table %d: %w", meshTable(n.raw), err)
		}
	}
	return nil
}

// addTunRoute routes the network prefix to tun in the instance table and
// remembers the route for restoreMeshRouting; it runs on the service
// worker, or before it starts.
func (n *runtimeNode) addTunRoute(index int, self net.IP) error {
	mesh, _ := n.meshPrefixes()
	r := &netlink.Route{LinkIndex: index, Dst: ipNet(mesh), Src: self, Table: meshTable(n.raw), Priority: meshTunMetric}
	if err := routing.RouteReplace(r); err != nil {
		return err
	}
	n.tunRoute = r
	return nil
}

// sameMeshRoute reports whether the listed route a is the wanted route w.
func sameMeshRoute(a, w netlink.Route) bool {
	kind := func(t int) int {
		if t == 0 {
			return unix.RTN_UNICAST
		}
		return t
	}
	return a.Dst != nil && a.Dst.String() == w.Dst.String() && kind(a.Type) == kind(w.Type) && (kind(w.Type) != unix.RTN_UNICAST || a.LinkIndex == w.LinkIndex)
}

// restoreMeshRouting puts back the rule and the routes of the instance
// table that another program deleted (systemd-networkd removes foreign
// rules by default, also on `networkctl reload`), each with a warning, and
// returns what it could not list or put back. It runs on the service
// worker, which owns tun and tunRoute.
func (n *runtimeNode) restoreMeshRouting() error {
	table := meshTable(n.raw)
	want := n.meshStatic()
	if n.device.Load() != nil && n.tunRoute != nil {
		want = append(want, *n.tunRoute)
	}
	routes, err := routing.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list table %d: %w", table, err)
	}
	var errs []error
	for _, w := range want {
		if slices.ContainsFunc(routes, func(r netlink.Route) bool { return sameMeshRoute(r, w) }) {
			continue
		}
		if err := routing.RouteReplace(&w); err != nil {
			errs = append(errs, fmt.Errorf("restore route %s in table %d: %w", w.Dst, table, err))
			continue
		}
		n.log.Warnf("Restored mesh route %s in table %d, which another program had deleted", w.Dst, table)
	}
	rules, err := routing.RuleListFiltered(netlink.FAMILY_V6, &netlink.Rule{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("list rules: %w", err))...)
	}
	rule := n.meshRule()
	if slices.ContainsFunc(rules, func(r netlink.Rule) bool {
		return r.Table == table && r.Priority == rule.Priority && r.Dst != nil && r.Dst.String() == rule.Dst.String()
	}) {
		return errors.Join(errs...)
	}
	if err := routing.RuleAdd(rule); err != nil {
		return errors.Join(append(errs, fmt.Errorf("restore the rule to %s: %w", rule.Dst, err))...)
	}
	n.log.Warnf("Restored the mesh rule to %s lookup %d, which another program had deleted", rule.Dst, table)
	return errors.Join(errs...)
}

// removeMeshRouting deletes every rule into the instance table and every
// route of that table; a rule of the user for the same prefix stays.
func (n *runtimeNode) removeMeshRouting() error {
	table := meshTable(n.raw)
	rules, err := routing.RuleListFiltered(netlink.FAMILY_V6, &netlink.Rule{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	var errs []error
	for _, r := range rules {
		if r.Table != table {
			continue
		}
		del := netlink.NewRule()
		del.Family, del.Priority, del.Table, del.Dst = netlink.FAMILY_V6, r.Priority, r.Table, r.Dst
		if err := routing.RuleDel(del); err != nil {
			errs = append(errs, fmt.Errorf("delete rule %s: %w", r, err))
		}
	}
	routes, err := routing.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("list table %d: %w", table, err))...)
	}
	for _, r := range routes {
		if err := routing.RouteDel(&r); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", r.Dst, err))
		}
	}
	return errors.Join(errs...)
}
func (n *runtimeNode) startTun(policy *acl.Policy) error {
	name := n.tunName()
	dev := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
	if err := netlink.LinkAdd(dev); err != nil {
		return fmt.Errorf("create tun %s: %w", name, err)
	}
	f := dev.Fds[0]
	if err := n.tunCreated(dev.Name, policy); err != nil {
		f.Close()
		return fmt.Errorf("filter tun %s: %w", dev.Name, err)
	}
	mtu := min(n.cfg.Tun.MTU, int(n.rwc.MaxMTU()))
	// The point-to-point TUN has no link-layer neighbors for DAD. DNS binds
	// this manifest-derived address immediately after creation or recovery.
	addr := &netlink.Addr{Flags: unix.IFA_F_NODAD, IPNet: &net.IPNet{IP: n.core.Address(), Mask: net.CIDRMask(address.PrefixLength(), 128)}}
	for _, setup := range []func() error{func() error { return netlink.LinkSetMTU(dev, mtu) }, func() error { return netlink.AddrAdd(dev, addr) }, func() error { return netlink.LinkSetUp(dev) }} {
		if err := setup(); err != nil {
			f.Close()
			return err
		}
	}
	// The instance table carries the mesh route (section 15 item 182).
	index := dev.Attrs().Index
	if index == 0 {
		link, err := netlink.LinkByName(dev.Name)
		if err != nil {
			f.Close()
			return err
		}
		index = link.Attrs().Index
	}
	if err := n.addTunRoute(index, n.core.Address()); err != nil {
		f.Close()
		return fmt.Errorf("route the network prefix to tun %s: %w", dev.Name, err)
	}
	n.rwc.SetMTU(uint64(mtu))
	d := &tunDevice{f}
	n.device.Store(d)
	go n.readTun(d)
	return nil
}

// tunDevice is the open tun file. Its pointer identifies one device: a
// reader or writer that fails acts only while it is still the current one.
type tunDevice struct{ io.ReadWriteCloser }

// maxTunWriteFailures consecutive write errors mark the device as dead even
// when each error alone could be one of a single packet.
const maxTunWriteFailures = 64

// deadTun reports whether a write error means the device itself is gone (the
// interface was deleted or the file closed), not a refused packet.
func deadTun(err error) bool {
	for _, e := range []error{unix.EBADFD, unix.EBADF, unix.ENODEV, unix.ENXIO, unix.EIO, os.ErrClosed} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// readTun copies packets from d into the overlay until d fails or is stopped.
func (n *runtimeNode) readTun(d *tunDevice) {
	p := make([]byte, 65535)
	for {
		count, err := d.Read(p)
		if err != nil {
			n.tunFailed(d, fmt.Errorf("read: %w", err))
			return
		}
		n.packets.forward(func() {
			if n.device.Load() == d {
				_, _ = n.rwc.Write(p[:count])
			}
		})
	}
}

// tunWriter writes overlay packets to the current device and counts the
// consecutive failures of that device.
type tunWriter struct {
	dev      *tunDevice
	failures int
}

func (n *runtimeNode) writeTun(w *tunWriter, p []byte) {
	var failed error
	var dead *tunDevice
	n.packets.forward(func() {
		d := n.device.Load()
		if d == nil {
			return
		}
		if d != w.dev {
			w.dev, w.failures = d, 0
		}
		if _, err := d.Write(p); err != nil {
			w.failures++
			if deadTun(err) || w.failures >= maxTunWriteFailures {
				dead, failed = d, err
			}
			return
		}
		w.failures = 0
	})
	// Outside the packet gate: the worker closes it for policy changes.
	if dead != nil {
		n.tunFailed(dead, fmt.Errorf("write: %w", failed))
	}
}

// tunFailed closes a device that failed while still current and hands the
// failure to the service worker, which closes DNS (it listens on the tun
// address), records tun_error and rebuilds tun with its one-minute retry. A
// device closed on purpose is no longer current. It takes no lock.
func (n *runtimeNode) tunFailed(d *tunDevice, err error) {
	if !n.device.CompareAndSwap(d, nil) {
		return
	}
	_ = d.Close()
	n.tunFault.Store(&err)
	n.wakeServices()
}

// stopTun closes the current device; n.svcMu is held.
func (n *runtimeNode) stopTun() {
	if d := n.device.Swap(nil); d != nil {
		_ = d.Close()
	}
}
