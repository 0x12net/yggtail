package node

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/sys/unix"
)

// fakeRouting is the kernel's rules and routes for the mesh route tests.
type fakeRouting struct {
	rules   []netlink.Rule
	routes  []netlink.Route
	failAdd error
}

func (f *fakeRouting) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	var out []netlink.Route
	for _, r := range f.routes {
		if mask&netlink.RT_FILTER_TABLE == 0 || r.Table == filter.Table {
			out = append(out, r)
		}
	}
	return out, nil
}

func sameRoute(a, b *netlink.Route) bool {
	return a.Table == b.Table && a.Dst.String() == b.Dst.String() && a.Priority == b.Priority
}

func (f *fakeRouting) RouteReplace(r *netlink.Route) error {
	if err := f.RouteDel(r); err != nil {
		return err
	}
	f.routes = append(f.routes, *r)
	return nil
}

func (f *fakeRouting) RouteDel(r *netlink.Route) error {
	for i := range f.routes {
		if sameRoute(&f.routes[i], r) {
			f.routes = append(f.routes[:i], f.routes[i+1:]...)
			return nil
		}
	}
	return nil
}

func (f *fakeRouting) RuleListFiltered(int, *netlink.Rule, uint64) ([]netlink.Rule, error) {
	return append([]netlink.Rule(nil), f.rules...), nil
}

func (f *fakeRouting) RuleAdd(r *netlink.Rule) error {
	if f.failAdd != nil {
		return f.failAdd
	}
	f.rules = append(f.rules, *r)
	return nil
}

func (f *fakeRouting) RuleDel(r *netlink.Rule) error {
	for i, x := range f.rules {
		if x.Priority == r.Priority && x.Table == r.Table && x.Dst.String() == r.Dst.String() {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return unix.ENOENT
}

// useRouting replaces the kernel routing for one test.
func useRouting(t *testing.T, f *fakeRouting) {
	t.Helper()
	prev := routing
	routing = f
	t.Cleanup(func() { routing = prev })
}

// Unit tests never touch the host's rules and routes.
func TestMain(m *testing.M) {
	routing = &fakeRouting{}
	os.Exit(m.Run())
}

func routeNode() *runtimeNode {
	raw, _ := manifest.RawID("a1b2c3")
	return &runtimeNode{id: "a1b2c3", raw: raw, self: strings.Repeat("ab", 32), log: log.New(io.Discard, "", 0)}
}

func prefixNet(s string) *net.IPNet { return ipNet(netip.MustParsePrefix(s)) }

// The instance table holds the unreachable and the subnet throw route, the
// rule selects it for the network prefix ahead of main, a crashed run's
// leftovers are replaced, and removal leaves the foreign rules and routes,
// also a user's rule for the same prefix.
func TestMeshRouting(t *testing.T) {
	n := routeNode()
	n.cfg.Subnet.Interfaces = []string{"lan0"}
	mesh, subnet := n.meshPrefixes()
	table := meshTable(n.raw)
	if table != 0x79a1b2c3 {
		t.Fatalf("table %#x", table)
	}
	foreignRule := netlink.Rule{Priority: 32766, Table: unix.RT_TABLE_MAIN}
	foreignRoute := netlink.Route{Dst: prefixNet("2001:db8::/64"), Table: unix.RT_TABLE_MAIN, LinkIndex: 2}
	f := &fakeRouting{
		// A crashed run: its rule at an older priority and a tun route.
		// The user's own rule for the prefix into table 77 stays.
		rules:  []netlink.Rule{foreignRule, {Priority: 900, Table: table, Dst: ipNet(mesh)}, {Priority: 5, Dst: ipNet(mesh), Table: 77}},
		routes: []netlink.Route{foreignRoute, {Dst: ipNet(mesh), Table: table, LinkIndex: 9, Priority: meshTunMetric}},
	}
	useRouting(t, f)
	if err := n.installMeshRouting(); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 3 || f.rules[2].Priority != meshRulePriority || f.rules[2].Table != table || f.rules[2].Dst.String() != mesh.String() || f.rules[2].Family != netlink.FAMILY_V6 {
		t.Fatalf("rules %v", f.rules)
	}
	kinds := map[string]int{}
	for _, r := range f.routes {
		if r.Table == table {
			kinds[r.Dst.String()] = r.Type
		}
	}
	if len(kinds) != 2 || kinds[mesh.String()] != unix.RTN_UNREACHABLE || kinds[subnet.String()] != unix.RTN_THROW {
		t.Fatalf("table %v", f.routes)
	}
	if err := n.addTunRoute(7, net.ParseIP("fda1:b2c3::1")); err != nil {
		t.Fatal(err)
	}
	var tun *netlink.Route
	for i, r := range f.routes {
		if r.LinkIndex == 7 {
			tun = &f.routes[i]
		}
	}
	if tun == nil || tun.Table != table || tun.Priority >= meshUnreachableMetric || tun.Dst.String() != mesh.String() || !tun.Src.Equal(net.ParseIP("fda1:b2c3::1")) {
		t.Fatalf("tun route %+v", tun)
	}
	if err := n.removeMeshRouting(); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 2 || f.rules[0].Priority != foreignRule.Priority || f.rules[1].Table != 77 || len(f.routes) != 1 || !sameRoute(&f.routes[0], &foreignRoute) {
		t.Fatalf("left rules %v routes %v", f.rules, f.routes)
	}
}

// A restore that keeps failing is logged once per change of its error, and
// once more when it works again.
func TestMeshRoutingErrorsOnce(t *testing.T) {
	n := routeNode()
	var out bytes.Buffer
	l := log.New(&out, "", 0)
	l.EnableLevel("warn")
	l.EnableLevel("info")
	n.log = l
	t.Cleanup(func(prev func(string) (netlink.Link, error)) func() {
		return func() { linkByName = prev }
	}(linkByName))
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	f := &fakeRouting{}
	useRouting(t, f)
	if err := n.installMeshRouting(); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	tick := func() { now = now.Add(routeCheckInterval); n.watchRoutes(now) }
	count := func(s string) int { return strings.Count(out.String(), s) }
	f.rules, f.failAdd = nil, errors.New("EPERM")
	for range 3 {
		tick()
	}
	if count("Checking mesh routing: ") != 1 || !strings.Contains(out.String(), "EPERM") {
		t.Fatalf("failure logged %d times:\n%s", count("Checking mesh routing: "), out.String())
	}
	f.failAdd = errors.New("EACCES")
	tick()
	if count("Checking mesh routing: ") != 2 {
		t.Fatalf("changed failure not logged:\n%s", out.String())
	}
	f.failAdd = nil
	tick()
	tick()
	if count("Restored the mesh rule") != 1 || count("Checking mesh routing works again") != 1 {
		t.Fatalf("recovery not logged once:\n%s", out.String())
	}
}

// A failed install leaves nothing behind.
func TestMeshRoutingFailure(t *testing.T) {
	n := routeNode()
	f := &fakeRouting{failAdd: errors.New("EPERM")}
	useRouting(t, f)
	if err := n.installMeshRouting(); err == nil || !strings.Contains(err.Error(), "EPERM") {
		t.Fatalf("install: %v", err)
	}
	if len(f.rules) != 0 || len(f.routes) != 0 {
		t.Fatalf("left rules %v routes %v", f.rules, f.routes)
	}
}

// checkRoute refuses a route inside the network prefix on another
// interface but not one inside the routed node subnet, a broader one, or
// one on tun; the running check logs such a route once per change.
func TestMeshRouteConflicts(t *testing.T) {
	n := routeNode()
	mesh, subnet := n.meshPrefixes()
	n.cfg.Subnet.Interfaces = []string{"lan0"}
	member := netip.PrefixFrom(netip.MustParseAddr("fda1:b2c3:1111:2222::"), 64)
	main := func(dst string, link int) netlink.Route {
		return netlink.Route{Dst: prefixNet(dst), LinkIndex: link, Table: unix.RT_TABLE_MAIN}
	}
	f := &fakeRouting{routes: []netlink.Route{main("fd00::/8", 2), main(subnet.String(), 2), main(mesh.String(), 5)}}
	useRouting(t, f)
	if got := meshConflicts(f.routes, mesh, subnet, 5); len(got) != 0 {
		t.Fatalf("conflicts %v", got)
	}
	if err := n.checkRoute(); err == nil {
		t.Fatal("tun route of a crashed run accepted at start")
	}
	f.routes = f.routes[:2]
	if err := n.checkRoute(); err != nil {
		t.Fatalf("subnet or broad route refused: %v", err)
	}
	// Without subnet interfaces the node does not route its subnet: a route
	// for it elsewhere (an RA for that /64) is a conflict like any other.
	n.cfg.Subnet.Interfaces = nil
	if err := n.checkRoute(); err == nil || !strings.Contains(err.Error(), subnet.String()) || !strings.Contains(err.Error(), "set subnet.interfaces to route the node subnet to a LAN") {
		t.Fatalf("unrouted subnet route accepted or without the hint: %v", err)
	}
	f.routes = f.routes[:1]
	// An RA installs a member's /64 in main; the subnet hint is not given.
	f.routes = append(f.routes, main(member.String(), 2))
	if err := n.checkRoute(); err == nil || !strings.Contains(err.Error(), member.String()) || strings.Contains(err.Error(), "subnet.interfaces") {
		t.Fatalf("start with a member route: %v", err)
	}
	t.Cleanup(func(prev func(string) (netlink.Link, error)) func() {
		return func() { linkByName = prev }
	}(linkByName))
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	var out bytes.Buffer
	l := log.New(&out, "", 0)
	l.EnableLevel("warn")
	n.log = l
	warnings := func() int { return strings.Count(out.String(), "Routes inside the network prefix") }
	withoutMember := func() {
		f.routes = slices.DeleteFunc(f.routes, func(r netlink.Route) bool { return r.Dst.String() == member.String() })
	}
	start := time.Unix(1000, 0)
	n.watchRoutes(start)
	if warnings() != 1 {
		t.Fatalf("%d warnings for a member route", warnings())
	}
	withoutMember()
	f.routes = append(f.routes, main(member.String(), 2))
	n.watchRoutes(start.Add(time.Second)) // not due
	n.watchRoutes(start.Add(routeCheckInterval))
	if warnings() != 1 {
		t.Fatalf("%d warnings for an unchanged route", warnings())
	}
	withoutMember()
	n.watchRoutes(start.Add(2 * routeCheckInterval))
	f.routes = append(f.routes, main(member.String(), 2))
	n.watchRoutes(start.Add(3 * routeCheckInterval))
	if warnings() != 2 {
		t.Fatalf("%d warnings after the route came back", warnings())
	}
}

// The running check puts back what another program deleted (systemd-networkd
// removes foreign rules): the rule, the static routes and, while tun is up,
// the tun route, each with one warning.
func TestMeshRoutingRestored(t *testing.T) {
	n := routeNode()
	var out bytes.Buffer
	l := log.New(&out, "", 0)
	l.EnableLevel("warn")
	n.log = l
	t.Cleanup(func(prev func(string) (netlink.Link, error)) func() {
		return func() { linkByName = prev }
	}(linkByName))
	linkByName = func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} }
	f := &fakeRouting{}
	useRouting(t, f)
	if err := n.installMeshRouting(); err != nil {
		t.Fatal(err)
	}
	if err := n.addTunRoute(7, net.ParseIP("fda1:b2c3::1")); err != nil {
		t.Fatal(err)
	}
	n.device.Store(&tunDevice{})
	table := meshTable(n.raw)
	full := len(f.routes)
	restored := func(what string) int { return strings.Count(out.String(), "Restored "+what) }
	now := time.Unix(1000, 0)
	tick := func() { now = now.Add(routeCheckInterval); n.watchRoutes(now) }

	tick()
	if out.Len() != 0 {
		t.Fatalf("intact routing touched: %s", out.String())
	}
	f.rules = nil // `ip -6 rule del`
	tick()
	if len(f.rules) != 1 || f.rules[0].Table != table || f.rules[0].Priority != meshRulePriority || restored("the mesh rule") != 1 {
		t.Fatalf("rule not restored: %v\n%s", f.rules, out.String())
	}
	f.routes = slices.DeleteFunc(f.routes, func(r netlink.Route) bool { return r.LinkIndex == 7 })
	tick()
	if len(f.routes) != full || !slices.ContainsFunc(f.routes, func(r netlink.Route) bool { return r.LinkIndex == 7 && r.Table == table }) || restored("mesh route") != 1 {
		t.Fatalf("tun route not restored: %v\n%s", f.routes, out.String())
	}
	f.routes = nil
	tick()
	if len(f.routes) != full || restored("mesh route") != 1+full {
		t.Fatalf("table not restored: %v\n%s", f.routes, out.String())
	}
	// With tun down only the static routes come back.
	n.device.Store(nil)
	f.routes = nil
	tick()
	if len(f.routes) != full-1 || slices.ContainsFunc(f.routes, func(r netlink.Route) bool { return r.LinkIndex == 7 }) {
		t.Fatalf("tun route restored without tun: %v", f.routes)
	}
	tick()
	if restored("mesh route") != 2*full {
		t.Fatalf("restores logged %d times\n%s", restored("mesh route"), out.String())
	}
}

// Without subnet interfaces the table has no throw route: its tun and
// unreachable routes cover the node subnet too.
func TestMeshRoutingUnroutedSubnet(t *testing.T) {
	n := routeNode()
	f := &fakeRouting{}
	useRouting(t, f)
	if err := n.installMeshRouting(); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 1 || f.routes[0].Type != unix.RTN_UNREACHABLE {
		t.Fatalf("table %v", f.routes)
	}
}
