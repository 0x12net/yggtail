package node

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// packetGate drains writes admitted under the old policy before switching it.
// Never hold the gate while waiting for a packet from TUN or the overlay.
type packetGate struct {
	mu      sync.RWMutex
	blocked bool
}

func (g *packetGate) setBlocked(blocked bool) {
	g.mu.Lock()
	g.blocked = blocked
	g.mu.Unlock()
}

func (g *packetGate) forward(write func()) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if !g.blocked {
		write()
	}
}

// resolver is the part of *dns.Server the node uses.
type resolver interface {
	Update(*manifest.Manifest) error
	Close() error
	Status() map[string]any
}

// startResolver starts the resolver; tests replace it.
var startResolver = func(cfg config.DNS, tun, dir string, addr netip.Addr, m *manifest.Manifest, warn func(string)) (resolver, error) {
	return dns.Start(cfg, tun, dir, addr, m, warn)
}

// serviceStatus is what getStatus shows of the services, published by the
// worker after each pass so that status never waits for nft.
type serviceStatus struct {
	acl, aclError, aclLastDrift, tunError, dnsError string
	resolver                                        resolver
}

// services is the firewall, tun and DNS state. The service worker
// (serviceWorker) changes it; n.mu never guards it.
//
//   - svcMu is held for a whole pass of the worker, by aclShow and by
//     shutdown. It guards firewall (its fields), resolver, aclError,
//     dnsError, tunError, lastACLDrift, retry, aclView, dnsView, policy and
//     running.
//   - swapMu orders closing the packet gate and swapping the view (apply)
//     against reopening the gate (the worker), so the gate opens only for
//     the view whose policy is installed.
//   - packets, device, tun, tunFault and status are safe for any goroutine.
//   - firewall (the pointer) is set once by prepareFirewall and wake once by
//     startServices, both before any goroutine reads them.
type services struct {
	packets            packetGate
	svcMu, swapMu      sync.Mutex
	firewall           *acl.Firewall
	resolver           resolver
	aclError, dnsError string
	tunError           string // the last failure of tun; cleared when it is rebuilt
	lastACLDrift       string
	tun                atomic.Pointer[string] // the name the kernel gave the created tun
	retry              time.Time
	aclView, dnsView   *membership // the view whose policy and zone are installed
	policy             *acl.Policy // the policy of aclView
	tunFault           atomic.Pointer[error]
	running            bool // startup is over: a failed tun start is retried
	status             atomic.Pointer[serviceStatus]
	wake               chan struct{}  // buffered 1: coalesces sync requests
	nextRouteCheck     time.Time      // watchRoutes, on the worker only
	routeWarning       string         // the conflicts last logged by watchRoutes
	routeError         string         // the failure last logged by watchRoutes
	tunRoute           *netlink.Route // the route addTunRoute added last, on the worker only
}

// The name of the created tun, or the configured one before it exists.
func (n *runtimeNode) tunName() string {
	if p := n.tun.Load(); p != nil && *p != "" {
		return *p
	}
	if n.cfg.Tun.Name != "" {
		return n.cfg.Tun.Name
	}
	return "yggtail-" + n.id
}

// Filter the interface the kernel created, which may differ from the requested name.
func (n *runtimeNode) tunCreated(name string, policy *acl.Policy) error {
	n.tun.Store(&name)
	if n.firewall == nil || n.firewall.Interface == name {
		return nil
	}
	n.firewall.Interface = name
	return n.firewall.Apply(policy)
}

// linkByName looks up an interface; tests replace it.
var linkByName = netlink.LinkByName

// checkTunName refuses a tun name that belongs to an existing interface
// other than a tun or tap device: the deny-all table filters the interface
// by name, so it would cut the machine off that interface, and a pending
// node never tries to create tun. A tun left over from a crashed run is
// accepted.
func (n *runtimeNode) checkTunName() error {
	name := n.tunName()
	link, err := linkByName(name)
	var missing netlink.LinkNotFoundError
	switch {
	case errors.As(err, &missing):
		return nil
	case err != nil:
		return fmt.Errorf("look up tun %s: %w", name, err)
	}
	if _, ok := link.(*netlink.Tuntap); ok || link.Type() == "tuntap" {
		return nil
	}
	return fmt.Errorf("tun name %s is an existing %s interface, choose another tun.name", name, link.Type())
}

func (n *runtimeNode) prepareFirewall() error {
	if err := n.checkTunName(); err != nil {
		return err
	}
	for _, w := range n.cfg.Warnings() {
		n.log.Warnln(w)
	}
	if n.cfg.Firewall == "none" {
		n.log.Warnln("Firewall disabled: network members can reach all listening services")
		return nil
	}
	var port uint16
	if n.cfg.DNS.Enabled {
		port = 53
		if p, ok := strings.CutPrefix(n.cfg.DNS.Listen, "auto:"); ok {
			num, err := strconv.ParseUint(p, 10, 16)
			if err != nil || num == 0 {
				return fmt.Errorf("invalid resolver port %q", p)
			}
			port = uint16(num)
		}
	}
	n.firewall = &acl.Firewall{ID: n.id, Interface: n.tunName(), Self: n.self, DNSPort: port, SubnetInterfaces: n.cfg.Subnet.Interfaces}
	if err := n.firewall.Apply(nil); err != nil {
		return fmt.Errorf("install startup firewall: %w", err)
	}
	return nil
}

// swapView closes the packet gate, installs the view of m and asks the
// worker to bring the services in line with it. Packets stay gated until
// the worker has installed the policy of the latest view.
func (n *runtimeNode) swapView(m *manifest.Manifest, raw []byte) {
	n.swapMu.Lock()
	if n.firewall != nil {
		n.packets.setBlocked(true)
	}
	n.setView(m, raw)
	n.swapMu.Unlock()
	n.wakeServices()
}

// wakeServices asks the worker for a pass; requests made while a pass runs
// collapse into one more pass over the latest view.
func (n *runtimeNode) wakeServices() {
	if n.wake == nil {
		return
	}
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

// reopen opens the packet gate if v is still the current view.
func (n *runtimeNode) reopen(v *membership) {
	n.swapMu.Lock()
	defer n.swapMu.Unlock()
	if n.view.Load() == v {
		n.packets.setBlocked(false)
	}
}

// serviceWorker runs every firewall, tun and DNS change after startup: sync
// requests, the drift checks on table events (changes) and polls (poll), and
// the one-minute retry of a failed part. It returns when ctx ends, after the
// pass in progress.
func (n *runtimeNode) serviceWorker(ctx context.Context, changes <-chan struct{}, poll <-chan time.Time) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.wake:
			n.runSync()
		case <-changes:
			n.checkFirewall()
		case <-poll:
			n.checkFirewall()
		case now := <-tick.C:
			n.watchRoutes(now)
			if n.tunFault.Load() != nil || n.retryDue(now) {
				n.runSync()
			}
		}
	}
}

func (n *runtimeNode) retryDue(now time.Time) bool {
	n.svcMu.Lock()
	defer n.svcMu.Unlock()
	return (n.aclError != "" || n.dnsError != "" || n.tunError != "") && !now.Before(n.retry)
}

func (n *runtimeNode) runSync() {
	if err := n.syncServices(); err != nil {
		n.fail(err)
	}
}

// syncServices brings firewall, tun and DNS in line with the current view.
func (n *runtimeNode) syncServices() error {
	n.svcMu.Lock()
	defer n.svcMu.Unlock()
	defer n.publishStatus()
	return n.syncLocked(n.now())
}

// syncLocked is one pass; n.svcMu is held. Each part runs only when its
// input changed or it failed before, so a DNS error retries only DNS. The
// parts run in this order: a tun fault, the pending teardown, the ACL, tun,
// the packet gate, DNS. A failed ACL or a tun waiting for its retry ends the
// pass with the gate closed.
func (n *runtimeNode) syncLocked(now time.Time) error {
	v := n.view.Load()
	n.takeTunFault(v, now)
	if !v.active {
		n.stopPending()
	}
	if !n.syncACL(v, now) {
		return nil
	}
	if ok, err := n.syncTun(v, now); !ok {
		return err
	}
	n.reopen(v)
	n.syncDNS(v, now)
	return nil
}

// takeTunFault takes a failure the tun copies reported and schedules the
// rebuild; DNS closes since it listens on the address of the vanished tun.
func (n *runtimeNode) takeTunFault(v *membership, now time.Time) {
	if p := n.tunFault.Swap(nil); p != nil && v.active {
		n.log.Errorf("Tun %s failed, rebuilding it within a minute: %s", n.tunName(), *p)
		n.stopDNS()
		n.tunError = (*p).Error()
		n.retry = now.Add(time.Minute)
	}
}

// stopPending brings a pending node's DNS and tun down, DNS before tun and
// both before the deny-all table that syncACL installs.
func (n *runtimeNode) stopPending() {
	n.stopDNS()
	n.stopTun()
	n.tunError = "" // tun stays down while pending
}

// syncACL installs the policy of v, or deny-all while pending, when v is not
// the installed view or the last try failed. It reports false when the
// policy failed: the node is then closed (DNS and tun down, deny-all) until
// the retry succeeds, since the previous, possibly wider table is never kept.
func (n *runtimeNode) syncACL(v *membership, now time.Time) bool {
	if n.firewall == nil || (n.aclView == v && n.aclError == "") {
		return true
	}
	n.packets.setBlocked(true)
	var p *acl.Policy
	var err error
	if v.active {
		p, err = acl.Compile(v.manifest)
	}
	if err == nil {
		err = n.firewall.Apply(p)
	}
	// Never keep the previous, possibly wider table: close the node until a retry succeeds.
	if err != nil && v.active {
		n.stopDNS()
		n.stopTun()
		if denyErr := n.firewall.Apply(nil); denyErr != nil {
			err = fmt.Errorf("%w; deny-all: %v", err, denyErr)
		}
	}
	if err != nil {
		n.log.Errorln("Applying ACL:", err)
		n.aclError = err.Error()
		n.aclView, n.policy = nil, nil
		n.retry = now.Add(time.Minute)
		return false
	}
	if n.aclError != "" {
		n.log.Infoln("ACL applied after an earlier error")
	}
	n.aclError = ""
	n.aclView, n.policy = v, p
	return true
}

// syncTun creates tun for an active node that has none. It reports false
// when tun is still missing and the pass ends: the error is returned only
// for the first start during startup; later failures wait for the retry.
func (n *runtimeNode) syncTun(v *membership, now time.Time) (bool, error) {
	if !v.active || n.device.Load() != nil {
		return true, nil
	}
	if n.tunError != "" && now.Before(n.retry) {
		return false, nil // a failed tun is rebuilt by the retry
	}
	if err := n.startTun(n.policy); err != nil {
		if !n.running {
			return false, err // the first start during startup
		}
		// After startup (a failed tun, or one an ACL error closed): keep
		// retrying rather than stopping the node.
		n.tunError = err.Error()
		n.log.Errorln("Rebuilding tun:", err)
		n.retry = now.Add(time.Minute)
		return false, nil
	}
	if n.tunError != "" {
		n.log.Infoln("Tun rebuilt after an earlier failure")
		n.tunError = ""
	}
	return true, nil
}

// syncDNS starts the resolver of an active node or gives it the zone of v,
// when v is not the installed zone or the last try failed. A failure is
// retried each minute without touching the firewall, tun or the gate.
func (n *runtimeNode) syncDNS(v *membership, now time.Time) {
	if !v.active || !n.cfg.DNS.Enabled || (n.resolver != nil && n.dnsView == v && n.dnsError == "") {
		return
	}
	var err error
	if n.resolver != nil {
		err = n.resolver.Update(v.manifest)
	} else {
		a := netip.AddrFrom16([16]byte(n.rwc.Address()))
		n.resolver, err = startResolver(n.cfg.DNS, n.tunName(), n.dir, a, v.manifest, func(s string) { n.log.Warnln("DNS:", s) })
	}
	n.dnsError, n.dnsView = "", v
	if err != nil {
		n.dnsError, n.dnsView = err.Error(), nil
		n.retry = now.Add(time.Minute)
		n.log.Errorln("Configuring DNS:", err)
	}
}

// checkFirewall runs on a table event and on the fallback poll.
func (n *runtimeNode) checkFirewall() {
	n.svcMu.Lock()
	defer n.svcMu.Unlock()
	defer n.publishStatus()
	if n.firewall == nil || n.aclError != "" { // already closed; the service retry owns recovery
		return
	}
	if err := n.firewall.Verify(); err != nil {
		n.packets.setBlocked(true)
		n.stopDNS()
		n.stopTun()
		n.aclError = err.Error()
		n.lastACLDrift = n.now().UTC().Format(time.RFC3339)
		n.log.Errorln("Verifying instance firewall:", err)
		if err := n.syncLocked(n.now()); err != nil {
			n.fail(err)
		}
	}
}

// stopServices brings DNS and tun down and removes the mesh routing and the
// table, in this order, after the worker has stopped (section 13, item 6).
func (n *runtimeNode) stopServices() {
	n.svcMu.Lock()
	defer n.svcMu.Unlock()
	n.stopDNS()
	n.stopTun()
	// The rule goes before the table: until then the table drops what main
	// would send to a member through another interface.
	if err := n.removeMeshRouting(); err != nil {
		n.log.Errorln("Removing mesh routing:", err)
	}
	if n.firewall != nil {
		if err := n.firewall.Remove(); err != nil {
			n.log.Errorln("Removing firewall:", err)
		}
	}
}

// stopDNS closes the resolver; n.svcMu is held. Call it before stopTun:
// with tun gone `resolvectl revert <tun>` fails.
func (n *runtimeNode) stopDNS() {
	if n.resolver != nil {
		if err := n.resolver.Close(); err != nil {
			n.log.Errorln("Stopping DNS:", err)
		}
		n.resolver = nil
	}
	n.dnsError = ""
	n.dnsView = nil
}

// publishStatus stores the status snapshot; n.svcMu is held.
func (n *runtimeNode) publishStatus() {
	s := &serviceStatus{acl: "nftables", aclError: n.aclError, aclLastDrift: n.lastACLDrift, tunError: n.tunError, dnsError: n.dnsError, resolver: n.resolver}
	switch {
	case n.aclError != "":
		s.acl = "error"
	case n.firewall == nil:
		s.acl = "none"
	}
	n.status.Store(s)
}

// serviceState is the last published status.
func (n *runtimeNode) serviceState() serviceStatus {
	if s := n.status.Load(); s != nil {
		return *s
	}
	if n.firewall == nil {
		return serviceStatus{acl: "none"}
	}
	return serviceStatus{acl: "nftables"}
}

func (n *runtimeNode) firewallStatus() string { return n.serviceState().acl }

// dnsStatus may wait for a resolvectl call of the resolver: call it without n.mu.
func (n *runtimeNode) dnsStatus() any {
	s := n.serviceState()
	if s.dnsError != "" {
		return map[string]any{"state": "error", "error": s.dnsError}
	}
	if s.resolver == nil {
		return "off"
	}
	return s.resolver.Status()
}

// aclShow lists the live table. It waits for a pass in progress, never for n.mu.
func (n *runtimeNode) aclShow() (any, error) {
	if n.firewall == nil {
		return "firewall disabled", nil
	}
	n.svcMu.Lock()
	defer n.svcMu.Unlock()
	return n.firewall.Show()
}
