package node

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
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

type services struct {
	packets            packetGate
	firewall           *acl.Firewall
	resolver           *dns.Server
	aclError, dnsError string
	lastACLDrift       string
	tun                string
	retry              time.Time
}

// The name of the created tun, or the configured one before it exists.
func (n *runtimeNode) tunName() string {
	if n.tun != "" {
		return n.tun
	}
	if n.cfg.Tun.Name != "" {
		return n.cfg.Tun.Name
	}
	return "yggtail-" + n.id
}

// Filter the interface the kernel created, which may differ from the requested name.
func (n *runtimeNode) tunCreated(name string, policy *acl.Policy) error {
	n.tun = name
	if n.firewall == nil || n.firewall.Interface == name {
		return nil
	}
	n.firewall.Interface = name
	return n.firewall.Apply(policy)
}
func (n *runtimeNode) prepareFirewall() error {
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
	n.firewall = &acl.Firewall{ID: n.id, Interface: n.tunName(), Self: n.self, DNSPort: port}
	if err := n.firewall.Apply(nil); err != nil {
		return fmt.Errorf("install startup firewall: %w", err)
	}
	return nil
}
func (n *runtimeNode) syncServices(m *manifest.Manifest) error {
	active := n.view.Load().active
	var p *acl.Policy
	if n.firewall != nil {
		n.packets.setBlocked(true)
		var err error
		if active {
			p, err = acl.Compile(m)
		}
		if err == nil {
			err = n.firewall.Apply(p)
		}
		// Never keep the previous, possibly wider table: close the node until a retry succeeds.
		if err != nil && active {
			n.stopTun()
			n.stopDNS()
			if denyErr := n.firewall.Apply(nil); denyErr != nil {
				err = fmt.Errorf("%w; deny-all: %v", err, denyErr)
			}
		}
		if err != nil {
			n.log.Errorln("Applying ACL:", err)
		} else if n.aclError != "" {
			n.log.Infoln("ACL applied after an earlier error")
		}
		n.aclError = ""
		if err != nil {
			n.aclError = err.Error()
			n.retry = time.Now().Add(time.Minute)
			return nil
		}
	}
	if active && n.device.Load() == nil {
		if err := n.startTun(p); err != nil {
			return err
		}
	}
	n.packets.setBlocked(false)
	n.dnsError = ""
	if active && n.cfg.DNS.Enabled {
		var err error
		if n.resolver != nil {
			err = n.resolver.Update(m)
		} else {
			a := netip.AddrFrom16([16]byte(n.rwc.Address()))
			n.resolver, err = dns.Start(n.cfg.DNS, n.tunName(), n.dir, a, m, func(s string) { n.log.Warnln("DNS:", s) })
		}
		if err != nil {
			n.dnsError = err.Error()
			n.log.Errorln("Configuring DNS:", err)
		}
	}
	n.retry = time.Now().Add(time.Minute)
	return nil
}

// checkFirewall runs on a table event and on the fallback poll.
func (n *runtimeNode) checkFirewall() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.aclError != "" { // already closed; the service retry owns recovery
		return
	}
	if err := n.firewall.Verify(); err != nil {
		n.packets.setBlocked(true)
		n.stopTun()
		n.stopDNS()
		n.aclError = err.Error()
		n.lastACLDrift = time.Now().UTC().Format(time.RFC3339)
		n.log.Errorln("Verifying instance firewall:", err)
		_, m, _ := n.store.Snapshot()
		if err := n.syncServices(m); err != nil {
			n.fail(err)
		}
	}
}
func (n *runtimeNode) stopDNS() {
	if n.resolver != nil {
		if err := n.resolver.Close(); err != nil {
			n.log.Errorln("Stopping DNS:", err)
		}
		n.resolver = nil
	}
	n.dnsError = ""
}
func (n *runtimeNode) firewallStatus() string {
	if n.aclError != "" {
		return "error"
	}
	if n.firewall == nil {
		return "none"
	}
	return "nftables"
}
func (n *runtimeNode) dnsStatus() any {
	if n.dnsError != "" {
		return map[string]any{"state": "error", "error": n.dnsError}
	}
	if n.resolver == nil {
		return "off"
	}
	return n.resolver.Status()
}
