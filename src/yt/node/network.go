package node

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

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

// Reject another interface's mesh route before changing host network state.
func (n *runtimeNode) checkRoute() error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return err
	}
	mesh, _ := manifest.NetworkPrefix(n.id)
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		a, ok := netip.AddrFromSlice(r.Dst.IP)
		// The network prefix or any part of it; broader routes such as fd00::/8 are not a conflict.
		if ok && bits >= mesh.Bits() && mesh.Contains(a) {
			return fmt.Errorf("network route %s already exists on interface %d", mesh, r.LinkIndex)
		}
	}
	return nil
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
	n.rwc.SetMTU(uint64(mtu))
	n.device.Store(f)
	go func() {
		p := make([]byte, 65535)
		for {
			count, err := f.Read(p)
			if err != nil {
				return
			}
			n.packets.forward(func() {
				if n.device.Load() == f {
					_, _ = n.rwc.Write(p[:count])
				}
			})
		}
	}()
	return nil
}

func (n *runtimeNode) stopTun() {
	if f := n.device.Swap(nil); f != nil {
		_ = f.Close()
	}
}
